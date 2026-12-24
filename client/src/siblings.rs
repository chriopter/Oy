//! What one device of an account tells its other devices (spec 3.2, Signal's sync messages): the threads it showed
//! and that the storage changed. Every device the own roster lists gets them, one linked after this one too: as in
//! Signal, the app is told of every device added. One the roster dropped (removed or replaced, `siblings_retired`)
//! gets nothing from here even if the hub lists it again. None of it is an app event.
use super::*;
use crate::vault::Going;
use oyip::seal::control::{Read, SyncMessage, MAX_READ};

/// Names from own devices' transcripts (`WITH_NAME`) of contacts not known here yet, kept until the storage brings
/// them: the newest this many.
pub(super) const KEPT_SIBLING_NAMES: usize = 64;

/// The most threads kept in `last_in` and `seen_through`.
pub(super) const KEPT_THREADS: usize = 1000;
/// Unread Yo times kept per thread (`State::unread_at`), so a sibling's read takes its own off (spec 3.2).
pub(super) const UNREAD_KEPT: usize = 32;
/// The most threads kept in `State::unread_at`.
pub(super) const UNREAD_THREADS: usize = KEPT_THREADS;
/// The most own devices kept as dropped from the roster (`siblings_retired`).
const KEPT_RETIRED: usize = 64;
/// The vault asked for a device its roster does not list: not again for this long at first.
const VAULT_PAUSE_FIRST_MS: u64 = 60_000;

impl<C: AppContent> Client<C> {
    /// A sync to this account's other devices; `false`: none to take it.
    pub(super) fn queue_sync(&mut self, sync: SyncMessage) -> Result<bool> {
        self.queue_own(C::from_control(oyip::seal::control::Control::Sync(sync)))
    }

    /// Own devices known only now. What they changed until then may have been said to this one in vain, so it reads the
    /// storage again; and what this one changed was not said to them: they are told, if they may have read it before
    /// (within the time after which they do so anyway).
    pub(super) fn catch_up_with(&mut self, added: Vec<Key>) -> Result<()> {
        // One dropped before and listed again is nobody new (and an audience of nobody would be every device).
        let retired = &self.state.siblings_retired;
        let to: Vec<Key> = added.into_iter().filter(|key| !retired.contains(key)).collect();
        if to.is_empty() {
            return Ok(());
        }
        self.state.storage_fetched = false;
        self.after_due = true;
        let saved_at = self.state.storage_saved_at;
        let told = saved_at > 0 && !crate::passed(crate::wall_ms(), saved_at, crate::storage::REREAD_MS);
        if told && self.queue_sync(SyncMessage::StorageChanged)? {
            self.state.outbox.back_mut().expect("enqueued").audience = to;
        }
        Ok(())
    }

    /// Content for this account's other devices (a sync, or a receipt that starts a new session).
    pub(super) fn queue_own(&mut self, content: C) -> Result<bool> {
        let audience = self.own_audience();
        if audience.is_empty() {
            return Ok(false);
        }
        let content = Message { sent_at_ms: self.next_sent_at(), group: None, content }.encode()?;
        let own = self.state.user_id.clone();
        self.enqueue_with_urgency(&own, encode(&Plain { to: None, content: content.into() }), true);
        self.state.outbox.back_mut().expect("enqueued").audience = audience;
        Ok(true)
    }

    /// A copy of a 1:1 message just queued for `user`, for this account's other devices (Signal's sent transcript):
    /// the same message, `to` naming whom it went to, and with the contact's name as this device knows it
    /// (`WITH_NAME`), so a device that does not know the contact yet needs no lookup. Only for a contact accepted here
    /// (added from here, or said yes to): never for a stranger's request.
    pub(super) fn queue_transcript(&mut self, user: &str, message: Vec<u8>) -> Result<()> {
        if self.state.stateless {
            return Ok(());
        }
        let audience = self.own_audience();
        if audience.is_empty() {
            return Ok(());
        }
        let to = user_bytes(user)?;
        let name = self
            .state
            .contacts
            .get(user)
            .filter(|c| c.accepted && !c.probe_service && !c.blocked && !c.gone)
            .and_then(|c| c.handles.last().cloned())
            .filter(|name| !same_name(name, PROBE_HANDLE));
        let message = name.and_then(|name| oyip::seal::control::with_name(&message, &name)).unwrap_or(message);
        let own = self.state.user_id.clone();
        self.enqueue_with_urgency(&own, encode(&Plain { to: Some(to), content: message.into() }), true);
        self.state.outbox.back_mut().expect("enqueued").audience = audience;
        Ok(())
    }

    /// A contact's name from an own device's transcript (`WITH_NAME`): a username, taken for a contact known here
    /// without one, kept for one not known yet (the storage brings it, `named_from_sibling`). A contact named here
    /// keeps its names, and a name another contact has here stays that one's (a late transcript may carry a name
    /// given up since): only a lookup moves a name.
    fn name_from_sibling(&mut self, user: &str, name: String) {
        let Ok(handle) = Handle::parse(&name) else { return };
        if handle.kind != KIND_USERNAME || handle.display() != name || same_name(&name, PROBE_HANDLE) {
            return;
        }
        match self.state.contacts.get(user) {
            Some(contact) if contact.handles.is_empty() => self.take_sibling_name(user, name),
            Some(_) => {}
            None => {
                let names = &mut self.state.sibling_names;
                names.retain(|(other, _)| other != user);
                names.push((user.to_owned(), name));
                let over = names.len().saturating_sub(KEPT_SIBLING_NAMES);
                names.drain(..over);
            }
        }
    }

    /// A contact just made here (from the storage) takes the name an own device's transcript gave it.
    pub(crate) fn named_from_sibling(&mut self, user: &str) {
        let Some(at) = self.state.sibling_names.iter().position(|(other, _)| other == user) else { return };
        let (_, name) = self.state.sibling_names.remove(at);
        if self.state.contacts.get(user).is_some_and(|c| c.handles.is_empty()) {
            self.take_sibling_name(user, name);
        }
    }

    /// Names a contact by a sibling's name unless another contact has that name here.
    fn take_sibling_name(&mut self, user: &str, name: String) {
        let skeleton = oyip::net::handle::skeleton(&name);
        let taken = self.state.contacts.indexed(&crate::state::Ix::Name(skeleton)).iter().any(|other| other != user);
        if !taken {
            self.take_handle(user, name);
        }
    }

    /// This account's other devices as the roster lists them, but one it dropped before (`siblings_retired`).
    pub(crate) fn own_audience(&self) -> Vec<Key> {
        let retired = &self.state.siblings_retired;
        self.state.siblings.iter().map(|d| d.key).filter(|k| !retired.contains(k)).collect()
    }

    /// Whether this item is a copy only for own devices the signed roster does not list (yet): it gets them nothing
    /// (spec 2.6), so it waits until the roster does, the device is gone, or it is as old as any message kept.
    pub(super) fn waits_for_roster(&self, item: &Outgoing) -> bool {
        let own = &self.state.user_id;
        if item.user != *own || item.device.is_some() {
            return false;
        }
        let mut to = self.state.siblings.iter().filter(|d| item.audience.contains(&d.key)).peekable();
        to.peek().is_some() && to.all(|d| !self.vouched(own, &d.key))
    }

    /// A copy for own devices of which the signed roster lists only some becomes two: theirs goes now, the others'
    /// waits (`waits_for_roster`) and keeps nobody from anything.
    pub(super) fn split_for_roster(&mut self) {
        self.drop_copies_for_retired();
        let own = self.state.user_id.clone();
        let (listed, unlisted): (Vec<Key>, Vec<Key>) =
            self.roster_keys(&own).into_iter().partition(|key| self.vouched(&own, key));
        if unlisted.is_empty() {
            return;
        }
        let mut waiting = Vec::new();
        for item in self.state.outbox.iter_mut().filter(|item| item.user == own && item.device.is_none()) {
            let has = |keys: &[Key]| item.audience.iter().any(|key| keys.contains(key));
            if !has(&listed) || !has(&unlisted) {
                continue;
            }
            let (later, now) = item.audience.iter().copied().partition(|key| unlisted.contains(key));
            item.audience = now;
            item.payloads.clear();
            self.state.next_seq += 1;
            waiting.push(Outgoing { seq: self.state.next_seq, audience: later, ..item.clone() });
        }
        self.state.outbox.extend(waiting);
    }

    /// What waits for own devices is for none the roster dropped (`siblings_retired`), should it be listed again: a copy
    /// for others too is made anew without it, one for it alone goes.
    fn drop_copies_for_retired(&mut self) {
        let (own, retired) = (&self.state.user_id, &self.state.siblings_retired);
        let gone = |key: &Key| retired.contains(key);
        let named = |item: &Outgoing| {
            item.user == *own && (item.device.as_ref().is_some_and(gone) || item.audience.iter().any(gone))
        };
        let found: Vec<usize> = (0..self.state.outbox.len()).filter(|i| named(&self.state.outbox[*i])).collect();
        for i in found.into_iter().rev() {
            let retired = &self.state.siblings_retired;
            let to: Vec<Key> =
                self.state.outbox[i].audience.iter().filter(|key| !retired.contains(key)).copied().collect();
            if to.is_empty() {
                self.state.outbox.remove(i);
                continue;
            }
            let item = &mut self.state.outbox[i];
            item.audience = to;
            item.payloads.clear();
        }
    }

    /// Asks for the vault while a copy waits for its roster (`waits_for_roster`), not sooner than a pause that doubles
    /// up to an hour. A failure is for later, but one that says to hold everything (a `429`) or that nothing is saved.
    pub(super) fn ask_vault_for_unlisted(&mut self) -> Result<()> {
        self.split_for_roster();
        let waits = |c: &Self| c.state.outbox.iter().any(|item| c.waits_for_roster(item));
        if !waits(self) || self.monotonic() < self.vault_pause.0 {
            return Ok(());
        }
        let asked = self.follow_vault(false);
        self.vault_pause = match waits(self) {
            true => {
                let pause = (self.vault_pause.1 * 2).clamp(VAULT_PAUSE_FIRST_MS, HOUR_MS);
                (self.monotonic() + pause, pause)
            }
            false => (0, 0),
        };
        match asked {
            Err(
                error @ (Error::Refused(status::RATE_LIMITED) | Error::Limited(_) | Error::Save(_) | Error::Replaced),
            ) => Err(error),
            Err(error) => {
                self.note(format!("vault: {error}"));
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// Notes an own device the roster dropped: nothing goes to it from here again.
    pub(super) fn retire_sibling(&mut self, key: Key) {
        let retired = &mut self.state.siblings_retired;
        if !retired.contains(&key) {
            retired.push(key);
        }
        let over = retired.len().saturating_sub(KEPT_RETIRED);
        retired.drain(..over);
        self.drop_copies_for_retired();
        // The device that began to give a new key to the contacts may be the one gone.
        if self.rotation_elsewhere() {
            self.key_due_to_all();
        }
    }

    /// This account's devices as the hub lists them (number, registered, last seen, app), for the owner to choose one
    /// to remove (`remove_device`).
    pub fn own_devices(&mut self) -> Result<Vec<api::OwnDevice>> {
        let response = expect(self.signed("GET", api::DEVICES, &[])?, status::OK)?;
        Ok(decode::<api::OwnDevices>(&response.body)?.devices)
    }

    /// Removes another device of this account at the hub (by its number): it gets `410` from then on and forgets
    /// what it held. `Refused(404)`: none of that number, at the hub or in the signed roster; `Refused(400)`: this
    /// device itself.
    /// With the vault (spec 2.6) it goes with a new vault key it never sees, and the roster without it;
    /// `Protocol("device number")`: the hub gives a device of the roster that number, the roster another. Nothing done.
    pub fn remove_device(&mut self, number: u8) -> Result<()> {
        if self.state.vault.is_some() {
            return match self.remove_device_with_new_key(Going::Number(number))? {
                true => Ok(()),
                false => Err(Error::Refused(status::NOT_FOUND)),
            };
        }
        if number == self.state.device_number {
            return Err(Error::Refused(status::BAD_REQUEST));
        }
        // The device of that number now, and from here on by its key.
        match self.listed_device(|d| d.id == number)? {
            Some((key, _)) if self.remove_listed(&key, Some(number))? => Ok(()),
            _ => Err(Error::Refused(status::NOT_FOUND)),
        }
    }

    /// Own devices gone for good: noted (`retire_sibling`) and off the list, their sessions with them (a device given
    /// the same number later starts its own). By their keys: a number may be another device's by now.
    pub(super) fn forget_siblings(&mut self, gone: &[Key]) -> Result<()> {
        for key in gone {
            self.retire_sibling(*key);
        }
        let user = self.state.user_id.clone();
        for old in self.devices_of(&user).iter().filter(|d| gone.contains(&d.key)) {
            self.records.delete_session(&self.address(&user, old.slot)?);
        }
        self.state.siblings.retain(|d| !gone.contains(&d.key));
        Ok(())
    }

    /// A device of this account as the hub lists it now: its key and number.
    fn listed_device(&mut self, wanted: impl Fn(&api::Device) -> bool) -> Result<Option<(Key, u8)>> {
        let handle = Handle::user(&user_bytes(&self.state.user_id)?);
        let (found, _) = self.lookup(&handle, 0, Vec::new()).map_err(|error| match error {
            // Of the account, not of the device: it is not said to be gone.
            Error::Refused(status::NOT_FOUND) => Error::Protocol("own devices"),
            other => other,
        })?;
        Ok(found.devices.iter().find(|d| wanted(d)).map(|d| (d.key, d.id)))
    }

    /// Without the vault: the hub takes the device out, only the one with this key, should the number go to another
    /// meanwhile. `false`: it was gone (`number` none: not listed any more). Noted either way.
    fn remove_listed(&mut self, key: &Key, number: Option<u8>) -> Result<bool> {
        let mut there = false;
        if let Some(number) = number {
            let path = format!("{}?key={}", api::device_path(number), oyip::b64(key));
            let response = self.signed("DELETE", &path, &[])?;
            there = response.status != status::NOT_FOUND;
            if there {
                expect(response, status::NO_CONTENT)?;
            }
        }
        self.forget_siblings(&[*key])?;
        self.persist()?;
        Ok(there)
    }

    /// This device leaves the account at the hub (a sign-out), before its local state goes: `true` gone there (or gone
    /// already), `false` it stays (the account's only device, one with the vault in force, or a hub of before).
    pub fn leave(&mut self) -> Result<bool> {
        let response = self.signed("DELETE", api::DEVICE_SELF, &[])?;
        match response.status {
            status::NO_CONTENT | status::GONE => Ok(true),
            status::CONFLICT | status::BAD_REQUEST | status::NOT_FOUND => Ok(false),
            _ => Err(refused(&response)),
        }
    }

    /// This device's key, what its account's devices know it by.
    pub fn device_key(&self) -> Key {
        self.state.device_key
    }

    /// Removes the account's device with this key, if it has one (`remove_device` goes by number, and a number is
    /// given again to another device): `false` none, or this device itself. With the vault `true` once it is out of it,
    /// also where it was gone before: the vault key is a new one either way.
    pub fn remove_device_by_key(&mut self, key: &Key) -> Result<bool> {
        if *key == self.state.device_key {
            return Ok(false);
        }
        // By the vault read for that very write, not by a number asked for before it.
        if self.state.vault.is_some() {
            return self.remove_device_with_new_key(Going::Key(*key));
        }
        let number = self.listed_device(|d| d.key == *key)?.map(|(_, number)| number);
        self.remove_listed(key, number)
    }

    /// Notes the newest message of a thread (user or group id), for what `mark_seen` names.
    pub(super) fn note_in(&mut self, thread: &str, sent_at_ms: u64) {
        note_thread(&mut self.state.last_in, thread, sent_at_ms);
    }

    /// Notes a counted unread Yo of `thread` at `at` (sent at, ms), bounded per thread and across threads.
    pub(super) fn note_unread(&mut self, thread: &str, at: u64) {
        // A late Yo at or below `seen_through` breaks that watermark: lowering it below `at` lets `mark_seen` send
        // `Read(last_in)` again (since `last_in > seen_through`) and lets a sibling's repeated `Read` raise it again
        // into `seen_due` so its notification of the late Yo goes too.
        if let Some(seen) = self.state.seen_through.get_mut(thread) {
            if at <= *seen {
                *seen = at.saturating_sub(1);
            }
        }
        let entry = self.state.unread_at.entry(thread.to_owned()).or_default();
        entry.at.push(at);
        while entry.at.len() > UNREAD_KEPT {
            let Some(oldest) = entry.at.iter().enumerate().min_by_key(|(_, t)| **t).map(|(i, _)| i) else {
                break;
            };
            entry.at.remove(oldest);
            entry.older = entry.older.saturating_add(1);
        }
        // As many as `last_in` keeps, without which no read of a thread is told. One dropped past them keeps its count in
        // `unread` until `mark_read` (the app's open), as an older build's count does.
        while self.state.unread_at.len() > UNREAD_THREADS {
            let Some(oldest) = self
                .state
                .unread_at
                .iter()
                .min_by_key(|(_, u)| u.at.iter().copied().max().unwrap_or(0))
                .map(|(t, _)| t.clone())
            else {
                break;
            };
            self.state.unread_at.remove(&oldest);
        }
    }

    /// Drops counted Yos of `thread` through `through` and lowers `unread` by as many; whether any went.
    fn unread_through(&mut self, thread: &str, through: u64) -> bool {
        let Some(entry) = self.state.unread_at.get_mut(thread) else {
            return false;
        };
        let before = entry.at.len();
        entry.at.retain(|&at| at > through);
        let removed = before - entry.at.len();
        if removed == 0 {
            return false;
        }
        // Every `older` Yo was dropped below the smallest kept time, so covering any kept time covers them too.
        let dropped = u32::try_from(removed).unwrap_or(u32::MAX).saturating_add(entry.older);
        entry.older = 0;
        if entry.at.is_empty() {
            self.state.unread_at.remove(thread);
        }
        self.state.unread = self.state.unread.saturating_sub(dropped);
        true
    }

    /// The threads the app showed (user ids, 16 bytes in hex, or group ids, 32): lowers this device's badge for them
    /// and tells this account's other devices to let their notifications and badge go, through the newest message
    /// received here (Signal's `SyncMessage.Read`).
    pub fn mark_seen(&mut self, threads: &[String]) -> Result<()> {
        if self.note_seen(threads)? {
            self.deliver_now()?;
        }
        Ok(())
    }

    /// `mark_seen` for a client shared behind a lock: noted and saved, and what tells the other devices is only taken, as
    /// `deliver_begin`; its way to the hub is the caller's, without the lock (`shared::deliver`). What does not go waits
    /// in the saved outbox. `None`: nothing to tell now.
    pub fn mark_seen_begin(&mut self, threads: &[String]) -> Result<Option<crate::Deliveries>> {
        if !self.note_seen(threads)? {
            return Ok(None);
        }
        match self.deliver_begin() {
            Ok(deliveries) => Ok(Some(deliveries).filter(|d| !d.is_empty())),
            Err(error) => crate::outbox::queued(Err(error)).map(|()| None),
        }
    }

    /// Notes `threads` as shown here and queues what tells the other devices, saved: whether there is any.
    fn note_seen(&mut self, threads: &[String]) -> Result<bool> {
        self.refresh_own_roster()?;
        let mut changed = false;
        let mut reads = Vec::new();
        for thread in threads {
            let thread = thread.to_ascii_lowercase();
            let Some(&through) = self.state.last_in.get(&thread) else { continue };
            changed |= self.unread_through(&thread, through);
            // No other device of this account: nothing to tell.
            if self.state.siblings.is_empty() {
                continue;
            }
            let id = unhex(&thread).ok_or(Error::Protocol("thread id"))?;
            let (user, group) = match id.len() {
                16 => (Some(id.try_into().expect("16 bytes")), None),
                32 => (None, Some(id.try_into().expect("32 bytes"))),
                _ => return Err(Error::Protocol("thread id")),
            };
            if self.state.seen_through.get(&thread).is_none_or(|at| through > *at) {
                reads.push((thread, Read { user, group, through_sent_at: through }));
            }
        }
        if reads.is_empty() {
            if changed {
                self.persist()?;
            }
            return Ok(false);
        }
        for reads in reads.chunks(MAX_READ) {
            // Noted as told only once it goes (none goes while every other device is held).
            if !self.queue_sync(SyncMessage::Read(reads.iter().map(|(_, r)| r.clone()).collect()))? {
                if changed {
                    self.persist()?;
                }
                return Ok(false);
            }
            for (thread, read) in reads {
                note_thread(&mut self.state.seen_through, thread, read.through_sent_at);
            }
        }
        self.persist()?;
        Ok(true)
    }

    /// Threads another device of this account showed since the last call, with the message (sent at, ms) shown
    /// through: the app clears their notifications here. Taken once.
    pub fn take_seen(&mut self) -> Result<Vec<(String, u64)>> {
        if self.state.seen_due.is_empty() {
            return Ok(Vec::new());
        }
        let due = std::mem::take(&mut self.state.seen_due).into_iter().collect();
        self.persist()?;
        Ok(due)
    }

    /// A message from another device of this account, opened in its session.
    pub(super) fn receive_sibling(&mut self, plain: Plain, message: Message<C>) -> Result<()> {
        // A copy of what it sent to someone (Signal's sent transcript): the thread shows it as sent from here, and
        // writing accepted the contact. Only a 1:1 message of a contact this device knows (a new chat is not made
        // from it: its keys come with the next lookup); a group's is not taken yet.
        if let Some(to) = plain.to {
            let user = hex(&to);
            if message.group.is_none() && shown(&message.content) && user != self.state.user_id {
                if let Some(name) = oyip::seal::control::name_in(plain.content.as_slice()) {
                    self.name_from_sibling(&user, name);
                }
                if let Some(contact) = self.state.contacts.get_mut(&user).filter(|c| !c.probe_service || c.chat) {
                    contact.accepted = true;
                    contact.chat = true;
                    self.push_event(Event::Sent { user, sent_at_ms: message.sent_at_ms, content: message.content });
                }
            }
            return Ok(());
        }
        match message.content.control() {
            Some(oyip::seal::control::Control::Sync(SyncMessage::Read(reads))) => {
                for read in reads {
                    let Some(thread) = read.user.map(|u| hex(&u)).or_else(|| read.group.map(|g| hex(&g))) else {
                        continue;
                    };
                    self.unread_through(&thread, read.through_sent_at);
                    if read.through_sent_at > self.state.seen_through.get(&thread).copied().unwrap_or(0) {
                        note_thread(&mut self.state.seen_through, &thread, read.through_sent_at);
                        // For the app: its notifications of this thread go (`take_seen`). The furthest one waiting
                        // stays: a read through less (after a late Yo lowered the watermark) never shrinks it.
                        let due = self.state.seen_due.entry(thread).or_default();
                        *due = (*due).max(read.through_sent_at);
                    }
                }
            }
            // Read once the inbox is (`after_sync`), as Signal's job fetches the latest storage.
            Some(oyip::seal::control::Control::Sync(SyncMessage::StorageChanged)) => {
                self.state.storage_fetched = false;
                self.after_due = true;
            }
            // A group it changed, as a member says so: asked of the hub, or this device sends to the members of before.
            // One not known here comes with the storage, as joined; made from this it would be an invitation.
            Some(oyip::seal::control::Control::Group(tag))
                if self.state.groups.contains_key(&crate::groups::group_id_of(&tag.key)) =>
            {
                let own = self.state.user_id.clone();
                self.group_named(tag, &own);
            }
            _ => {}
        }
        Ok(())
    }
}

/// Keeps the newest time per thread, at most `KEPT_THREADS` (dropping the oldest).
fn note_thread(threads: &mut BTreeMap<String, u64>, thread: &str, at: u64) {
    let entry = threads.entry(thread.to_owned()).or_default();
    *entry = (*entry).max(at);
    while threads.len() > KEPT_THREADS {
        let Some(oldest) = threads.iter().min_by_key(|(_, at)| **at).map(|(t, _)| t.clone()) else {
            break;
        };
        threads.remove(&oldest);
    }
}
