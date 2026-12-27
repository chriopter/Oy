//! What a contact's device sent before its account removed it, read only after this device learned of that (spec 3.2):
//! the device stays known for an hour, its session aside under its key, only to read what the hub took from it before.
//! One the hub leaves out without a word on its removal is most likely dormant: kept for as long as it may be that, and
//! goes on in its session once it writes again.
//! Nothing is encrypted to it, and nothing it says starts a session.

use crate::receive::session_message;
use crate::state::{GoneDevice, Slot};
use crate::{passed, sha256, user_bytes, AppContent, Client, Key, Message, Result};
use oyip::net::api;
use oyip::net::handle::Handle;
use oyip::net::limits::MAX_DEVICES;
use oyip::seal::envelope::{ForDevice, Payload, Plain};

/// How long one is kept after this device learned of its removal: what waits for this device is read then.
const KEPT_MS: u64 = 60 * 60 * 1000;
/// How long one not told to be removed: a dormant one is after 90 days and some hours (spec 2.1).
const DORMANT_KEPT_MS: u64 = 100 * 24 * 60 * 60 * 1000;
/// How many of one contact, the latest removed.
pub(crate) const PER_CONTACT: usize = 2;
/// How many of one contact not told to be removed, the latest left out.
pub(crate) const DORMANT_PER_CONTACT: usize = 4;
/// How many of all contacts, of each kind.
const KEPT: usize = 64;
/// How long before the removal the hub must have taken it: its nodes' clocks may be 2 s off each way.
pub(crate) const MARGIN_MS: u64 = 5000;

impl GoneDevice {
    /// Whether it is this one of `user`: another account may name the same key.
    fn is(&self, user: &str, key: &Key) -> bool {
        self.user == user && self.device.key == *key
    }

    /// Whether its time here is over.
    fn over(&self, now: u64) -> bool {
        passed(now, self.learned, if self.removed.is_some() { KEPT_MS } else { DORMANT_KEPT_MS })
    }
}

impl<C: AppContent> Client<C> {
    /// A lookup of `user` asks after their devices known here, and those gone whose time is not known. Not one for
    /// bundles: `except` leaves a device without one, and any of these may need it.
    pub(crate) fn ask_after(&self, user: &str, bundles: bool, except: &mut Vec<Key>) {
        if user == self.state.user_id || bundles {
            return;
        }
        let gone = self.state.gone_devices.iter().filter(|g| g.user == user && g.removed.is_none()).map(|g| g.device);
        for device in gone.chain(self.devices_of(user)) {
            if except.len() < MAX_DEVICES && !except.contains(&device.key) {
                except.push(device.key);
            }
        }
    }

    /// The hub's answer to it: for those kept, and those its list leaves out (`device_gone`, right after).
    pub(crate) fn told_removed(&mut self, user: &str, removed: &[api::RemovedDevice]) {
        // Beside those of other lookups: one may come between this and the list taken in.
        self.removed_told.retain(|(of, r)| of != user || !removed.iter().any(|new| new.key == r.key));
        self.removed_told.extend(removed.iter().map(|r| (user.to_owned(), *r)));
        let over = self.removed_told.len().saturating_sub(KEPT);
        self.removed_told.drain(..over);
        let now = (self.clock)();
        for gone in self.state.gone_devices.iter_mut().filter(|g| g.user == user && g.removed.is_none()) {
            if let Some(told) = removed.iter().find(|r| r.key == gone.device.key) {
                (gone.removed, gone.learned) = (Some(told.at_ms), now);
            }
        }
    }

    /// `user`'s list leaves this device out. One no roster checked here listed is forgotten.
    pub(crate) fn device_gone(&mut self, user: &str, device: Slot) -> Result<()> {
        let address = self.address(user, device.slot)?;
        let pin = self.state.identities.get(user);
        if !pin.is_none_or(|pin| pin.devices.contains(&device.key) || pin.before.contains(&device.key)) {
            self.records.delete_session(&address);
            return Ok(());
        }
        let now = (self.clock)();
        self.forget_gone(|g| g.over(now) || g.is(user, &device.key));
        // Without a session there is nothing to open with: it is one not known here, as before.
        if !self.records.set_aside(&address, &device.key)? {
            return Ok(());
        }
        let removed = self.removed_told.iter().find(|(of, r)| of == user && r.key == device.key).map(|(_, r)| r.at_ms);
        self.keep_gone(GoneDevice { user: user.to_owned(), device, learned: now, removed });
        Ok(())
    }

    /// Kept from now on, within the bounds: those removed and those only left out each their own, so none of the one kind
    /// ends one of the other.
    pub(crate) fn keep_gone(&mut self, gone: GoneDevice) {
        let user = gone.user.clone();
        self.state.gone_devices.push(gone);
        for (told, most) in [(true, PER_CONTACT), (false, DORMANT_PER_CONTACT)] {
            self.at_most(most, |g| g.removed.is_some() == told && g.user == user);
            self.at_most(KEPT, |g| g.removed.is_some() == told);
        }
    }

    /// Of those `which` names only the latest `most` stay.
    fn at_most(&mut self, most: usize, which: impl Fn(&GoneDevice) -> bool) {
        let named = || self.state.gone_devices.iter().filter(|g| which(g));
        let over = named().count().saturating_sub(most);
        let oldest: Vec<(String, Key)> = named().take(over).map(|g| (g.user.clone(), g.device.key)).collect();
        if !oldest.is_empty() {
            self.forget_gone(|g| oldest.iter().any(|(user, key)| g.is(user, key)));
        }
    }

    /// Those gone that `which` names are forgotten, their sessions with them.
    pub(crate) fn forget_gone(&mut self, which: impl Fn(&GoneDevice) -> bool) {
        let mut forgotten = Vec::new();
        for gone in self.state.gone_devices.extract_if(.., |g| which(g)) {
            if let Ok(address) = user_bytes(&gone.user).and_then(|u| crate::signal::address(&u, gone.device.slot)) {
                self.records.delete_aside(&address, &gone.device.key);
            }
            if !self.state.contacts.get(&gone.user).is_some_and(|c| c.devices.iter().any(|d| d.key == gone.device.key))
            {
                forgotten.push(gone);
            }
        }
        for gone in forgotten {
            self.forget_chains(&gone.user, &gone.device.key);
        }
    }

    /// Those kept for their time are forgotten. Whether there were any.
    pub(crate) fn forget_gone_in_time(&mut self) -> bool {
        let (now, before) = ((self.clock)(), self.state.gone_devices.len());
        self.forget_gone(|g| g.over(now));
        self.state.gone_devices.len() < before
    }

    pub(crate) fn is_gone(&self, user: &str, device: &Slot) -> bool {
        let now = (self.clock)();
        let kept = |g: &&GoneDevice| g.user == user && g.device == *device && !g.over(now);
        self.state.gone_devices.iter().any(|g| kept(&g))
    }

    /// Whether the hub took something at `at` before `device`, gone since, was removed; none: that is not known, or it is
    /// no device of `user` that is gone.
    pub(crate) fn gone_before(&self, user: &str, device: &Slot, at: u64) -> Option<bool> {
        let gone = self.state.gone_devices.iter().find(|g| g.user == user && g.device == *device)?;
        gone.removed.filter(|_| self.is_gone(user, device)).map(|removed| at < removed.saturating_sub(MARGIN_MS))
    }

    /// `user`'s list names this device: if it was gone, it was only left out (dormant), and goes on in its session.
    pub(crate) fn device_back(&mut self, user: &str, device: Slot) -> Result<()> {
        if self.state.gone_devices.iter().any(|g| g.user == user && g.device == device) {
            self.records.bring_back(&self.address(user, device.slot)?, &device.key)?;
            self.state.gone_devices.retain(|g| !g.is(user, &device.key));
        }
        Ok(())
    }

    /// Before `receive_gone`: when a device that is gone was removed, asked of the hub if not told yet, only for what
    /// its session made. Whether the message is to be taken as any other: the device is there again, or its session did
    /// not make it (a new one, by a device that was only left out).
    pub(crate) fn asked_after(
        &mut self,
        user: &str,
        payload: &Payload,
        copy: &ForDevice,
        verified: &mut bool,
    ) -> Result<bool> {
        let key = payload.device_key;
        if self.state.gone_devices.iter().any(|g| g.is(user, &key) && g.removed.is_some()) {
            return Ok(false);
        }
        let mut opens = Ok(false);
        let _ = self.atomic(|c| {
            opens = c.open_gone(user, payload, copy, false).map(|plaintext| plaintext.is_some());
            Err::<(), _>(crate::Error::Internal("only tried"))
        });
        if !opens? {
            return Ok(true);
        }
        *verified = true;
        let handle = Handle::user(&user_bytes(user)?);
        // Named so also while the hub asked takes it for dormant.
        let after = |c: &mut Self| c.lookup(&handle, api::LOOKUP_LATE, vec![key]);
        let Some((found, username)) = self.ask_roster(user, |c| c.recovery_lookup(true), after)? else {
            return Err(crate::Error::Refused(oyip::net::api::status::RATE_LIMITED));
        };
        if found.account_key == payload.account_key
            && found.devices.iter().any(|d| d.key == key && d.id == payload.device_id)
        {
            self.take_devices(user, found.account_key, &found.devices, username)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// `first`: also a message that begins a session.
    fn open_gone(&mut self, user: &str, payload: &Payload, copy: &ForDevice, first: bool) -> Result<Option<Vec<u8>>> {
        let address = self.address(user, payload.device_id)?;
        let message = session_message(copy.kind, copy.message.as_slice())?;
        let identity = crate::signal::identity_of(&payload.account_key)?;
        let local = self.local_address()?;
        self.records.decrypt_aside(&address, &payload.device_key, identity, &local, &message, first)
    }

    /// Something sealed by a device that is gone (`is_gone`): shown if the hub took it before the removal, by the hub's
    /// own clock alone; else dropped, and counted.
    pub(crate) fn receive_gone(
        &mut self,
        user: &str,
        payload: &Payload,
        copy: &ForDevice,
        verified: &mut bool,
    ) -> Result<()> {
        let key = payload.device_key;
        let removed = self.state.gone_devices.iter().find(|g| g.is(user, &key)).and_then(|g| g.removed);
        let in_time =
            removed.is_some_and(|removed| self.received_ms.is_some_and(|at| at < removed.saturating_sub(MARGIN_MS)));
        // Its first Yo may have begun a session of its own beside the one this device began: opened only when in time,
        // so what it sends later uses up no prekey here.
        let Some(plaintext) = self.open_gone(user, payload, copy, in_time)? else {
            self.drop_one("a message from a removed device that does not open".into());
            return Ok(());
        };
        *verified = true;
        if removed.is_none() {
            // The hub neither lists it nor says when it went.
            self.forget_gone(|g| g.is(user, &key));
            self.drop_one("a message from a device the hub does not know".into());
            return Ok(());
        }
        if !in_time {
            self.drop_one("a message from a removed device, not from before its removal".into());
            return Ok(());
        }
        self.new_session = false;
        self.remember(copy.message.as_slice());
        let plain: Plain = oyip::decode(&plaintext)?;
        let message = Message::<C>::decode(plain.content.as_slice())?;
        if plain.to.is_some() || matches!(message.content.control(), Some(oyip::seal::control::Control::Sync(_))) {
            return Ok(());
        }
        self.received(user, &key, plain.content.as_slice(), message)
    }

    /// When the hub took a parked payload.
    pub(crate) fn parked_at(&self, payload: &[u8]) -> Option<u64> {
        let hash = sha256(payload);
        self.state.deferred_at.iter().find(|(h, _)| *h == hash).map(|(_, at)| *at)
    }

    /// Only the times of what is still parked stay.
    pub(crate) fn note_parked(&mut self) {
        if self.state.deferred_at.is_empty() {
            return;
        }
        let parked: std::collections::BTreeSet<Key> = self.state.deferred.iter().map(|p| sha256(p)).collect();
        self.state.deferred_at.retain(|(hash, _)| parked.contains(hash));
    }
}
