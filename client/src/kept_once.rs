//! A group's messages encrypted once for all of its members (spec 3.4), received: an envelope the hub kept once, a
//! message encrypted with the sending device's sender key. One whose key is not here waits for it on this device, so it
//! holds up nothing: the key may lie right behind it, or its sender is asked to send the message again over the session.

use crate::state::{hex, AskedAgain, DecryptionError, Slot, Waiting};
use crate::{identity, passed, sealed, sha256, signal, user_bytes, AppContent, Client, Error, Key, Message, Result};
use crate::{HOUR_MS, KEPT_FOR_RESEND, ROSTER_ASK_EVERY_MS};
use libsignal_protocol::{
    extract_decryption_error_message_from_serialized_content, CiphertextMessageType, DecryptionErrorMessage,
    IdentityKey, PlaintextContent, Timestamp,
};
use oyip::net::handle::Handle;
use std::collections::BTreeMap;

/// How many of a device's messages to one group wait at most: all of a chain. The next chain's key goes ahead of it
/// over the session, so of a sender whose sessions work no more than one chain is ever without its key.
const PER_CHAIN: usize = signal::CHAIN_LENGTH as usize;
/// How many wait in all, and their bytes. Past it the device that has the most of them here gives up its newest.
const MOST: usize = 1024;
const MOST_BYTES: usize = 4 << 20;
/// How long one waits, from when the hub took it: as long as the hub would have kept it.
const WAITS_MS: u64 = 30 * 24 * HOUR_MS;
/// How often a device is asked in an hour to send something again.
pub(super) const ASKS_AN_HOUR: u32 = 10;
/// How long after one the same is asked for once more, if it still waits: the answer may be lost.
const ASK_ANEW_MS: u64 = 24 * HOUR_MS;

/// One as it is tried: what it says of itself, its sender's identity by the certificate, and the message.
pub(crate) struct Once {
    pub about: Waiting,
    pub identity: IdentityKey,
    pub message: Vec<u8>,
}

impl Once {
    fn user(&self) -> String {
        hex(&self.about.user)
    }
}

/// The length of an identity key, serialized.
const IDENTITY: usize = 33;
/// Field `99 = 1` on `PlaintextContent`'s `Content` protobuf (before `0x80`): this device holds the encrypted message,
/// so the sender answers with that step's key (`TYPE_MESSAGE_KEY`). An earlier release skips unknown fields.
const HAS_CIPHERTEXT: [u8; 3] = [0x98, 0x06, 0x01];

/// What a device is sent to have it send a message again (spec 3.2): the message is named by its time.
pub(crate) fn ask_for(about: &Waiting) -> Option<Vec<u8>> {
    let (kind, at) = (CiphertextMessageType::SenderKey, Timestamp::from_epoch_millis(about.sent_at));
    let made = DecryptionErrorMessage::for_original(&[], kind, at, about.number.into()).ok()?;
    Some(PlaintextContent::from(made).serialized().to_vec())
}

/// Marks a `SenderKey` ask as coming from a device that holds the encrypted message (spec 3.4).
pub(crate) fn mark_holding(ask: &[u8]) -> Vec<u8> {
    match ask.split_last() {
        Some((&0x80, body)) if !body.ends_with(&HAS_CIPHERTEXT) => [body, &HAS_CIPHERTEXT[..], &[0x80]].concat(),
        _ => ask.to_vec(),
    }
}

pub(crate) fn holds_ciphertext(bytes: &[u8]) -> bool {
    bytes.ends_with(&[0x98, 0x06, 0x01, 0x80])
}

pub(crate) fn is_sender_key_ask(bytes: &[u8]) -> bool {
    PlaintextContent::try_from(bytes)
        .ok()
        .and_then(|content| extract_decryption_error_message_from_serialized_content(content.body()).ok())
        .is_some_and(|named| named.ratchet_key().is_none())
}

fn same_ask(a: &[u8], b: &[u8]) -> bool {
    mark_holding(a) == mark_holding(b)
}

impl<C: AppContent> Client<C> {
    /// Takes in one envelope kept once. An error that is not "later" (`groups::not_now`): it is no message for here.
    pub(crate) fn receive_once(&mut self, envelope: &[u8], received_ms: u64) -> Result<()> {
        let own = identity::account_pair(&self.state.account_secret)?;
        let opened = sealed::open_once(&own, envelope, &sealed::roots(&self.trust_roots), received_ms)?;
        let message = opened.payload.message.as_slice().to_vec();
        let about = Waiting {
            hash: sha256(&message),
            user: opened.user,
            number: opened.device,
            device: opened.payload.device_key,
            group: opened.group.try_into().map_err(|_| Error::Protocol("a group's id"))?,
            sent_at: opened.payload.sent_at,
            key_commit: opened.payload.key_commit,
            size: message.len() as u32,
            received_ms,
            since: (self.clock)(),
            was_member: 0,
            was_device: 0,
            read_on: 0,
            asked: 0,
        };
        let mut once = Once { about, identity: opened.identity, message };
        self.atomic(|c| {
            if !c.read_once(&mut once, false)? {
                c.let_wait(once)?;
            }
            #[cfg(any(test, feature = "test-support"))]
            c.received_for_tests()?;
            Ok(())
        })
    }

    /// Reads one, in this order: whether it was read before, whether its sender may write to the group, whether its
    /// device is the account's, then the message. False: not yet, its key (or its sender) is not known here.
    fn read_once(&mut self, once: &mut Once, from_waiting: bool) -> Result<bool> {
        // First, whether the keys here are still to be used.
        self.epoch()?;
        let (user, group) = (once.user(), hex(&once.about.group));
        // The same envelope again (an answer lost, or made another of on the hub), whatever was read meanwhile.
        if once.about.device == self.state.device_key || self.state.seen.contains(&once.about.hash) {
            return Ok(true);
        }
        if let Some(g) = self.state.groups.get(&group) {
            if g.left || g.revision > 0 && !g.accepted && !self.state.requests_open {
                if !from_waiting {
                    self.note("a message to a group from no member".into());
                }
                return Ok(true);
            }
            if g.revision > 0 && g.members.contains(&user) {
                once.about.was_member = 1;
            } else if once.about.was_member == 0 && g.revision > 0 && g.named <= g.revision {
                self.note("a message to a group from no member".into());
                return Ok(true);
            }
        }
        // Their block may be in the storage alone.
        self.page_of_opened(&user)?;
        if self.blocked(&user) {
            return Ok(true);
        }
        // Known without their key (a group's member, a friend from the storage): it waits, as from nobody known here.
        let Some(contact) = self.state.contacts.get(&user).filter(|c| c.has_key()) else { return Ok(false) };
        if signal::identity_of(&contact.account_key)? != once.identity {
            self.drop_one("a sender certificate for another identity".into());
            return Ok(true);
        }
        let device = Slot { key: once.about.device, slot: once.about.number };
        if self.knows_device(&user, &device.key, device.slot) {
            once.about.was_device = 1;
        } else if once.about.was_device == 0 {
            match self.gone_before(&user, &device, once.about.received_ms) {
                Some(true) => once.about.was_device = 1,
                Some(false) => {
                    self.drop_one("a message from a removed device, not from before its removal".into());
                    return Ok(true);
                }
                None => return Ok(false),
            }
        }
        let (chain, name) = (signal::chain_name(&group, &user, &device.key), signal::distribution(&group, &device.key));
        let plain = match self.records.sender_keys.open(&chain, name, &once.message, &once.about.key_commit) {
            Ok(signal::Opened::Message(plain)) => plain,
            Ok(signal::Opened::Duplicate) => {
                self.remember(&once.message);
                return Ok(true);
            }
            Ok(signal::Opened::NoKey) => return Ok(false),
            // Not the key's: asked for over the session, it is opened by its step's key or refused there.
            Err(Error::Session(error)) => {
                self.note(format!("a sender key: {error}"));
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        self.deliver_once(once, &user, &group, plain)
    }

    fn deliver_once(&mut self, once: &Once, user: &str, group: &str, plain: Vec<u8>) -> Result<bool> {
        let message = Message::<C>::decode(&plain)?;
        let to = message.group.map(|tag| crate::groups::group_id_of(&tag.key));
        // No control message names one so.
        if message.sent_at_ms != once.about.sent_at || to.as_deref() != Some(group) {
            return Err(Error::Protocol("a group's message that is another"));
        }
        self.remember(&once.message);
        self.came_once = true;
        self.was_member_in = once.about.was_member != 0;
        let received = self.received(user, &once.about.device, &plain, message);
        (self.came_once, self.was_member_in) = (false, false);
        received.map(|()| true)
    }

    /// Opens a message that waits here with the single-message key its sender sent (`TYPE_MESSAGE_KEY`, spec 3.4).
    pub(crate) fn take_message_key(
        &mut self,
        user: &str,
        device: &Key,
        mk: oyip::seal::control::MessageKey,
    ) -> Result<()> {
        if self.state.waiting.is_empty() || self.blocked(user) {
            return Ok(());
        }
        let commit = oyip::seal::control::key_commit(&mk.seed, &mk.signing_key);
        let matching: Vec<Waiting> = self
            .state
            .waiting
            .iter()
            .filter(|w| {
                w.device == *device && w.sent_at == mk.sent_at && w.key_commit == commit && hex(&w.user) == user
            })
            .cloned()
            .collect();
        for mut about in matching {
            let group = hex(&about.group);
            if let Some(g) = self.state.groups.get(&group) {
                if g.left || g.revision > 0 && !g.accepted && !self.state.requests_open {
                    self.waits_no_more(|w| w.hash == about.hash);
                    continue;
                }
                if g.revision > 0 && g.members.iter().any(|m| m == user) {
                    about.was_member = 1;
                } else if about.was_member == 0 && g.revision > 0 && g.named <= g.revision {
                    self.waits_no_more(|w| w.hash == about.hash);
                    self.note("a message to a group from no member".into());
                    continue;
                }
            }
            let slot = Slot { key: about.device, slot: about.number };
            if self.knows_device(user, &slot.key, slot.slot) {
                about.was_device = 1;
            } else if about.was_device == 0 {
                match self.gone_before(user, &slot, about.received_ms) {
                    Some(true) => about.was_device = 1,
                    Some(false) => {
                        self.waits_no_more(|w| w.hash == about.hash);
                        self.drop_one("a message from a removed device, not from before its removal".into());
                        continue;
                    }
                    None => continue,
                }
            }
            let Some(record) = self.records.waiting.get(&about.hash)? else {
                self.waits_no_more(|w| w.hash == about.hash);
                continue;
            };
            let Some((identity_bytes, message_bytes)) = record.split_at_checked(IDENTITY) else {
                self.waits_no_more(|w| w.hash == about.hash);
                continue;
            };
            let identity = IdentityKey::decode(identity_bytes).map_err(signal::signal)?;
            let Some(contact) = self.state.contacts.get(user) else { continue };
            if signal::identity_of(&contact.account_key)? != identity {
                self.waits_no_more(|w| w.hash == about.hash);
                self.drop_one("a sender certificate for another identity".into());
                continue;
            }
            let name = signal::distribution(&group, device);
            let once = Once { about: about.clone(), identity, message: message_bytes.to_vec() };
            let opened = signal::open_single(&once.message, name, &mk.seed, &mk.signing_key, &about.key_commit)
                .and_then(|plain| self.deliver_once(&once, user, &group, plain));
            if !self.may_keep_chain(&group, user, device) {
                self.records.sender_keys.forget(&signal::chain_name(&group, user, device));
            }
            match opened {
                Ok(_) => {
                    self.waits_no_more(|w| w.hash == about.hash);
                }
                Err(error) if crate::groups::not_now(&error) => return Err(error),
                Err(error) => {
                    self.waits_no_more(|w| w.hash == about.hash);
                    self.drop_one(error.to_string());
                }
            }
        }
        Ok(())
    }

    /// Updates waiting messages of `group` once the group is fetched from the hub: members are noted, non-members go.
    pub(crate) fn note_waiting_members(&mut self, group: &str, members: &[String], visible: bool) {
        if self.state.waiting.is_empty() {
            return;
        }
        if !visible {
            self.waits_no_more(|w| hex(&w.group) == group);
            return;
        }
        if self
            .state
            .waiting
            .iter()
            .any(|w| w.was_member == 0 && hex(&w.group) == group && members.contains(&hex(&w.user)))
        {
            for w in self.state.waiting.iter_mut() {
                if w.was_member == 0 && hex(&w.group) == group && members.contains(&hex(&w.user)) {
                    w.was_member = 1;
                }
            }
        }
        self.waits_no_more(|w| w.was_member == 0 && hex(&w.group) == group && !members.contains(&hex(&w.user)));
    }

    /// Updates waiting messages of `user` around a roster change: devices listed (or removed after `received_ms`) stay.
    pub(crate) fn note_waiting_devices(&mut self, user: &str) {
        if self.state.waiting.is_empty() {
            return;
        }
        let valid: Vec<Key> = self
            .state
            .waiting
            .iter()
            .filter(|w| w.was_device == 0 && hex(&w.user) == user)
            .filter(|w| {
                let slot = Slot { key: w.device, slot: w.number };
                self.knows_device(user, &slot.key, slot.slot)
                    || self.gone_before(user, &slot, w.received_ms) == Some(true)
            })
            .map(|w| w.hash)
            .collect();
        if !valid.is_empty() {
            for w in self.state.waiting.iter_mut().filter(|w| valid.contains(&w.hash)) {
                w.was_device = 1;
            }
        }
        let late: Vec<Key> = self
            .state
            .waiting
            .iter()
            .filter(|w| w.was_device == 0 && hex(&w.user) == user)
            .filter(|w| self.gone_before(user, &Slot { key: w.device, slot: w.number }, w.received_ms) == Some(false))
            .map(|w| w.hash)
            .collect();
        if !late.is_empty() {
            self.waits_no_more(|w| late.contains(&w.hash));
            for _ in late {
                self.drop_one("a message from a removed device, not from before its removal".into());
            }
        }
    }

    /// Keeps one that cannot be read yet, and notes that its device is to send it again, in the same save: a build of
    /// before, which drops what waits here, asks for it all the same.
    pub(crate) fn let_wait(&mut self, once: Once) -> Result<()> {
        let Once { mut about, identity, message } = once;
        if self.state.waiting.iter().any(|w| w.hash == about.hash) {
            return Ok(());
        }
        // First: one made later would take what waits for another state's.
        self.epoch()?;
        about.asked = if self.ask_again(&about) { (self.clock)() } else { 0 };
        let record = [&identity.serialize()[..], &message].concat();
        self.records.waiting.put(&about.hash, record);
        let own = (about.user, about.number);
        self.state.waiting.push(about.clone());
        let of_chain = |w: &Waiting| (w.user, w.number) == own && w.group == about.group;
        if self.state.waiting.iter().filter(|w| of_chain(w)).count() > PER_CHAIN {
            self.gives_up(about.hash);
        }
        loop {
            let many = self.state.waiting.len() > MOST;
            if !many && self.state.waiting.iter().map(|w| w.size as usize).sum::<usize>() <= MOST_BYTES {
                return Ok(());
            }
            let mut held: BTreeMap<_, usize> = BTreeMap::new();
            for w in self.state.waiting.iter() {
                *held.entry((w.user, w.number)).or_default() += if many { 1 } else { w.size as usize };
            }
            let Some((most, _)) = held.into_iter().max_by_key(|(_, held)| *held) else { return Ok(()) };
            let newest = self.state.waiting.iter().rev().find(|w| (w.user, w.number) == most).map(|w| w.hash);
            self.gives_up(newest.expect("it has some"));
        }
    }

    /// One goes for want of room. Asked for, it comes all the same.
    fn gives_up(&mut self, hash: Key) {
        self.state.waiting.retain(|w| w.hash != hash);
        self.records.waiting.forget(&hash);
        self.drop_one("a group's message, too many waiting for a key".into());
    }

    /// Notes that a device is to send a message again (`answer_due` sends that), if it is one known here and was not
    /// asked too often. Whether it was noted.
    fn ask_again(&mut self, about: &Waiting) -> bool {
        let (user, now) = (hex(&about.user), (self.clock)());
        self.state.asked_again.retain(|a| !passed(now, a.since, HOUR_MS));
        if self.blocked(&user) || !self.knows_device(&user, &about.device, about.number) {
            return false;
        }
        let times = self.state.asked_again.iter().find(|a| a.device == about.device).map_or(0, |a| a.times);
        let due = self.state.contacts.get(&user).map_or(0, |c| c.decryption_errors.len());
        let Some(content) = ask_for(about).filter(|_| times < ASKS_AN_HOUR && due < KEPT_FOR_RESEND) else {
            return false;
        };
        match self.state.asked_again.iter_mut().find(|a| a.device == about.device) {
            Some(asked) => asked.times += 1,
            None => self.state.asked_again.push(AskedAgain { device: about.device, since: now, times: 1 }),
        }
        let Some(contact) = self.state.contacts.get_mut(&user) else { return false };
        contact.decryption_errors.push(DecryptionError { device: about.device, content });
        true
    }

    /// The hub took an ask: the day until the next begins now.
    pub(crate) fn ask_went(&mut self, item: &crate::state::Outgoing) {
        let (Some(device), now) = (item.device, (self.clock)()) else { return };
        let of = |w: &Waiting| w.device == device && ask_for(w).is_some_and(|ask| same_ask(&ask, &item.plain));
        if self.state.waiting.iter().any(of) {
            self.state.waiting.iter_mut().filter(|w| of(w)).for_each(|w| w.asked = now);
        }
    }

    /// Something of `device` over its session did not open: what waits of it is asked for again now, not a day later
    /// (`ask_again` counts them).
    pub(crate) fn ask_waiting_anew(&mut self, device: &Key) {
        if self.state.waiting.iter().any(|w| w.device == *device && w.asked != 0) {
            self.state.waiting.iter_mut().filter(|w| w.device == *device).for_each(|w| w.asked = 0);
        }
    }

    /// Whether an ask for it is still here, not yet taken by the hub.
    fn ask_waits(&self, about: &Waiting) -> bool {
        let (user, Some(ask)) = (hex(&about.user), ask_for(about)) else { return false };
        self.state
            .contacts
            .get(&user)
            .is_some_and(|c| c.decryption_errors.iter().any(|e| e.device == about.device && same_ask(&e.content, &ask)))
            || self.state.outbox.iter().any(|o| o.device == Some(about.device) && same_ask(&o.plain, &ask))
    }

    /// Whether an error noted is for a message still kept in `waiting` here (`mark_holding`).
    pub(crate) fn holds_waiting(&self, user: &str, error: &DecryptionError) -> bool {
        if self.state.waiting.is_empty() {
            return false;
        }
        let named = PlaintextContent::try_from(error.content.as_slice())
            .ok()
            .and_then(|content| extract_decryption_error_message_from_serialized_content(content.body()).ok());
        let Some(named) = named.filter(|named| named.ratchet_key().is_none()) else { return false };
        let sent_at = named.timestamp().epoch_millis();
        self.state.waiting.iter().any(|w| w.device == error.device && w.sent_at == sent_at && hex(&w.user) == user)
    }

    /// Whether an error noted is of a message that waits here and whose key may still come by itself: with the next read
    /// of the inbox, or within a minute.
    pub(crate) fn key_may_come(&self, user: &str, error: &DecryptionError) -> bool {
        if self.state.waiting.is_empty() {
            return false;
        }
        let named = PlaintextContent::try_from(error.content.as_slice())
            .ok()
            .and_then(|content| extract_decryption_error_message_from_serialized_content(content.body()).ok());
        let Some(named) = named.filter(|named| named.ratchet_key().is_none()) else { return false };
        let (sent_at, now) = (named.timestamp().epoch_millis(), (self.clock)());
        self.state.waiting.iter().any(|w| {
            w.device == error.device
                && w.sent_at == sent_at
                && w.read_on == 0
                && !passed(now, w.since, ROSTER_ASK_EVERY_MS)
                && hex(&w.user) == user
        })
    }

    /// In how many ms something that waits is to be asked for.
    pub(crate) fn waiting_due(&self) -> Option<u64> {
        let (now, hour) = ((self.clock)(), HOUR_MS);
        let mut due = None::<u64>;
        for w in self.state.waiting.iter().filter(|w| w.asked == 0 || w.read_on == 0) {
            let user = hex(&w.user);
            if self.blocked(&user) || !self.knows_device(&user, &w.device, w.number) {
                continue;
            }
            let at = match w.asked {
                0 => self.state.asked_again.iter().find(|a| a.device == w.device).map(|a| a.since + hour),
                _ => Some(w.since + ROSTER_ASK_EVERY_MS),
            };
            let ms = at.map(|at| at.saturating_sub(now).clamp(1000, hour));
            due = due.into_iter().chain(ms).min();
        }
        due
    }

    /// Those `which` names wait no more: read, or no longer to be. Whether there were any.
    pub(crate) fn waits_no_more(&mut self, which: impl Fn(&Waiting) -> bool) -> bool {
        // Looked at first: the list is shared with a transaction's copy until changed.
        let gone: Vec<Waiting> = self.state.waiting.iter().filter(|w| which(w)).cloned().collect();
        if gone.is_empty() {
            return false;
        }
        self.state.waiting.retain(|w| !which(w));
        for w in gone {
            self.records.waiting.forget(&w.hash);
            let (user, content) = (hex(&w.user), ask_for(&w));
            let noted =
                |e: &DecryptionError| e.device == w.device && content.as_ref().is_some_and(|c| same_ask(&e.content, c));
            if self.state.contacts.get(&user).is_some_and(|c| c.decryption_errors.iter().any(noted)) {
                if let Some(contact) = self.state.contacts.get_mut(&user) {
                    contact.decryption_errors.retain(|e| !noted(e));
                }
            }
        }
        true
    }

    /// Asks the hub who the members are whose messages wait here while their key is not: pinned as by a first message, so
    /// what waits can be asked for. Whether one is known now; else asked again as `ask_roster` may.
    pub(crate) fn know_waiting(&mut self) -> bool {
        let unknown = |w: &&Waiting| {
            let user = hex(&w.user);
            // Or of a group the account's storage names, not fetched here yet.
            let group = self.state.storage.groups.get(&hex(&w.group));
            let ours = w.was_member != 0 || group.is_some_and(|g| !g.removed.value);
            ours && !self.blocked(&user) && self.state.contacts.get(&user).is_none_or(|c| !c.has_key())
        };
        let mut members: Vec<Waiting> = self.state.waiting.iter().filter(unknown).cloned().collect();
        members.sort_by_key(|w| w.user);
        members.dedup_by_key(|w| w.user);
        let mut known = false;
        for w in members {
            let user = hex(&w.user);
            // The sender certificate names them, so it counts as one that opened.
            let may = |c: &mut Self| c.may_ask_roster(&user, &w.device, true);
            let who = |c: &mut Self| {
                let (found, username) = c.lookup(&Handle::user(&w.user), 0, Vec::new())?;
                c.take_devices(&user, found.account_key, &found.devices, username)
            };
            match self.ask_roster(&user, may, who) {
                Ok(told) => known |= told.is_some(),
                Err(error) => self.note(format!("who a member is: {error}")),
            }
        }
        known
    }

    /// After an answer of the inbox: those whose sender key came are read, those kept for long enough go, and what is not
    /// asked for yet, or not for a day, is, as far as it may be. `before`: what waited before the answer; `whole`: it was read to its end.
    /// Whether anything changed.
    pub(crate) fn retry_waiting(&mut self, before: crate::state::Shared<Vec<Waiting>>, whole: bool) -> bool {
        if self.state.waiting.is_empty() {
            return false;
        }
        let now = (self.clock)();
        let ended: Vec<Key> = self
            .state
            .waiting
            .iter()
            .filter(|w| {
                self.blocked(&hex(&w.user))
                    || self
                        .state
                        .groups
                        .get(&hex(&w.group))
                        .is_some_and(|g| g.left || g.revision > 0 && !g.accepted && !self.state.requests_open)
            })
            .map(|w| w.hash)
            .collect();
        let mut changed = self.waits_no_more(|w| ended.contains(&w.hash));
        let old = |w: &Waiting| now >= w.received_ms.saturating_add(WAITS_MS);
        let over = self.state.waiting.iter().filter(|w| old(w)).count();
        changed |= self.waits_no_more(old);
        (0..over).for_each(|_| self.drop_one("a group's message whose key never came".into()));
        // Each chain once: as it stood when last tried, it opens nothing more.
        let mut chains: BTreeMap<String, Vec<Waiting>> = BTreeMap::new();
        for w in self.state.waiting.iter() {
            chains.entry(signal::chain_name(&hex(&w.group), &hex(&w.user), &w.device)).or_default().push(w.clone());
        }
        self.beside.keys_tried.retain(|chain, _| chains.contains_key(chain));
        for (chain, waiting) in chains {
            let sample = waiting.first().map(|w| (hex(&w.group), hex(&w.user), w.device));
            let stands = |c: &Self| c.records.sender_keys.stand(&chain).ok().flatten();
            let Some(key) = stands(self).filter(|key| self.beside.keys_tried.get(&chain) != Some(key)) else {
                continue;
            };
            let mut later = false;
            for about in waiting {
                match self.read_waiting(about) {
                    Some(read) => changed |= read,
                    None => later = true,
                }
            }
            if let Some((group, user, device)) = sample.filter(|(g, u, d)| !later && !self.may_keep_chain(g, u, d)) {
                self.records.sender_keys.forget(&signal::chain_name(&group, &user, &device));
                self.beside.keys_tried.remove(&chain);
                changed = true;
            } else if !later {
                self.beside.keys_tried.insert(chain.clone(), stands(self).unwrap_or(key));
            }
        }
        // A key that came by another way is behind them now.
        if whole && before.iter().any(|w| w.read_on == 0) {
            for w in self.state.waiting.iter_mut().filter(|w| before.iter().any(|b| b.hash == w.hash)) {
                w.read_on = 1;
            }
            changed = true;
        }
        // Those never asked for first.
        let due = |w: &&Waiting| w.asked == 0 || passed(now, w.asked, ASK_ANEW_MS) && !self.ask_waits(w);
        let mut due: Vec<Waiting> = self.state.waiting.iter().filter(due).cloned().collect();
        due.sort_by_key(|w| w.asked);
        for about in due {
            if self.ask_again(&about) {
                self.state.waiting.iter_mut().filter(|w| w.hash == about.hash).for_each(|w| w.asked = now);
                changed = true;
            }
        }
        changed
    }

    /// Tries one that waits. Whether it waits no more; none: not now (no room, a save that failed), whatever its key.
    fn read_waiting(&mut self, about: Waiting) -> Option<bool> {
        let hash = about.hash;
        let read = self.atomic(|c| {
            let record = c.records.waiting.get(&hash)?;
            let mut once = match record.as_deref().and_then(|r| r.split_at_checked(IDENTITY)) {
                Some((identity, message)) => {
                    let identity = IdentityKey::decode(identity).map_err(signal::signal)?;
                    Once { about, identity, message: message.to_vec() }
                }
                // Without its bytes there is nothing to try again.
                None => {
                    c.waits_no_more(|w| w.hash == hash);
                    return Ok(true);
                }
            };
            let read = c.read_once(&mut once, true)?;
            if read {
                c.waits_no_more(|w| w.hash == hash);
            } else if let Some(kept) = c.state.waiting.iter_mut().find(|w| w.hash == hash) {
                kept.was_member |= once.about.was_member;
                kept.was_device |= once.about.was_device;
            }
            Ok(read)
        });
        match read {
            Ok(read) => Some(read),
            Err(error) if crate::groups::not_now(&error) => None,
            Err(error) => {
                self.waits_no_more(|w| w.hash == hash);
                self.drop_one(error.to_string());
                Some(true)
            }
        }
    }

    /// A group's message of `device` came over its session: what waited here for it was that one.
    pub(crate) fn came_again(&mut self, user: &str, device: &Key, sent_at: u64) {
        if self.state.waiting.is_empty() || self.came_once {
            return;
        }
        let Ok(user) = user_bytes(user) else { return };
        let that = |w: &Waiting| w.device == *device && w.sent_at == sent_at && w.user == user;
        let hashes: Vec<Key> = self.state.waiting.iter().filter(|w| that(w)).map(|w| w.hash).collect();
        self.waits_no_more(that);
        // Its envelope may come once more.
        hashes.into_iter().for_each(|hash| self.remember_hash(hash));
    }
}
