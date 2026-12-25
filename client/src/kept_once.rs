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
const ASKS_AN_HOUR: u32 = 10;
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

/// What a device is sent to have it send a message again (spec 3.2): the message is named by its time.
pub(crate) fn ask_for(about: &Waiting) -> Option<Vec<u8>> {
    let (kind, at) = (CiphertextMessageType::SenderKey, Timestamp::from_epoch_millis(about.sent_at));
    let made = DecryptionErrorMessage::for_original(&[], kind, at, about.number.into()).ok()?;
    Some(PlaintextContent::from(made).serialized().to_vec())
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
            size: message.len() as u32,
            received_ms,
            since: (self.clock)(),
            read_on: 0,
            asked: 0,
        };
        let once = Once { about, identity: opened.identity, message };
        self.atomic(|c| {
            if !c.read_once(&once)? {
                c.let_wait(once)?;
            }
            #[cfg(any(test, feature = "test-support"))]
            c.received_for_tests()?;
            Ok(())
        })
    }

    /// Reads one, in this order: whether it was read before, whether its sender may write to the group, whether its
    /// device is the account's, then the message. False: not yet, its key (or its sender) is not known here.
    fn read_once(&mut self, once: &Once) -> Result<bool> {
        // First, whether the keys here are still to be used.
        self.epoch()?;
        let (about, user, group) = (&once.about, once.user(), hex(&once.about.group));
        // The same envelope again (an answer lost, or made another of on the hub), whatever was read meanwhile.
        if about.device == self.state.device_key || self.state.seen.contains(&about.hash) {
            return Ok(true);
        }
        let out = self
            .state
            .groups
            .get(&group)
            .is_some_and(|g| g.left || g.revision > 0 && g.named <= g.revision && !g.members.contains(&user));
        if out {
            self.note("a message to a group from no member".into());
            return Ok(true);
        }
        // Their block may be in the storage alone.
        self.page_of_opened(&user)?;
        if self.blocked(&user) {
            return Ok(true);
        }
        let Some(contact) = self.state.contacts.get(&user) else { return Ok(false) };
        if signal::identity_of(&contact.account_key)? != once.identity {
            self.drop_one("a sender certificate for another identity".into());
            return Ok(true);
        }
        let device = Slot { key: about.device, slot: about.number };
        if !self.knows_device(&user, &device.key, device.slot) {
            match self.gone_before(&user, &device, about.received_ms) {
                Some(true) => {}
                Some(false) => {
                    self.drop_one("a message from a removed device, not from before its removal".into());
                    return Ok(true);
                }
                None => return Ok(false),
            }
        }
        let (chain, name) = (signal::chain_name(&group, &user, &device.key), signal::distribution(&group, &device.key));
        let plain = match self.records.sender_keys.open(&chain, name, &once.message) {
            Ok(signal::Opened::Message(plain)) => plain,
            Ok(signal::Opened::NoKey) => return Ok(false),
            // Not the key's: sent again over the session, it is read or refused there.
            Err(Error::Session(error)) => {
                self.note(format!("a sender key: {error}"));
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let message = Message::<C>::decode(&plain)?;
        let to = message.group.map(|tag| crate::groups::group_id_of(&tag.key));
        // No control message names one so.
        if message.sent_at_ms != about.sent_at || to != Some(group) {
            return Err(Error::Protocol("a group's message that is another"));
        }
        self.remember(&once.message);
        self.came_once = true;
        let received = self.received(&user, &device.key, &plain, message);
        self.came_once = false;
        received.map(|()| true)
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
        if self.blocked(&user) || !self.knows_device(&user, &about.device, about.number) {
            return false;
        }
        self.state.asked_again.retain(|a| !passed(now, a.since, HOUR_MS));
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
        let of = |w: &Waiting| w.device == device && ask_for(w).as_ref() == Some(&item.plain);
        if self.state.waiting.iter().any(of) {
            self.state.waiting.iter_mut().filter(|w| of(w)).for_each(|w| w.asked = now);
        }
    }

    /// Whether an ask for it is still here, not yet taken by the hub.
    fn ask_waits(&self, about: &Waiting) -> bool {
        let (user, ask) = (hex(&about.user), ask_for(about));
        self.state.contacts.get(&user).is_some_and(|c| {
            c.decryption_errors.iter().any(|e| e.device == about.device && Some(&e.content) == ask.as_ref())
        }) || self.state.outbox.iter().any(|o| o.device == Some(about.device) && Some(&o.plain) == ask.as_ref())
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
            let noted = |e: &DecryptionError| e.device == w.device && Some(&e.content) == content.as_ref();
            if self.state.contacts.get(&user).is_some_and(|c| c.decryption_errors.iter().any(noted)) {
                if let Some(contact) = self.state.contacts.get_mut(&user) {
                    contact.decryption_errors.retain(|e| !noted(e));
                }
            }
        }
        true
    }

    /// After an answer of the inbox: those whose sender key came are read, those kept for long enough go, and what is not
    /// asked for yet, or not for a day, is, as far as it may be. `before`: what waited before the answer; `whole`: it was read to its end.
    /// Whether anything changed.
    pub(crate) fn retry_waiting(&mut self, before: crate::state::Shared<Vec<Waiting>>, whole: bool) -> bool {
        if self.state.waiting.is_empty() {
            return false;
        }
        let now = (self.clock)();
        let old = |w: &Waiting| now >= w.received_ms.saturating_add(WAITS_MS);
        let over = self.state.waiting.iter().filter(|w| old(w)).count();
        let mut changed = self.waits_no_more(old);
        (0..over).for_each(|_| self.drop_one("a group's message whose key never came".into()));
        // Each chain once: as it stood when last tried, it opens nothing more.
        let mut chains: BTreeMap<String, Vec<Waiting>> = BTreeMap::new();
        for w in self.state.waiting.iter() {
            chains.entry(signal::chain_name(&hex(&w.group), &hex(&w.user), &w.device)).or_default().push(w.clone());
        }
        self.beside.keys_tried.retain(|chain, _| chains.contains_key(chain));
        for (chain, waiting) in chains {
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
            if !later {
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
        let read = self.atomic(|c| {
            let record = c.records.waiting.get(&about.hash)?;
            let read = record.as_deref().and_then(|r| r.split_at_checked(IDENTITY)).map(|(identity, message)| {
                let identity = IdentityKey::decode(identity).map_err(signal::signal)?;
                c.read_once(&Once { about: about.clone(), identity, message: message.to_vec() })
            });
            // Without its bytes there is nothing to try again.
            let read = read.unwrap_or(Ok(true))?;
            if read {
                c.waits_no_more(|w| w.hash == about.hash);
            }
            Ok(read)
        });
        match read {
            Ok(read) => Some(read),
            Err(error) if crate::groups::not_now(&error) => None,
            Err(error) => {
                self.waits_no_more(|w| w.hash == about.hash);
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
