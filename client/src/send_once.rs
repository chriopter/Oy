//! A group's messages encrypted once for all of its members (spec 3.4), sent: who gets one, with which key, and what the
//! hub says of it. Each account keeps its entry in the outbox, with the message as a delivery of its own carries it:
//! whatever comes in between, that is what it gets then.

use crate::group_keys::MAY_HAVE;
use crate::state::{hex, Outgoing, SendOnce};
use crate::{decode, encode, expect, passed, sealed, signal};
use crate::{Answer, AppContent, Client, Delivery, Error, Key, Limit, Message, Result, Transport};
use libsignal_protocol::{SenderCertificate, SessionStore};
use oyip::net::api::{self, status, GroupSent};
use oyip::seal::control::{self, GroupTag};
use oyip::seal::envelope::{GroupPayload, Plain, GROUP_PAYLOAD};
use std::collections::{BTreeMap, BTreeSet};

/// From how many accounts on a message goes to them at once: for fewer the hubs write more than for one delivery each.
pub(crate) const LEAST: usize = 4;

/// What became of a message to several accounts at once: the entries it is through with, and whether something can go now
/// that could not before.
#[derive(Default)]
pub(crate) struct SentOnce {
    pub taken: Vec<u64>,
    pub changed: bool,
}

impl<C: AppContent> Client<C> {
    /// Whether the hub takes a message for several accounts at once (`group_send` in `/.well-known/yo-hub`; the direct
    /// transport, as `hub_group_size`), for `set_group_send`.
    pub fn hub_group_send(transport: &dyn Transport) -> Result<bool> {
        let response = transport.request("GET", api::FEATURES_PATH, &[], &[]).map_err(Error::Network)?;
        if response.status == status::NOT_FOUND {
            return Ok(false);
        }
        let features: serde_json::Value =
            serde_json::from_slice(&expect(response, status::OK)?.body).map_err(|_| Error::Protocol("a hub answer"))?;
        Ok(features["group_send"] == true)
    }

    /// Whether a group's messages go once for several accounts, as the app read it (`hub_group_send`): saved, so an
    /// extension or a start without a network has it. Never set, or `false` though the hub takes them, only costs more
    /// requests: each account gets its own delivery. `true` though it takes none (any more) costs one: on its `404` the
    /// same message goes to each account at once, and this is off again. So an app asks at each start, once a day while
    /// it runs, and when it goes to another hub.
    pub fn set_group_send(&mut self, on: bool) {
        self.state.group_send = on;
    }

    /// A group's message as it goes out: with this device's sender key while a device that reads them lacks it. The key
    /// is a new one first if it was used for long enough, or a device has it that is not in the group any more.
    pub(crate) fn with_chain(&mut self, tag: &GroupTag, message: Vec<u8>) -> Result<Vec<u8>> {
        let id = crate::groups::group_id_of(&tag.key);
        if !self.enough_read(&id) {
            return Ok(message);
        }
        let Some(group) = self.state.groups.get(&id) else { return Ok(message) };
        let mut devices = BTreeMap::new();
        for user in group.members.iter().filter(|user| **user != self.state.user_id && self.may_have_chain(user)) {
            for device in self.devices_of(user) {
                devices.insert(device.key, self.reads(user, &device.key).filter(|_| self.vouched(user, &device.key)));
            }
        }
        // First, whether those here are still its own.
        self.epoch()?;
        let now = (self.clock)();
        let old = |chain: &crate::state::OwnChain| {
            chain.used >= signal::CHAIN_LENGTH || passed(now, chain.since, signal::CHAIN_MS)
        };
        let given = self.state.chains_given.get(&id);
        if self.state.own_chains.get(&id).is_some_and(old)
            || given.is_some_and(|given| given.0.keys().any(|device| !devices.contains_key(device)))
        {
            self.state.own_chains.remove(&id);
            self.state.chains_given.remove(&id);
        }
        let record = self.own_chain(&id)?.record.clone();
        let given = self.state.chains_given.get(&id);
        let has = |device: &Key, epoch| given.is_some_and(|given| given.0.get(device) == Some(epoch));
        if devices.iter().all(|(device, epoch)| epoch.as_ref().is_none_or(|epoch| has(device, epoch))) {
            return Ok(message);
        }
        let key = signal::chain_key(&record, signal::distribution(&id, &self.state.device_key))?;
        let Some(message) = control::with_sender_key(&message, &key) else { return Ok(message) };
        // Whoever may have it from now on counts for the next new one, also if no answer comes.
        let given = self.state.chains_given.entry(id).or_default();
        for device in devices.into_keys() {
            given.0.entry(device).or_insert(MAY_HAVE);
        }
        Ok(message)
    }

    /// Whether a group's messages can go once at all, and so are worth a key: enough accounts read them, at each device.
    fn enough_read(&self, group: &str) -> bool {
        let Some(of) = self.state.groups.get(group).filter(|_| self.state.group_send) else { return false };
        let read = of.members.iter().filter(|user| {
            let devices = self.devices_of(user);
            **user != self.state.user_id
                && self.may_have_chain(user)
                && !devices.is_empty()
                && devices.iter().all(|d| self.vouched(user, &d.key) && self.reads(user, &d.key).is_some())
        });
        read.count() >= self.least()
    }

    fn least(&self) -> usize {
        #[cfg(any(test, feature = "test-support"))]
        return self.least_at_once;
        #[cfg(not(any(test, feature = "test-support")))]
        LEAST
    }

    /// Whether a member's devices may have this account's sender keys: as they get its messages.
    fn may_have_chain(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|c| !c.blocked && !c.gone && !c.unconfirmed)
    }

    /// Whether every device of a member has this device's sender key for the group.
    fn has_chain(&self, group: &str, user: &str) -> bool {
        let Some(given) = self.state.chains_given.get(group).filter(|_| self.may_have_chain(user)) else {
            return false;
        };
        let devices = self.devices_of(user);
        let has = |device: &Key| self.reads(user, device).is_some_and(|epoch| given.0.get(device) == Some(&epoch));
        !devices.is_empty() && devices.iter().all(|d| self.vouched(user, &d.key) && has(&d.key))
    }

    /// Encrypts a group's message just queued once for those of `queued` (each account with its entry) who have the key.
    /// Its place in the chain is saved before it leaves (`deliveries`).
    pub(crate) fn encrypt_once(&mut self, tag: &GroupTag, message: &[u8], queued: &[(String, u64)]) -> Result<()> {
        let group = crate::groups::group_id_of(&tag.key);
        if !self.state.group_send {
            return Ok(());
        }
        let has: Vec<(String, u64)> = queued.iter().filter(|(user, _)| self.has_chain(&group, user)).cloned().collect();
        if has.len() < self.least() {
            return Ok(());
        }
        let sent_at = Message::<C>::decode(message)?.sent_at_ms;
        let name = signal::distribution(&group, &self.state.device_key);
        let chain = self.own_chain(&group)?;
        let (made, record) = signal::chain_encrypt(&chain.record, name, message)?;
        chain.record = record;
        chain.used += 1;
        for (user, _) in &has {
            let devices = self.devices_of(user).iter().map(|d| d.key).collect();
            if let Some(contact) = self.state.contacts.get_mut(user) {
                contact.sent_devices.insert(sent_at, devices);
            }
        }
        let entries = has.into_iter().map(|(_, seq)| seq).collect();
        self.state.sent_once.push(SendOnce { group, sent_at, message: made, entries });
        self.beside.envelopes_unsaved.set(true);
        Ok(())
    }

    /// Whether an entry of the outbox goes with a message encrypted once.
    pub(crate) fn goes_once(&self, seq: u64) -> bool {
        self.state.sent_once.iter().any(|once| once.entries.contains(&seq))
    }

    /// These entries get deliveries of their own.
    fn go_alone(&mut self, entries: &[u64]) {
        if self.state.sent_once.iter().any(|once| once.entries.iter().any(|seq| entries.contains(seq))) {
            self.state.sent_once.iter_mut().for_each(|once| once.entries.retain(|seq| !entries.contains(seq)));
            self.state.sent_once.retain(|once| !once.entries.is_empty());
        }
    }

    /// Before what waits goes: who can no longer get a message encrypted once gets a delivery of their own, and what is
    /// not in the outbox any more is forgotten.
    pub(crate) fn settle_once(&mut self) -> Result<()> {
        if self.state.sent_once.is_empty() {
            return Ok(());
        }
        // A copied state has none of them any more.
        self.epoch()?;
        let mut alone = Vec::new();
        for once in &self.state.sent_once {
            for seq in &once.entries {
                let item = self.state.outbox.iter().find(|item| item.seq == *seq);
                let goes = item.is_some_and(|item| {
                    !item.as_request
                        && item.audience.is_empty()
                        && self.still_in_group(item)
                        && !self.missing_session(&item.user, &[])
                        && self.has_chain(&once.group, &item.user)
                        && self.endorsement(&once.group, &item.user).is_some()
                });
                if !goes || !self.state.group_send {
                    alone.push(*seq);
                }
            }
        }
        self.go_alone(&alone);
        Ok(())
    }

    /// The delivery of a message encrypted once to these accounts (each with its entry).
    pub(crate) fn delivery_once(
        &self,
        once: &SendOnce,
        to: Vec<(String, u64)>,
        certificate: &SenderCertificate,
    ) -> Result<Delivery> {
        let mut devices = Vec::new();
        for (user, _) in &to {
            let contact = self.state.contacts.get(user).ok_or(Error::Protocol("user"))?;
            let identity = signal::identity_of(&contact.account_key)?;
            for device in self.devices_of(user) {
                let address = self.address(user, device.slot)?;
                let session = signal::now(self.records.sessions.load_session(&address)).map_err(signal::signal)?;
                devices.push((address, identity, session.ok_or(Error::Protocol("no session"))?));
            }
        }
        let payload = GroupPayload {
            version: GROUP_PAYLOAD,
            device_key: self.state.device_key,
            sent_at: once.sent_at,
            message: once.message.clone().into(),
        };
        let group = crate::state::unhex(&once.group).ok_or(Error::Internal("a group's id"))?;
        let own = crate::identity::account_pair(&self.state.account_secret)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::testing::left_once(&once.message);
        let envelope = sealed::seal_once(certificate, &own, &group, &devices, &encode(&payload))?;
        let users: Vec<&String> = to.iter().map(|(user, _)| user).collect();
        let token = self.token_for(&once.group, &users).ok_or(Error::Protocol("no endorsement"))?;
        let headers =
            vec![(api::HEADER_GROUP_SEND.to_owned(), token), (api::HEADER_URGENT.to_owned(), true.to_string())];
        Ok(Delivery {
            access: None,
            word: false,
            endorsed: true,
            sealed: true,
            seq: 0,
            user: once.group.clone(),
            path: api::GROUP_SEND.to_owned(),
            headers,
            envelope,
            once: to,
        })
    }

    /// The hub's answer to a message for several accounts at once.
    pub(crate) fn delivered_once(&mut self, delivery: &Delivery, answer: Option<Answer>) -> Result<SentOnce> {
        let entries: Vec<u64> = delivery.once.iter().map(|(_, seq)| *seq).collect();
        let mut sent = SentOnce::default();
        let Some(answer) = answer else { return Ok(sent) };
        for (user, _) in &delivery.once {
            self.last_answer.insert(user.clone(), answer.as_ref().map_or(0, |r| r.status));
        }
        // No answer: it may have it, or not. The same goes again.
        let Ok(response) = answer else { return Ok(sent) };
        match response.status {
            status::ACCEPTED => {
                let Ok(GroupSent { back }) = decode(&response.body) else {
                    // Whoever has it already knows it.
                    self.note("no list of who did not get a message".into());
                    self.go_alone(&entries);
                    sent.changed = true;
                    return Ok(sent);
                };
                let back: BTreeMap<String, api::GivenBack> = back.into_iter().map(|b| (hex(&b.user), b)).collect();
                let (again, taken): (Vec<_>, Vec<_>) =
                    delivery.once.iter().partition(|(user, _)| back.contains_key(user));
                sent.taken = taken.iter().map(|(_, seq)| *seq).collect();
                self.go_alone(&entries);
                // What waited behind it goes now too.
                let users: BTreeSet<&String> = delivery.once.iter().map(|(user, _)| user).collect();
                sent.changed =
                    self.state.outbox.iter().any(|item| users.contains(&item.user) && !sent.taken.contains(&item.seq));
                for (user, _) in again {
                    let given = &back[user];
                    match (given.reason, given.devices.first()) {
                        (api::BACK_DEVICES, Some(devices)) => self.take_named(user, devices)?,
                        (api::BACK_OLD, _) => self.reads_no_more(user)?,
                        _ => {}
                    }
                }
            }
            // Switched off, or a hub without it.
            status::NOT_FOUND => {
                self.state.group_send = false;
                self.state.sent_once.clear();
                sent.changed = true;
            }
            // The group's endorsements are not good any more: fetched anew for the next.
            status::FORBIDDEN => {
                if let Some(group) = self.state.groups.get_mut(&delivery.user) {
                    group.endorsed_until = 0;
                }
                self.go_alone(&entries);
                sent.changed = true;
            }
            refused if crate::gone_for_good(refused) => {
                self.note(format!("a message for several at once: {refused}"));
                self.go_alone(&entries);
                sent.changed = true;
            }
            _ => match crate::limit_of(&response) {
                Some(Limit::Recipient(wait)) => {
                    let until = self.monotonic() + wait;
                    self.contact_wait.extend(delivery.once.iter().map(|(user, _)| (user.clone(), until)));
                }
                // Another limit, or hub trouble: the same goes again, in the same order.
                _ => self.limit_holds(&response),
            },
        }
        Ok(sent)
    }

    /// An account's devices as the hub names them now.
    fn take_named(&mut self, user: &str, named: &api::Devices) -> Result<()> {
        if crate::validate_roster(&named.devices).is_err() {
            self.note("devices given back that are none".into());
            return Ok(());
        }
        let taken = self
            .read_before_roster(user, &named.devices)
            .and_then(|()| self.take_devices(user, named.account_key, &named.devices, None));
        match taken {
            Err(error) if crate::retryable(&error) => self.note(format!("roster later: {error}")),
            taken => taken?,
        }
        self.lookup_wait.remove(user);
        self.refresh_identity(user);
        Ok(())
    }

    /// The hub says a device of `user` is on a build that does not read them (any more): nobody here says so until heard.
    fn reads_no_more(&mut self, user: &str) -> Result<()> {
        let Some(contact) = self.state.contacts.get_mut(user) else { return Ok(()) };
        let since = contact.reads.iter().filter(|r| r.epoch.is_some()).map(|r| r.at).min();
        contact.reads.clear();
        since.map_or(Ok(()), |since| self.again_since(user, since, None))
    }

    /// What was written to a group since then goes to `user` once more, over the session (to one `device`): the hub may
    /// keep it from a build that does not read it. The same bytes, so who read it shows nothing.
    pub(crate) fn again_since(&mut self, user: &str, since: u64, device: Option<Key>) -> Result<()> {
        self.take_trail(user)?;
        let waiting: BTreeSet<Vec<u8>> =
            self.state.outbox.iter().filter(|item| item.user == user).map(|item| item.plain.clone()).collect();
        let sent = self.state.contacts.get(user).map(|c| c.sent.clone()).unwrap_or_default();
        for message in sent.iter() {
            let Ok(decoded) = Message::<C>::decode(message) else { continue };
            let again = decoded.sent_at_ms >= since && self.both_in(decoded.group.as_ref(), user);
            let plain = encode(&Plain { to: None, content: message.clone().into() });
            if decoded.group.is_some() && again && !waiting.contains(&plain) {
                self.enqueue_with_urgency(user, plain, true);
                self.state.outbox.back_mut().expect("enqueued").audience = device.into_iter().collect();
            }
        }
        Ok(())
    }

    /// A member's device that is gone may have got a key with an answer that never came here.
    pub(crate) fn device_out(&mut self, user: &str, device: Key) {
        let theirs = self.state.groups.iter().filter(|(_, group)| group.members.iter().any(|m| m == user));
        for (id, _) in theirs {
            if let Some(given) = self.state.chains_given.get_mut(id) {
                given.0.entry(device).or_insert(MAY_HAVE);
            }
        }
    }

    /// The hub took an entry over the sessions: if it brought this device's sender key as it is now, those devices have
    /// it.
    pub(crate) fn chain_given(&mut self, item: &Outgoing) {
        let plain = decode::<Plain>(&item.plain).ok().filter(|_| item.device.is_none());
        let Some(plain) = plain else { return };
        let Some(key) = control::sender_key_in(plain.content.as_slice()) else { return };
        let tag = Message::<C>::decode(plain.content.as_slice()).ok().and_then(|m| m.group);
        let Some(group) = tag.map(|tag| crate::groups::group_id_of(&tag.key)) else { return };
        let name = signal::distribution(&group, &self.state.device_key);
        let now = self.state.own_chains.get(&group).and_then(|chain| signal::chain_key(&chain.record, name).ok());
        if now.and_then(|now| signal::chain_id(&now)).is_none_or(|id| signal::chain_id(&key) != Some(id)) {
            return;
        }
        let to = item.made_for.iter().filter(|key| item.audience.is_empty() || item.audience.contains(key));
        let given: Vec<_> = to.filter_map(|key| self.reads(&item.user, key).map(|epoch| (*key, epoch))).collect();
        if !given.is_empty() {
            self.state.chains_given.entry(group).or_default().0.extend(given);
        }
    }

    /// A message to be sent again as it goes to one device: a group's with this device's sender key as it is now, for
    /// that device asked for it. Without it to who may not have it now: what is held back goes once that ends.
    pub(crate) fn again_with_chain(
        &mut self,
        user: &str,
        message: Vec<u8>,
        tag: Option<&GroupTag>,
        device: Key,
    ) -> Vec<u8> {
        let Some(group) = tag
            .map(|tag| crate::groups::group_id_of(&tag.key))
            .filter(|group| self.enough_read(group) && self.may_have_chain(user))
        else {
            return message;
        };
        let name = signal::distribution(&group, &self.state.device_key);
        let key = self.state.own_chains.get(&group).and_then(|chain| signal::chain_key(&chain.record, name).ok());
        let Some(key) = key else { return message };
        self.state.chains_given.entry(group).or_default().0.entry(device).or_insert(MAY_HAVE);
        // Not the key it may have gone with.
        let message = control::without_sender_key(&message).unwrap_or(message);
        control::with_sender_key(&message, &key).unwrap_or(message)
    }
}
