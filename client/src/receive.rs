use super::*;
use oyip::seal::control::{self, Control};
use std::collections::VecDeque;

/// How long the inbox is not asked again after `Error::InboxBusy`.
pub(crate) const INBOX_BUSY_MS: u64 = 2_000;

/// `ask`: whether messages are missing (`missed=1`, answered `status::MISSED`); a hub from before takes no notice.
pub(super) fn inbox_path(wait: u64, ask: bool) -> String {
    let split = if wait == 0 { "&split=1" } else { "" };
    format!("{}{split}{}", api::inbox_path(wait), asking(ask))
}

fn asking(ask: bool) -> &'static str {
    match ask {
        true => "&missed=1",
        false => "",
    }
}

/// Told that messages are missing, the hub's word for it counts again only after this.
const MISSED_AGAIN_MS: u64 = 10 * 60_000;

/// How often this account's key goes back at most to a contact who writes identified.
const KEY_BACK_MS: u64 = 60_000;

/// The account key an opened envelope names, if it can be read: nothing says yet that it is from them.
fn sender_of(opened: &[u8]) -> Option<Key> {
    opened.get(16..).and_then(|p| decode::<Payload>(p).ok()).map(|p| p.account_key)
}

impl<C: AppContent> Client<C> {
    /// Fetches and processes the inbox until it is empty. Transport failures stop it with nothing lost.
    pub(super) fn receive_all(&mut self, wait_s: u64) -> Result<()> {
        self.receive_pages(wait_s, false).map(|_| ())
    }

    /// `receive_all`, or with `one` a single full answer: whether there is more.
    pub(super) fn receive_pages(&mut self, wait_s: u64, one: bool) -> Result<bool> {
        self.storage_fetched()?;
        // What the hub would send again otherwise.
        if self.line.is_none() {
            self.acknowledge_inbox()?;
        }
        let mut wait = wait_s;
        loop {
            let (response, time) = self.fetch_inbox(&inbox_path(wait, self.asks_missed()))?;
            let (more, ids) = self.inbox(response, time, true)?;
            self.received_ids.extend(ids);
            if !more {
                // Groups the inbox named a newer revision of: from the hub now, so their held Yos show.
                if !self.guest_late() {
                    self.refresh_groups_quietly();
                }
                return Ok(false);
            }
            if one {
                return Ok(true);
            }
            wait = 0;
        }
    }

    /// The hub's "no" to an inbox request. One that names no limit is about the requests under way: nothing else waits.
    fn inbox_refused(&mut self, response: &Response) -> Error {
        if !matches!(limit_of(response), Some(Limit::All(_))) {
            return refused(response);
        }
        self.inbox_busy_until = self.monotonic() + INBOX_BUSY_MS;
        Error::InboxBusy
    }

    fn fetch_inbox(&mut self, path: &str) -> Result<(Response, u64)> {
        if self.inbox_busy_until > self.monotonic() {
            return Err(Error::InboxBusy);
        }
        self.tell_first()?;
        let (headers, mut time) = self.sign("GET", path, &[]);
        let mut response = self.unsigned("GET", path, &headers, &[])?;
        if response.status == status::UNAUTHORIZED {
            // As `signed`: once more, signed anew.
            let (headers, again) = self.sign("GET", path, &[]);
            response = self.unsigned("GET", path, &headers, &[])?;
            (response, time) = (self.signed_again(response)?, again);
        }
        Ok((response, self.asked_at((time, 0)).0))
    }

    /// The storage, fetched once before anything is received, so its blocks hold from the first message on. Read again if
    /// that is still due after a new key: another device may have blocked somebody whom this one gave it to.
    pub(super) fn storage_fetched(&mut self) -> Result<()> {
        self.read_what_is_due()?;
        if self.state.storage_fetched {
            return Ok(());
        }
        match self.sync_storage() {
            Err(error) if retryable(&error) || error == Error::Replaced => Err(error),
            Err(error) => {
                self.drop_one(format!("storage: {error}"));
                self.state.storage_fetched = true;
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// Processes one inbox answer to a request signed at `requested_at` and acknowledges it; `true` when the hub has
    /// more. The answer may be older than the state: seen envelopes are skipped, an older prekey count ignored. With
    /// `later`, a complete answer is neither saved nor acknowledged here: its ids are returned for `sync_end`.
    pub(super) fn inbox(&mut self, response: Response, requested_at: u64, later: bool) -> Result<(bool, Vec<u64>)> {
        let partial = response.status == 206;
        self.beside.inbox_read_at = None;
        let (local_full, mut ids) = self.inbox_batch(response, requested_at, later)?;
        let all_left = self.all_left;
        if !partial {
            if all_left {
                self.received_ids.extend(ids);
                return Err(Error::InboxBusy);
            }
            self.inbox_read(local_full)?;
            return Ok((local_full, ids));
        }
        if self.guest_late() {
            self.guest_left = true;
            return Ok((false, ids));
        }
        let followup = self
            .fetch_inbox(&format!("{}&split=2{}", api::inbox_path(0), asking(self.asks_missed())))
            .and_then(|(answer, time)| self.inbox_batch(answer, time, later));
        let (peer_full, peer_ids) = match followup {
            Ok(batch) => batch,
            Err(error) => {
                // A passing failure still hands out the local batch once it is saved.
                self.received_ids.extend(ids);
                return Err(error);
            }
        };
        ids.extend(peer_ids);
        let more = local_full || peer_full;
        if !more && (all_left || self.all_left) {
            // What a guest was woken for may be in the other half: shown, and the next call ends so.
            if self.guest_events.is_some() && self.news(&ids) {
                self.guest_left = true;
                return Ok((false, ids));
            }
            self.received_ids.extend(ids);
            return Err(Error::InboxBusy);
        }
        self.inbox_read(more)?;
        if more && !ids.is_empty() {
            // The shorter half also has to advance before asking for another page.
            self.persist()?;
            return Ok((self.ack(ids)?, Vec::new()));
        }
        Ok((more, ids))
    }

    /// The inbox is read to its end (nothing `more`, on this node or the others, nothing parked): what waited in vain for
    /// something in it ends (`settle`).
    pub(crate) fn inbox_read(&mut self, more: bool) -> Result<()> {
        if more || self.guest_events.is_some() || !self.state.deferred.is_empty() {
            return Ok(());
        }
        self.beside.inbox_read_at = Some(self.monotonic());
        let forgotten = self.forget_gone_in_time();
        match self.settle() || forgotten {
            true => self.persist(),
            false => Ok(()),
        }
    }

    /// Whether one of these inbox ids is taken for the first time while lookups are held (`taken_ids`).
    fn news(&mut self, ids: &[u64]) -> bool {
        ids.iter().filter(|id| self.taken_ids.insert(**id)).count() > 0
    }

    fn inbox_batch(&mut self, response: Response, requested_at: u64, later: bool) -> Result<(bool, Vec<u64>)> {
        self.all_left = false;
        if self.lookups_held().is_ok() {
            self.taken_ids.clear();
        }
        let received = self.receive_batch(response, requested_at, later);
        // However it ended, what is parked is the state's again.
        if !self.parked.is_empty() {
            self.state.deferred = std::mem::take(&mut self.parked);
        }
        // Read to its end, it says nothing for the next one, though that may read the same.
        if !received.as_ref().is_err_and(line::is_closed) {
            self.refreshed = Default::default();
        }
        received
    }

    fn receive_batch(&mut self, response: Response, requested_at: u64, later: bool) -> Result<(bool, Vec<u64>)> {
        if !matches!(response.status, status::OK | status::MISSED | 206) {
            return Err(self.inbox_refused(&response));
        }
        // It answers again: what waited for the inbox goes on at once.
        self.inbox_busy_until = 0;
        self.missed |= response.status == status::MISSED && self.asks_missed();
        let inbox: api::Inbox = decode(&response.body)?;
        self.beside.refused_until_read.clear();
        if requested_at > self.prekeys_known_ms {
            self.state.prekeys.left = inbox.prekeys_left;
            self.prekeys_known_ms = requested_at;
        }
        let full = inbox.items.len() >= MAX_INBOX_FETCH;
        // A guest takes in one answer a call, never page after page: it calls again for the rest (`inbox_more`).
        let guest = self.guest_events.is_some();
        self.guest_left |= guest && full;
        let mut done = Vec::new();
        let mut stopped = None;
        let mut room = Ok(());
        // Parked payloads go first; after one is parked again, its sender's next ones are too, keeping their order.
        // They stay out of the state while the batch is received: each envelope's transaction copies the state.
        // A sender is parked by its account key only once one of its messages opened (or a key no contact here has,
        // whose first message waits for its lookup): a payload names any account it likes, and a forgery naming a
        // contact must never hold back the contact's own messages (spec 3.2).
        let mut kept: BTreeSet<Key> = BTreeSet::new();
        let waited = self.state.waiting.clone();
        // Known on from an earlier round on this very answer, as far as that one stands.
        let answer = sha256(&response.body);
        if self.line.is_none() || self.refreshed.0 != answer {
            self.refreshed = (answer, BTreeSet::new());
        }
        let mut refreshed = self.refreshed.1.clone();
        let mut parked = VecDeque::new();
        // All of them until each is tried: a save on the way has those tried too, seen before if they come again.
        self.parked = self.state.deferred.clone();
        for payload in std::mem::take(&mut self.state.deferred) {
            let sender = sender_of(&payload);
            // Nobody asks the hub now who a stranger is: not tried in vain, one by one.
            // Their next ones wait behind it, though the limit may end meanwhile.
            let kept_already = sender.is_some_and(|s| kept.contains(&s));
            if kept_already || self.lookups_held().is_err() && sender.is_some_and(|s| self.parks_by(&s, false)) {
                kept.extend(sender);
                parked.push_back(payload);
                continue;
            }
            let mut verified = false;
            self.received_ms = self.parked_at(&payload);
            let received = self.receive(&payload, &mut refreshed, &mut verified);
            self.received_ms = None;
            match received {
                Ok(()) => {}
                Err(error) if crate::groups::not_now(&error) => {
                    kept.extend(sender.filter(|s| self.parks_by(s, verified)));
                    parked.push_back(payload)
                }
                Err(error) => self.drop_one(error.to_string()),
            }
            self.bound_guest_events();
        }
        self.parked = parked;
        // Left at the hub, not acknowledged: which, and whose next ones stay there too, keeping their order.
        let ids: Vec<u64> = inbox.items.iter().map(|item| item.id).collect();
        let (mut left, mut left_of) = (BTreeSet::new(), BTreeSet::new());
        let mut items = inbox.items.into_iter();
        for item in items.by_ref() {
            if self.told_already(item.id) {
                continue;
            }
            if guest && done.len() >= GUEST_BATCH {
                if self.guest_late() {
                    // Saved by the caller, acknowledged with the next sync, if there is one: else they come again.
                    self.guest_left = true;
                    return Ok((false, done));
                }
                self.persist()?;
                if !self.ack(std::mem::take(&mut done))? {
                    return Err(Error::Network("not acknowledged".into()));
                }
            }
            // It showed a key this account had before (spec 3.3): only a friend's new key is taken of it.
            if let Some(envelope) = item.envelope.as_slice().strip_prefix(&[oyip::seal::envelope::EARLIER]) {
                match self.receive_earlier(envelope, item.received_ms) {
                    Err(error) if crate::groups::not_now(&error) => {
                        stopped = Some(error);
                        break;
                    }
                    _ => done.push(item.id),
                }
                continue;
            }
            if item.envelope.as_slice().first() == Some(&oyip::seal::envelope::KEPT_ONCE) {
                if room.is_ok() && self.hold_full() && !self.guest_late() {
                    room = self.fetch_held().or_else(|error| if self.hold_full() { Err(error) } else { Ok(()) });
                }
                match self.receive_once(item.envelope.as_slice(), item.received_ms) {
                    Err(error) if Self::no_room(&error) => {
                        stopped = Some(std::mem::replace(&mut room, Ok(())).err().unwrap_or(error));
                        break;
                    }
                    Err(error) if crate::groups::not_now(&error) => {
                        stopped = Some(error);
                        break;
                    }
                    Err(error) => self.drop_one(error.to_string()),
                    Ok(()) => {}
                }
                self.bound_guest_events();
                done.push(item.id);
                continue;
            }
            // Not sealed to this account, or its sender certificate was not good when the hub took it (spec 4.1).
            let payload = match self.open(item.envelope.as_slice(), item.received_ms) {
                Ok(payload) => payload,
                Err(error) => {
                    self.drop_one(error.to_string());
                    done.push(item.id);
                    continue;
                }
            };
            let sender = sender_of(&payload);
            if sender.is_some_and(|s| kept.contains(&s)) && self.proven(&payload) {
                let behind = sender.is_some_and(|s| left_of.contains(&s));
                if self.parks(payload, item.received_ms, behind) {
                    done.push(item.id);
                } else {
                    left_of.extend(sender);
                    left.insert(item.id);
                }
                continue;
            }
            // No room for one more group Yo: the groups of those held are fetched before the next envelope is read, so
            // none is read twice. None of them to be had: not asked again for this answer of the inbox.
            if room.is_ok() && self.hold_full() && !self.guest_late() {
                room = self.fetch_held().or_else(|error| if self.hold_full() { Err(error) } else { Ok(()) });
            }
            let mut verified = false;
            self.receiving = Some(item.id);
            self.received_ms = Some(item.received_ms);
            let received = self.receive(&payload, &mut refreshed, &mut verified);
            (self.receiving, self.received_ms) = (None, None);
            match received {
                // A group Yo and still no room, whatever the reason: it stays at the hub.
                Err(error) if Self::no_room(&error) => {
                    stopped = Some(std::mem::replace(&mut room, Ok(())).err().unwrap_or(error));
                    break;
                }
                Ok(()) => {}
                // A lookup limit for this sender: its envelopes are parked here and acknowledged, so what comes after
                // them is read and received (no envelope holds up the inbox). No room: they stay at the hub.
                Err(Error::Refused(status::RATE_LIMITED)) => {
                    let behind = sender.filter(|s| self.parks_by(s, verified));
                    kept.extend(behind);
                    if !self.parks(payload, item.received_ms, false) {
                        left_of.extend(behind);
                        left.insert(item.id);
                        continue;
                    }
                }
                // Not this envelope's fault (the network, this device refused or replaced, the state not readable now):
                // it stays at the hub and is read again next time.
                Err(error) if crate::groups::not_now(&error) => {
                    stopped = Some(error);
                    break;
                }
                Err(error) => self.drop_one(error.to_string()),
            }
            self.bound_guest_events();
            done.push(item.id);
        }
        self.state.deferred = std::mem::take(&mut self.parked);
        self.note_parked();
        // What was left comes again with the next page, in front of what is new. A page of nothing new ends the reading
        // for now (`inbox`), as does each until lookups are to be had again.
        if !left.is_empty() && stopped.is_none() {
            let taken: Vec<u64> = ids.into_iter().filter(|id| !left.contains(id)).collect();
            self.all_left = !self.news(&taken);
        }
        let full = !self.all_left && (full || !left.is_empty());
        self.guest_left |= guest && full;
        // The sender key some wait for may have come with this answer, behind them.
        let known = self.know_waiting();
        let changed = self.retry_waiting(waited, !full && left.is_empty() && stopped.is_none()) || known;
        // What those after it need is asked with what one stopped at.
        if stopped.as_ref().is_some_and(line::is_closed) {
            self.ask_senders(items);
        }
        if changed && done.is_empty() {
            self.persist()?;
        }
        if later && !full && stopped.is_none() {
            return Ok((false, done));
        }
        if guest && stopped.is_none() && self.guest_late() {
            return Ok((false, done));
        }
        if !done.is_empty() {
            // Saved before the hub may forget: what was processed must survive a crash right after the ack.
            self.persist()?;
            if !self.ack(done)? && stopped.is_none() {
                return Ok((false, Vec::new()));
            }
        }
        match stopped {
            Some(error) => Err(error),
            None => Ok((full && !guest, Vec::new())),
        }
    }

    /// Notes the lookups the strangers among `items` need: the round is taken back, nothing of this stays.
    fn ask_senders(&mut self, items: impl Iterator<Item = api::InboxItem>) {
        for item in items {
            let Ok(payload) = self.open(item.envelope.as_slice(), item.received_ms) else { continue };
            let Some(key) = sender_of(&payload).filter(|key| self.parks_by(key, false)) else { continue };
            if self.lookups_held().is_ok() {
                let _ = self.lookup(&Handle::account_key(&key), 0, Vec::new());
            }
        }
    }

    /// A guest holds at most `GUEST_EVENTS` events for the app (an app not opened for long), so its state stays bounded.
    /// Past them the oldest Yos go first: who wrote for the first time, a group or a key that changed is told once only,
    /// and an app that never heard of a new chat has no row for it. The newest Yo stays: it is always read and shown.
    pub(super) fn bound_guest_events(&mut self) {
        let Some(returned) = self.guest_events else { return };
        let over = self.state.events.len().saturating_sub(GUEST_EVENTS);
        if over == 0 {
            return;
        }
        let is_yo = |event: &Event<C>| matches!(event, Event::Message { .. } | Event::GroupMessage { .. });
        let mut yos = over.min(self.state.events.iter().filter(|e| is_yo(e)).count().saturating_sub(1));
        let mut others = over - yos;
        let lost = yos > 0;
        let (mut at, mut gone_returned) = (0, 0);
        self.state.events.retain(|event| {
            let left = if is_yo(event) { &mut yos } else { &mut others };
            let goes = *left > 0;
            if goes {
                *left -= 1;
                gone_returned += usize::from(at < returned);
            }
            at += 1;
            !goes
        });
        self.guest_events = Some(returned - gone_returned);
        // The app tells of them: a guest cannot.
        self.state.missed_due |= lost;
        self.dropped += over as u64;
        self.note(format!("{over} events held for the app, too many waiting"));
    }

    /// Whether a sender's next payloads are parked behind one of theirs: its message opened, or no contact here has
    /// the key it names (its first message waits for a lookup, and so do the ones after it).
    fn parks_by(&self, account_key: &Key, verified: bool) -> bool {
        verified
            || (*account_key != self.my_account_key() && self.state.contacts.find(&Ix::Key(*account_key)).is_none())
    }

    /// Whether an envelope may wait behind a parked one of the account it names: its certificate names it (`open`), its
    /// copy opens, or the account is no contact's nor this one. Else anyone may have made it, and it goes the way of any (`receive`).
    pub(super) fn proven(&mut self, opened: &[u8]) -> bool {
        let Some((certified, payload)) = opened.split_at_checked(16) else { return false };
        let Ok(payload) = decode::<Payload>(payload) else { return false };
        let known = match certified == [0; 16] {
            true if payload.account_key == self.my_account_key() => Some(self.state.user_id.clone()),
            true => self.state.contacts.find(&Ix::Key(payload.account_key)).map(|(user, _)| user),
            false => None,
        };
        let Some(user) = known else { return true };
        let copy = payload.copies.iter().find(|c| c.device_key == self.state.device_key);
        let (Some(copy), Ok(address)) = (copy, self.address(&user, payload.device_id)) else { return false };
        self.opens(&address, &payload.account_key, copy.kind, copy.message.as_slice()).unwrap_or(false)
    }

    /// An opened envelope with only this device's copy left, the one `receive` reads.
    fn for_this_device(&self, opened: Vec<u8>) -> Vec<u8> {
        let Some((certified, payload)) = opened.split_at_checked(16) else { return opened };
        let Ok(mut payload) = decode::<Payload>(payload) else { return opened };
        payload.copies.retain(|c| c.device_key == self.state.device_key);
        [certified, &encode(&payload)].concat()
    }

    /// Parks an envelope's payload that cannot be read now. `false`: it stays at the hub, not acknowledged, for there is
    /// no room (`leaves`) or it is `behind` one of its sender's that stays. One parked already came again because the
    /// hub did not hear so: it takes no second place.
    fn parks(&mut self, payload: Vec<u8>, received_ms: u64, behind: bool) -> bool {
        let payload = self.for_this_device(payload);
        if self.parked_at(&payload).is_some() {
            return true;
        }
        if behind || self.leaves(&payload) {
            return false;
        }
        self.park(payload, received_ms);
        true
    }

    /// Whether a payload stays at the hub: only a `429` keeps lookups from it, and there is no room to park it. Not once
    /// they are refused for `REFUSED_MS`: then `park` drops.
    fn leaves(&self, payload: &[u8]) -> bool {
        let refused = self.state.lookups_refused;
        self.lookups_held().is_err()
            && !refused.is_some_and(|(since, last, times)| times >= REFUSED_TIMES && last >= since + REFUSED_MS)
            && (self.parked.len() >= DEFERRED
                || self.parked.iter().map(Vec::len).sum::<usize>() + payload.len() > DEFERRED_BYTES)
    }

    /// Parks a payload for a later sync (`State::deferred`), so the inbox never stops behind it. Past `DEFERRED` the
    /// sender with the most parked (or the most bytes, past those) loses their oldest, a contact only when no stranger
    /// has any; the app is told (`lose_one`).
    pub(crate) fn park(&mut self, payload: Vec<u8>, received_ms: u64) {
        let payload = self.for_this_device(payload);
        if self.parked_at(&payload).is_none() {
            self.state.deferred_at.push((sha256(&payload), received_ms));
        }
        self.parked.push_back(payload);
        loop {
            let many = self.parked.len() > DEFERRED;
            if !many && self.parked.iter().map(Vec::len).sum::<usize>() <= DEFERRED_BYTES {
                return;
            }
            let senders: Vec<Option<Key>> = self.parked.iter().map(|p| sender_of(p)).collect();
            let mut held: BTreeMap<Option<Key>, usize> = BTreeMap::new();
            for (sender, payload) in senders.iter().zip(&self.parked) {
                *held.entry(*sender).or_default() += if many { 1 } else { payload.len() };
            }
            let mut most: Vec<(Option<Key>, usize)> = held.into_iter().collect();
            most.sort_by_key(|(_, held)| std::cmp::Reverse(*held));
            // Looked up one by one from the top: mostly the first is a stranger.
            let stranger = most.iter().find(|(s, _)| s.is_none_or(|s| self.parks_by(&s, false)));
            let Some((loses, _)) = stranger.or(most.first()) else { return };
            let Some(at) = senders.iter().position(|s| s == loses) else { return };
            self.parked.remove(at);
            self.lose_one("a parked message, too many waiting for a lookup".into());
        }
    }

    /// Whether to ask the hub if messages are missing: not while the app is still to be told (the hub answers that at
    /// once, so a listener would ask without a pause), nor just after (another node may say so a moment longer). A guest
    /// never: it cannot tell anybody, that is the app's.
    pub(super) fn asks_missed(&self) -> bool {
        self.guest_events.is_none()
            && !self.missed()
            && self.missed_told.is_none_or(|at| passed(self.monotonic(), at, MISSED_AGAIN_MS))
    }

    /// Whether `take_missed` has something to say: asks nobody. Never a guest, which cannot tell anybody. What is lost
    /// just after it was told is told with the next: not once for each part of a long inbox.
    pub fn missed(&self) -> bool {
        self.guest_events.is_none()
            && (self.missed
                || self.state.missed_due
                    && self.missed_told.is_none_or(|at| passed(self.monotonic(), at, MISSED_AGAIN_MS)))
    }

    /// Whether messages are missing at this device (it was off for a long time: spec 3.2), since it was last
    /// told: true once, for the app to say so. Nobody knows which or whose. The hub forgets it before this returns true;
    /// not reached, the app is told with a later call, also after a restart.
    pub fn take_missed(&mut self) -> Result<bool> {
        match self.take_missed_begin()? {
            Some(word) => {
                let answer = word.send();
                self.take_missed_end(answer)
            }
            None => Ok(false),
        }
    }

    /// `take_missed` for a client shared behind a lock: what is missing is saved as not told yet, and the caller sends
    /// the word to the hub without the lock, its answer then to `take_missed_end`. `None`: nothing to tell.
    pub fn take_missed_begin(&mut self) -> Result<Option<MissedWord>> {
        if !self.missed() {
            return Ok(None);
        }
        if !self.state.missed_due {
            self.state.missed_due = true;
            // No room on the disk: told all the same, only a restart before that may lose it.
            self.state.missed_due = self.persist().is_ok();
        }
        let (headers, _) = self.sign("DELETE", api::INBOX_MISSED, &[]);
        Ok(Some(MissedWord { transport: self.transport.clone(), headers }))
    }

    /// The hub's answer to `take_missed_begin`'s word: true once, the app says it now.
    pub fn take_missed_end(&mut self, answer: std::result::Result<Response, String>) -> Result<bool> {
        let response = answer.map_err(Error::Network)?;
        self.signed_answer(&response);
        if response.status != status::NO_CONTENT {
            return Err(refused(&response));
        }
        if !self.missed() {
            return Ok(false);
        }
        if std::mem::take(&mut self.state.missed_due) {
            if let Err(error) = self.persist() {
                // Still saved as not told: said once that can be saved, not at every start.
                self.state.missed_due = true;
                return Err(error);
            }
        }
        (self.missed, self.missed_told) = (false, Some(self.monotonic()));
        Ok(true)
    }

    /// Acknowledges inbox ids saved as processed; `false` when the ack did not arrive (the hub repeats, they are seen).
    pub(super) fn ack(&mut self, ids: Vec<u64>) -> Result<bool> {
        if self.line.is_some() {
            return self.tell_later(ids).map(|()| true);
        }
        match self.signed("POST", api::INBOX_ACK, &encode(&api::Ack { ids })) {
            Ok(response) if response.status == status::NO_CONTENT => Ok(true),
            Ok(response) if response.status == status::GONE => Err(Error::Replaced),
            _ => Ok(false),
        }
    }

    /// Acknowledges what `sync_end` received and saved (`unacked`).
    pub(super) fn acknowledge_inbox(&mut self) -> Result<()> {
        if !self.unacked.is_empty() {
            let ids = std::mem::take(&mut self.unacked);
            self.ack(ids)?;
        }
        Ok(())
    }

    /// Marks a session message as processed: its hash, whatever envelope it came in.
    pub(super) fn remember(&mut self, message: &[u8]) {
        self.remember_hash(sha256(message));
    }

    pub(crate) fn remember_hash(&mut self, hash: Key) {
        self.state.seen.push_back(hash);
        if self.state.seen.len() > SEEN {
            self.state.seen.pop_front();
        }
    }

    /// Whether the hub now lists the payload's device of `user` at its number under its account key (one lookup), the
    /// device then taken in. `unpinned`: a sender pinned only then.
    pub(super) fn hub_lists(&mut self, user: &str, payload: &Payload, unpinned: Option<&Unpinned>) -> Result<bool> {
        let (found, username) =
            match self.lookup(&Handle::user(&user_bytes(user)?), api::LOOKUP_LATE, vec![payload.device_key]) {
                Ok(found) => found,
                Err(Error::NoSuchAccount) => return Ok(false),
                Err(error) => return Err(error),
            };
        let listed = found.account_key == payload.account_key
            && found.devices.iter().any(|d| d.key == payload.device_key && d.id == payload.device_id);
        if !listed {
            return Ok(false);
        }
        let username = match unpinned {
            Some(unpinned) => {
                self.pin(user, unpinned.account_key, unpinned.username.clone());
                None
            }
            None => username,
        };
        self.take_devices(user, found.account_key, &found.devices, username)?;
        // The hub's list is not enough (spec 2.6): the account's signed roster must list the device too.
        self.roster_vouches(user, &payload.device_key)
    }

    /// Whether `user`'s signed roster lists device `key` (`vouched`), this account's own roster fetched again first
    /// when it does not (a sibling let in since): content is never taken from a device it does not list (spec 2.6).
    /// An error: not to be had now, so nothing is said of the device.
    pub(super) fn roster_vouches(&mut self, user: &str, key: &Key) -> Result<bool> {
        if !self.vouched(user, key) && user == self.state.user_id {
            match self.follow_vault(false) {
                Err(error) if crate::groups::not_now(&error) => return Err(error),
                Err(error) => self.note(format!("vault: {error}")),
                Ok(()) => {}
            }
        }
        Ok(self.vouched(user, key))
    }

    /// Whether a payload of `device` may make this device look `user` up now: `ROSTER_ASKS` at once a user, then one a
    /// minute, within the day's limit. The same device again only a minute later: what the hub said of it holds that long,
    /// also where its message could not be taken in and is read again with each sync. `opened`: the message opened, so a
    /// device of that account made it; one that did not is anyone's, and spends nothing of what those have.
    pub(super) fn may_ask_roster(&mut self, user: &str, device: &Key, opened: bool) -> bool {
        let now = (self.clock)();
        let asked = if opened { format!("{user}/opened") } else { user.to_owned() };
        let this = format!("{asked}/{}", hex(device));
        // Until when; one further off than a minute is of a clock set back.
        let until = self.state.roster_asked.get(&this).copied().unwrap_or(0);
        if until > now && until <= now + ROSTER_ASK_EVERY_MS {
            return false;
        }
        // When all of them are there again; what a build of before saved (when it asked) is over.
        let whole = self.state.roster_asked.get(&asked).copied().unwrap_or(0).max(now);
        // The clock was set back: nothing waits until it catches up.
        let whole = if whole > now + ROSTER_ASKS * ROSTER_ASK_EVERY_MS { now } else { whole };
        if whole > now + (ROSTER_ASKS - 1) * ROSTER_ASK_EVERY_MS || !self.recovery_lookup(opened) {
            return false;
        }
        self.state
            .roster_asked
            .retain(|asked, at| *at > now || asked.contains(UNANSWERED) && !passed(now, *at, UNANSWERED_KEPT_MS));
        self.state.roster_asked.insert(asked, whole + ROSTER_ASK_EVERY_MS);
        self.state.roster_asked.insert(this, now + ROSTER_ASK_EVERY_MS);
        true
    }

    /// Asks the hub who `user` is now, for a payload of theirs: `None` if it may not be asked (`may`, which counts it).
    /// One the hub gave no answer to (`5xx`, no connection) is none: it counts neither for the minute nor for the day,
    /// and the next goes after a short pause that grows to that minute (`UNANSWERED_MS`), of this user alone: nobody
    /// else's waits for it. What is parked for it waits, as under a lookup limit, and holds up nothing after it. Saved
    /// with the state, so whoever reads it next keeps the pause.
    pub(super) fn ask_roster<T>(
        &mut self,
        user: &str,
        may: impl FnOnce(&mut Self) -> bool,
        ask: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<Option<T>> {
        if self.unanswered(user) {
            return Err(Error::Refused(status::RATE_LIMITED));
        }
        let (now, own) = ((self.clock)(), format!("{user}{UNANSWERED}"));
        let tried = self.state.roster_asked.keys().find(|asked| asked.starts_with(&own)).cloned();
        let before = (self.state.roster_asked.clone(), self.state.recovery_lookups);
        if !may(self) {
            return Ok(None);
        }
        let told = ask(self);
        match &told {
            // Asked once the round is taken back.
            Err(error) if crate::line::is_closed(error) => {}
            Err(Error::Network(_) | Error::Refused(500..)) => {
                (self.state.roster_asked, self.state.recovery_lookups) = before;
                let asked = &mut self.state.roster_asked;
                let times = tried.and_then(|tried| {
                    asked.remove(&tried);
                    tried[own.len()..].parse::<usize>().ok()
                });
                let times = times.map_or(0, |times| times + 1).min(UNANSWERED_MS.len() - 1);
                // Up to a quarter sooner: not all at once.
                let pause = |ms: u64| now + ms - u64::from_le_bytes(crate::identity::random()) % (ms / 4);
                asked.insert(format!("{own}{times}"), pause(UNANSWERED_MS[times]));
            }
            Err(_) => {}
            Ok(_) => self.state.roster_asked.retain(|asked, _| !asked.starts_with(&own)),
        }
        told.map(Some)
    }

    /// Whether the hub gave no answer when `user` was asked after, and the pause is not over.
    fn unanswered(&self, user: &str) -> bool {
        let (now, own) = ((self.clock)(), format!("{user}{UNANSWERED}"));
        let mut pauses = self.state.roster_asked.iter().filter(|(asked, _)| asked.starts_with(&own));
        // One further off than the longest pause is of a clock set back.
        pauses.any(|(_, at)| *at > now && *at <= now + ROSTER_ASK_EVERY_MS)
    }

    /// In how many ms what is parked for a lookup (`State::deferred`) is worth another try: no sync waits longer, and an
    /// app that sleeps wakes for it; with nothing parked, also when a friend's new key is (`key_due`). None: neither.
    pub fn deferred_due(&self) -> Option<u64> {
        let waiting = self.waiting_due();
        // Not beside those parked: who waits for them asks for nothing sooner than the hub said.
        if self.state.deferred.is_empty() {
            return waiting.into_iter().chain(self.key_due()).min();
        }
        let parked = self.parked_due();
        Some(waiting.map_or(parked, |ms| ms.min(parked)))
    }

    fn parked_due(&self) -> u64 {
        let (now, day) = ((self.clock)(), 24 * crate::HOUR_MS);
        // The time the hub named itself: unknown senders wait no longer, whatever is left of the day's own lookups.
        if let Err(Error::Limited(wait)) = self.lookups_held() {
            return wait.max(1000);
        }
        let (spent_on, spent) = self.state.recovery_lookups;
        if spent_on == now / day && spent >= self.recovery_lookups_per_day {
            return day - now % day;
        }
        // The hub gave no answer: again after its pause.
        let unanswered = self.state.roster_asked.iter().filter(|(asked, _)| asked.contains(UNANSWERED));
        let unanswered =
            unanswered.map(|(_, at)| at.saturating_sub(now)).filter(|ms| (1..=ROSTER_ASK_EVERY_MS).contains(ms));
        if let Some(wait) = unanswered.min() {
            return wait.max(1000);
        }
        let users = self.state.roster_asked.iter().filter(|(asked, _)| asked.ends_with("/opened"));
        let next = users.map(|(_, whole)| whole.saturating_sub(now + (ROSTER_ASKS - 1) * ROSTER_ASK_EVERY_MS));
        // None: the network, most likely.
        next.filter(|ms| *ms > 0).min().unwrap_or(ROSTER_ASK_EVERY_MS).clamp(1000, ROSTER_ASK_EVERY_MS)
    }

    /// The sender of an envelope that opened and was taken in, if known without a name (a group's member): the hub is
    /// asked once per process who it is, so its Yos say who they are from; a failed lookup is asked again on the next.
    pub(super) fn learn_name(&mut self, opened: &[u8]) {
        let Some(payload) = opened.get(16..).and_then(|p| decode::<Payload>(p).ok()) else { return };
        let account_key = payload.account_key;
        let sender = self.state.contacts.find(&Ix::Key(account_key));
        let Some((user, _)) = sender.filter(|(_, c)| c.handles.is_empty()) else { return };
        let user = user.as_str();
        if !self.names_asked.insert(user.to_owned()) {
            return;
        }
        let Ok(id) = user_bytes(user) else { return };
        match self.asking(|c| c.lookup(&Handle::user(&id), 0, Vec::new())) {
            Ok((found, Some(username))) if found.account_key == account_key => self.take_handle(user, username),
            Ok(_) => {}
            Err(error) => {
                self.names_asked.remove(user);
                self.note(format!("name of a member: {error}"));
            }
        }
    }

    /// Today's lookups for recovery: a new day begins with none.
    pub(crate) fn day_of_lookups(&mut self) -> &mut (u64, u32) {
        let day = (self.clock)() / (24 * 3600 * 1000);
        if self.state.recovery_lookups.0 != day {
            self.state.recovery_lookups = (day, 0);
        }
        &mut self.state.recovery_lookups
    }

    /// Takes one of the day's lookups for recovery, if one is left: half of them are only for messages that `opened`.
    pub(super) fn recovery_lookup(&mut self, opened: bool) -> bool {
        self.day_of_lookups();
        let most = self.recovery_lookups_per_day;
        if self.state.recovery_lookups.1 >= if opened { most } else { most.div_ceil(2) } {
            return false;
        }
        self.state.recovery_lookups.1 += 1;
        self.recovers();
        true
    }

    /// Who sent a payload: this account, a contact pinned to the key, or whom the hub says the key is (`Unpinned`,
    /// pinned only once the message opened: anyone can seal a payload naming any account). `None`: no user's key now.
    pub(super) fn sender(&mut self, account_key: Key) -> Result<Option<(String, Option<Unpinned>)>> {
        if account_key == self.my_account_key() {
            return Ok(Some((self.state.user_id.clone(), None)));
        }
        if let Some((user, _)) = self.state.contacts.find(&Ix::Key(account_key)) {
            return Ok(Some((user, None)));
        }
        // Someone writing first, or a contact a rolled-back state forgot; a forger pays a delivery per lookup (4.1).
        // Not while a `429` holds lookups: parked as under one (`receive_batch`).
        if self.lookups_held().is_err() {
            return Err(Error::Refused(status::RATE_LIMITED));
        }
        let asked = self.asking(|c| c.lookup(&Handle::account_key(&account_key), 0, Vec::new()));
        self.sender_told = match &asked {
            Ok(_) | Err(Error::NoSuchAccount) => Some(true),
            Err(Error::Limited(_) | Error::Refused(status::RATE_LIMITED)) => Some(false),
            Err(_) => None,
        };
        match asked {
            Ok((found, username)) if found.account_key == account_key => {
                let user = hex(&found.user_id);
                // It has no name: not asked for one again (`learn_name`).
                if username.is_none() {
                    self.names_asked.insert(user.clone());
                }
                // Their page of the storage, if kept unopened: a friend's contact is made from it before anything
                // makes one of them as a stranger's (a link opens no page).
                self.open_page_of(&user);
                Ok(Some((user, Some(Unpinned { account_key, username, roster: found.devices }))))
            }
            Ok(_) | Err(Error::NoSuchAccount) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Opens an envelope (spec 4.1): what `receive` takes is the user its certificate names (16 zero bytes when
    /// identified) and the payload. The certificate must name the payload's device and account key.
    pub(super) fn open(&self, envelope: &[u8], received_ms: u64) -> Result<Vec<u8>> {
        let own = identity::account_pair(&self.state.account_secret)?;
        let opened = sealed::open(&own, envelope, &sealed::roots(&self.trust_roots), received_ms)?;
        let payload: Payload = decode(&opened.payload)?;
        let user = match opened.sender {
            Some((user, device, identity)) => {
                if device != payload.device_id || identity != signal::identity_of(&payload.account_key)? {
                    return Err(Error::Protocol("a sender certificate for another"));
                }
                user
            }
            None => [0; 16],
        };
        Ok([&user[..], &opened.payload].concat())
    }

    /// Processes one opened envelope: the copy for this device, decrypted in the session with its sender's device.
    /// `verified`: its message opened in a session with the account it names (the sender is who it says).
    pub(super) fn receive(&mut self, opened: &[u8], refreshed: &mut BTreeSet<Key>, verified: &mut bool) -> Result<()> {
        let mut checked = None;
        let result = self.atomic(|c| {
            c.receive_opened(opened, refreshed, &mut checked, verified)?;
            #[cfg(any(test, feature = "test-support"))]
            c.received_for_tests()?;
            Ok(())
        });
        // Of the state, so after what an error took back.
        if let Some(told) = self.sender_told.take() {
            self.sender_asked(told);
        }
        // A roster asked is shared, but only with what it told taken in: an envelope that did not commit took that back,
        // and the sender's next ones ask again (`may_ask_roster`, committed or not).
        if result.is_ok() {
            if let Some(key) = checked {
                refreshed.insert(key);
                self.refreshed.1.insert(key);
            }
            if *verified {
                self.learn_name(opened);
            }
        }
        result
    }

    /// Notes that the hub answered who an unknown sender is, or refused with a `429`: one a minute counts, however many
    /// processes ask.
    fn sender_asked(&mut self, answered: bool) {
        if answered {
            self.state.lookups_refused = None;
            return;
        }
        let now = (self.clock)();
        let before = self.state.lookups_refused.filter(|(_, last, _)| !passed(now, *last, REFUSED_KEPT_MS));
        // Asked again after a minute, or a little less by this clock.
        let (since, times) = match before {
            Some((_, last, _)) if !passed(now, last, LOOKUP_LIMIT_WAIT_MS * 3 / 4) => return,
            Some((since, _, times)) => (since, times + 1),
            None => (now, 1),
        };
        self.state.lookups_refused = Some((since, now, times));
    }

    /// An envelope that showed a key this account had before (`envelope::EARLIER`): only type 10, sealed, from a friend's
    /// known device (or a friend none is known of yet: another device of the account added them), if the account accepts
    /// them. Their key is taken and this account's goes back with it, as to any contact who missed it
    /// (`identified_from`). Else an error, and nothing of it stays or is answered.
    fn receive_earlier(&mut self, envelope: &[u8], received_ms: u64) -> Result<()> {
        const NO: Error = Error::Protocol("not a friend's new key, with a key of before");
        let opened = self.open(envelope, received_ms)?;
        let (certified, payload) = opened.split_at_checked(16).ok_or(NO)?;
        let (user, payload) = (hex(certified), decode::<Payload>(payload)?);
        self.atomic(|c| {
            // The contact as the storage has it, or it waits for that.
            if c.state.contacts.get(&user).is_none() || user == c.state.user_id {
                return Err(NO);
            }
            c.page_of_opened(&user)?;
            // Their account key as with any first message; against the one checked on another device, if any (`pin`).
            let new = c.state.contacts.get(&user).is_some_and(|k| k.account_key == [0; 32] && k.devices.is_empty());
            if new {
                c.pin(&user, payload.account_key, None);
            }
            let friend = c.state.contacts.get(&user).is_some_and(|contact| {
                contact.accepted
                    && !contact.blocked
                    && !contact.gone
                    && !contact.unconfirmed
                    && contact.account_key == payload.account_key
            });
            let none = c.devices_of(&user).is_empty();
            if !friend || !none && !c.knows_device(&user, &payload.device_key, payload.device_id) {
                return Err(NO);
            }
            let mine = c.state.device_key;
            let copy = payload.copies.iter().find(|copy| copy.device_key == mine).ok_or(NO)?;
            let bytes = copy.message.as_slice();
            if copy.kind == KIND_PLAINTEXT || c.state.seen.contains(&sha256(bytes)) {
                return Err(NO);
            }
            let address = c.address(&user, payload.device_id)?;
            let message = session_message(copy.kind, bytes)?;
            let plaintext = c.decrypt(&address, &payload.account_key, &message)?.map_err(|_| NO)?;
            let plain: Plain = decode(&plaintext)?;
            let message = Message::<C>::decode(plain.content.as_slice())?;
            let Some(Control::ProfileKey(key)) = message.content.control() else { return Err(NO) };
            if plain.to.is_some() || message.group.is_some() {
                return Err(NO);
            }
            c.remember(bytes);
            let generation = Message::<C>::profile_key_of(plain.content.as_slice()).filter(|(named, _)| *named == key);
            c.received_ms = Some(received_ms);
            c.take_key(&user, key, generation.map_or(0, |(_, generation)| generation), message.sent_at_ms);
            c.received_ms = None;
            // They hold a key of before. Answered this minute with another one than now, that is no answer.
            let generation = c.state.profile_key_gen;
            match c.state.contacts.get_mut(&user) {
                Some(contact) if contact.key_given_gen != generation => contact.key_resent_at = 0,
                // They were given the present one: the hub may have been told of one of before since, by another device
                // that did not know of it. Told again.
                _ => c.key_told_anew(),
            }
            c.identified_from(&user)
        })
    }

    /// Whether a copy opens in the session at `address` with the account key it names, tried and undone: a message
    /// only that account's device can have made (its sessions' keys, or its identity key for a first message).
    fn opens(&mut self, address: &ProtocolAddress, account_key: &Key, kind: u8, bytes: &[u8]) -> Result<bool> {
        let Ok(message) = session_message(kind, bytes) else { return Ok(false) };
        let mut opened = Ok(false);
        let _ = self.atomic(|c| {
            opened = c.decrypt(address, account_key, &message).map(|r| r.is_ok());
            Err::<(), _>(Error::Internal("only tried"))
        });
        opened
    }

    /// A session message decrypted at `address`, its peer's identity the account key named (the inner result:
    /// libsignal's; the outer one's error also a session the database could not give now).
    fn decrypt(
        &mut self,
        address: &ProtocolAddress,
        account_key: &Key,
        message: &CiphertextMessage,
    ) -> Result<std::result::Result<Vec<u8>, SignalProtocolError>> {
        self.records.trust(address, signal::identity_of(account_key)?);
        let local = self.local_address()?;
        let records = &mut self.records;
        let opened = signal::now(message_decrypt(
            message,
            address,
            &local,
            &mut records.sessions,
            &mut records.identities,
            &mut records.prekeys,
            &records.signed,
            &mut records.kyber,
            &mut rand::rng(),
        ));
        match opened.as_ref().err().and_then(signal::unread) {
            Some(not_now) => Err(not_now),
            None => Ok(opened),
        }
    }

    pub(super) fn receive_opened(
        &mut self,
        opened: &[u8],
        refreshed: &BTreeSet<Key>,
        checked: &mut Option<Key>,
        verified: &mut bool,
    ) -> Result<()> {
        let (certified, payload) = opened.split_at_checked(16).ok_or(Error::Protocol("opened"))?;
        let certified = (certified != [0; 16]).then(|| hex(certified));
        let mut payload: Payload = decode(payload)?;
        crate::timing::reading(payload.sent_at, &payload.device_key);
        let mine = self.state.device_key;
        // Made before the sender knew this device (it was added since): not for it.
        let Some(copy) = std::mem::take(&mut payload.copies).into_iter().find(|c| c.device_key == mine) else {
            return Ok(());
        };
        // A decryption error of a message encrypted once is the same whoever asks, and each time: known by the device and
        // when it asked, too.
        let hash = match copy.kind {
            KIND_PLAINTEXT => {
                let (device, at) = (&payload.device_key[..], payload.sent_at.to_be_bytes());
                sha256(&[device, &at, copy.message.as_slice()].concat())
            }
            _ => sha256(copy.message.as_slice()),
        };
        if payload.device_key == mine || self.state.seen.contains(&hash) {
            return Ok(());
        }
        let Some((user, mut unpinned)) = self.sender(payload.account_key)? else {
            self.drop_one("a sender that is no user now".into());
            return Ok(());
        };
        if certified.as_ref().is_some_and(|c| *c != user) {
            self.drop_one("a sender certificate for another user".into());
            return Ok(());
        }

        // Another device of the user under this number: one was replaced, and only the hub knows which (a replaced
        // device can still deliver). Nothing the payload claims is taken in before its message opens: anyone can seal
        // one. So it is opened first (and undone): only a message of that account's asks the hub, or waits for it; one
        // that does not open is no one's to ask about, and goes the way of any that does not (a decryption error).
        // The same for an account not known here yet, once the hub named its devices and this is none of them: sealed only,
        // so a request from one is dropped below without another question.
        let named = |u: &Unpinned| u.roster.iter().any(|d| d.key == payload.device_key && d.id == payload.device_id);
        let mut other = match &unpinned {
            None => !self.knows_device(&user, &payload.device_key, payload.device_id),
            Some(account) => certified.is_some() && !named(account),
        };
        let address = self.address(&user, payload.device_id)?;
        let bytes = copy.message.as_slice();
        // Sealed by a device its account removed, whose session is still here: apart from whoever has its number now.
        let from = Slot { key: payload.device_key, slot: payload.device_id };
        if other && certified.is_some() && copy.kind != KIND_PLAINTEXT && self.is_gone(&user, &from) {
            if !self.asked_after(&user, &payload, &copy, verified)? {
                return self.receive_gone(&user, &payload, &copy, verified);
            }
            other = !self.knows_device(&user, &payload.device_key, payload.device_id);
        }
        if other && copy.kind != KIND_PLAINTEXT && self.opens(&address, &payload.account_key, copy.kind, bytes)? {
            *verified = true;
            // Every envelope in this batch arrived before the lookup: no second one, what it told says for each device
            // whether it is the account's.
            let mut theirs = true;
            if !refreshed.contains(&payload.account_key) {
                // A few at once, then one a minute a user: one claiming ever new devices costs no more.
                let handle = Handle::user(&user_bytes(&user)?);
                let late = |c: &mut Self| c.lookup(&handle, api::LOOKUP_LATE, vec![payload.device_key]);
                let may = |c: &mut Self| c.may_ask_roster(&user, &payload.device_key, true);
                let Some((found, username)) = self.ask_roster(&user, may, late)? else {
                    // Of an account not known here nothing waits for the next day: each try would ask who it is.
                    if unpinned.is_some() && self.day_of_lookups().1 >= self.recovery_lookups_per_day {
                        self.lose_one("a message from a replaced device: not on the hub's roster".into());
                        return Ok(());
                    }
                    // As under a lookup limit: this envelope and the sender's next ones are deferred.
                    self.note("a device under another's number: later".into());
                    return Err(Error::Refused(status::RATE_LIMITED));
                };
                theirs = found.account_key == payload.account_key;
                if theirs {
                    self.take_devices(&user, found.account_key, &found.devices, username)?;
                }
                *checked = Some(payload.account_key);
            }
            if !theirs || !self.devices_of(&user).contains(&from) {
                // Known until the hub was asked just now, and it said when it went.
                if theirs && certified.is_some() && self.is_gone(&user, &from) {
                    return self.receive_gone(&user, &payload, &copy, verified);
                }
                // Never listed here: the account's own signed roster says it was theirs then (`late`).
                if theirs && certified.is_some() {
                    match self.late_device(&user, from, payload.account_key)? {
                        Ok(()) => return self.receive_gone(&user, &payload, &copy, verified),
                        Err(why) => self.drop_one(format!("a message from a replaced device: {why}")),
                    }
                } else {
                    self.drop_one("a message from a replaced device".into());
                }
                return Ok(());
            }
            // Listed by the hub, but content only from a device the account's signed roster lists (spec 2.6).
            let vouched = match self.roster_vouches(&user, &payload.device_key) {
                // The hub cannot give the vault now: this message waits here, as under a lookup limit, and the inbox is
                // read on. Else this sync stopped at it, and a delivery that had to read first did not take the new device in.
                Err(error @ Error::Refused(500..)) => {
                    self.note(format!("a device the roster may list: later: {error}"));
                    return Err(Error::Refused(status::RATE_LIMITED));
                }
                vouched => vouched?,
            };
            if !vouched {
                self.drop_one("a message from a device the signed roster does not list".into());
                return Ok(());
            }
            // Known now, by the list just taken in.
            unpinned = None;
        }
        if copy.kind == KIND_PLAINTEXT {
            // A contact's device at its number, as this device knows it: nothing else is answered (3.2).
            let known = unpinned.is_none() && self.knows_device(&user, &payload.device_key, payload.device_id);
            if !known {
                self.drop_one("a decryption error from a device not known here".into());
                return Ok(());
            }
            self.remember_hash(hash);
            return self.decryption_error(&user, payload.device_key, &address, bytes);
        }
        if unpinned.as_ref().is_some_and(|account| !named(account)) {
            self.drop_one("a message from a replaced device: not on the hub's roster".into());
            return Ok(());
        }
        let message = session_message(copy.kind, bytes)?;
        let decrypted = self.decrypt(&address, &payload.account_key, &message)?;
        let plaintext = match decrypted {
            Ok(plaintext) => plaintext,
            Err(error) => {
                // A session out of step (spec 3.2): a `DecryptionErrorMessage` goes to that device so it starts a new
                // session and resends. Also for an unseen "duplicate" made with used message keys by a sender whose
                // state went back. Only to the user's known device at its number (the hub asked within `may_ask_roster`),
                // at most `KEPT_FOR_RESEND` per contact; someone not pinned here is pinned for it only when the hub
                // names that device.
                let known = unpinned.is_none() && self.knows_device(&user, &payload.device_key, payload.device_id);
                // The hub could not say who it is: it waits here for the next try, and what the sender it names sends
                // after it does not (`parks_by`). Dropped now, nobody would tell its device to send it again.
                if !known && self.unanswered(&user) {
                    return Err(Error::Refused(status::RATE_LIMITED));
                }
                // A lookup limit at the hub drops only the answer: the message did not open, so its sender is not who
                // it says and nothing is parked by it.
                let may = |c: &mut Self| c.may_ask_roster(&user, &payload.device_key, false);
                let lists = |c: &mut Self| c.hub_lists(&user, &payload, unpinned.as_ref());
                let rostered = known
                    || match self.ask_roster(&user, may, lists) {
                        Err(Error::Refused(status::RATE_LIMITED)) => false,
                        listed => listed?.unwrap_or(false),
                    };
                let kind = if copy.kind == KIND_PREKEY {
                    CiphertextMessageType::PreKey
                } else {
                    CiphertextMessageType::Whisper
                };
                let made = DecryptionErrorMessage::for_original(
                    bytes,
                    kind,
                    Timestamp::from_epoch_millis(payload.sent_at),
                    payload.device_id.into(),
                );
                if let (true, Ok(made)) = (rostered, made) {
                    let content = PlaintextContent::from(made).serialized().to_vec();
                    if user == self.state.user_id {
                        // As many due as for a contact (`KEPT_FOR_RESEND`).
                        let due = self.state.outbox.iter().filter(|o| o.user == user && o.device.is_some()).count();
                        if due < KEPT_FOR_RESEND {
                            self.enqueue_plaintext(&user, payload.device_key, content);
                        }
                    } else if let Some(contact) = self.state.contacts.get_mut(&user) {
                        if contact.decryption_errors.len() < KEPT_FOR_RESEND {
                            contact.decryption_errors.push(DecryptionError { device: payload.device_key, content });
                        }
                    }
                    // It may have been the answer to an ask: that goes again, behind this.
                    if certified.is_some() {
                        self.ask_waiting_anew(&payload.device_key);
                    }
                }
                self.drop_one(format!("session: {error}"));
                return Ok(());
            }
        };
        // It opened, so it is the account's. A device key unknown here is taken in only once the hub names it; else it
        // is a replaced device's, and dropped (3.2).
        *verified = true;
        self.new_session = copy.kind == KIND_PREKEY;
        self.remember(copy.message.as_slice());
        if let Some(Unpinned { account_key, username, roster }) = unpinned {
            self.take_devices(&user, account_key, &roster, username)?;
            // A first contact too: content only from a device the account's signed roster lists (spec 2.6), as the
            // identity just pinned says.
            if !self.roster_vouches(&user, &payload.device_key)? {
                self.drop_one("a message from a device the signed roster does not list".into());
                return Ok(());
            }
        }
        self.note_updated(&user);
        let plain: Plain = decode(&plaintext)?;
        let message = Message::<C>::decode(plain.content.as_slice())?;
        if user == self.state.user_id {
            if self.first_time(&user, &payload.device_key, &plaintext) {
                self.receive_sibling(plain, message)?;
            }
            return Ok(());
        }
        if plain.to.is_some() {
            return Err(Error::Protocol("a copy for another"));
        }
        if matches!(message.content.control(), Some(Control::Sync(_))) {
            return Ok(());
        }
        if let (true, Some(at)) = (certified.is_some(), self.received_ms) {
            let receipt = matches!(message.content.control(), Some(Control::Receipt));
            self.key_heard(&user, &payload.device_key, at, receipt);
        }
        self.received(&user, &payload.device_key, plain.content.as_slice(), message)?;
        // After it: a key of theirs it brought is taken, so this account's goes back sealed.
        if certified.is_none() && !self.probe_service(&user) {
            self.identified_from(&user)?;
        }
        Ok(())
    }

    /// Whether this plaintext from `user` comes for the first time (the last `SEEN` kept), noting it.
    /// One with a sender key beside it is the same as without; noted as it came too, as a build of before knows it.
    pub(super) fn first_time(&mut self, user: &str, device: &Key, plaintext: &[u8]) -> bool {
        let without = control::without_sender_key(plaintext);
        let id = |plaintext: &[u8]| sha256(&[user.as_bytes(), device, plaintext].concat());
        let ids = [Some(id(plaintext)), without.as_deref().map(id)];
        // Kept permanently (a migration of local data): ids saved before multi-device name no device.
        let legacy = sha256(&[user.as_bytes(), plaintext].concat());
        if ids.iter().flatten().chain([&legacy]).any(|id| self.state.received.contains(id)) {
            return false;
        }
        self.state.received.extend(ids.into_iter().flatten());
        while self.state.received.len() > SEEN {
            self.state.received.pop_front();
        }
        true
    }

    /// The keys of photos and videos are dropped as they arrive, for a client that never opens them.
    pub(super) fn forget_keys(&self, content: C) -> C {
        if self.media_keys_forgotten {
            content.without_media_key()
        } else {
            content
        }
    }

    /// A message from `user` came identified (spec 3.3): an accepted contact or joined group member gets the current
    /// key back at once, at most once a minute, so a missed key heals and request limits bind only strangers.
    pub(super) fn identified_from(&mut self, user: &str) -> Result<()> {
        let now = (self.clock)();
        let in_group = self.in_joined_group(user);
        let Some(contact) = self.state.contacts.get_mut(user) else { return Ok(()) };
        if !(contact.accepted || in_group)
            || contact.blocked
            || contact.gone
            || !passed(now, contact.key_resent_at, KEY_BACK_MS)
        {
            return Ok(());
        }
        contact.key_resent_at = now;
        contact.key_due = true;
        if self.guest_events.is_some() {
            return Ok(());
        }
        self.queue_key(user).map(drop)
    }

    /// A message from a contact.
    pub(super) fn received(&mut self, user: &str, device: &Key, plaintext: &[u8], message: Message<C>) -> Result<()> {
        // Their page of the storage, if kept unopened (a link opens none): their block, their friendship hold now;
        // one that does not open now keeps the message for later.
        self.page_of_opened(user)?;
        // One step's key alone, as 1.1 answers an ask from before this device's update: it asks for the message now.
        if message.content.unknown() == Some(control::TYPE_MESSAGE_KEY) {
            if !self.blocked(user) && self.first_time(user, device, plaintext) {
                self.ask_waiting_anew(device);
            }
            return Ok(());
        }
        if message.content.unknown().is_some() {
            self.drop_one(oyip::Error::Unsupported.to_string());
            return Ok(());
        }
        let control = message.content.control();
        if let Some(Control::Probe(token) | Control::ProbeReply(token)) = control {
            if self.first_time(user, device, plaintext) && message.group.is_none() {
                if matches!(control, Some(Control::Probe(_))) {
                    if self.beside.probe_requests.len() < 256 {
                        let inbox = self.receiving;
                        self.beside.probe_requests.push(ProbeRequest { user: user.to_owned(), token, inbox });
                    }
                } else if let Some(contact) = self.state.contacts.get_mut(user) {
                    if contact.probe_pending == Some(token) {
                        contact.probe_reply_tag = token;
                        contact.probe_pending = None;
                        self.wake_probe_if_answered();
                    }
                }
            }
            return Ok(());
        }
        if message.content.app_only() {
            if message.group.is_none() && self.first_time(user, device, plaintext) {
                self.app_received(user, &message.content);
            }
            return Ok(());
        }
        // Group content is checked against membership; the probe service stays hidden in one-to-one exchanges.
        let in_group = message.group.is_some() || matches!(control, Some(Control::Group(_)));
        if self.probe_service(user) && !in_group {
            // Kept locally so repeated probes are not stranger requests; `store_key` keeps them out of the storage.
            if let Some((key, generation)) = Message::<C>::profile_key_of(plaintext) {
                self.take_key(user, key, generation, message.sent_at_ms);
            }
            if let Some(Control::ProfileKey(key)) = &control {
                self.take_key(user, *key, 0, message.sent_at_ms);
            }
            self.first_time(user, device, plaintext);
            return Ok(());
        }
        // The carried key is kept even from a blocked user: after an unblock theirs is a contact's again (spec 3.3).
        if let Some((key, generation)) = Message::<C>::profile_key_of(plaintext) {
            self.take_key(user, key, generation, message.sent_at_ms);
        }
        self.take_sender_key(user, device, plaintext, message.group, message.sent_at_ms);
        // A blocked user's messages are opened (sessions go on) and dropped unseen (3.3); group changes still count.
        // So is what they wrote then and comes only now, the block taken back.
        if !matches!(control, Some(Control::Group(_) | Control::ProfileKey(_)))
            && (self.blocked(user) || self.wrote_while_blocked(user, message.sent_at_ms))
        {
            return Ok(());
        }
        // Requests off: drop strangers' direct messages and group changes, and anyone's Yos to an unjoined group.
        // A group known and not fetched yet holds its Yos until it is (`release_held` decides).
        if !self.state.requests_open && (message.group.is_some() || self.stranger(user)) {
            let tag = match &control {
                Some(Control::Group(tag)) => Some(tag),
                _ => message.group.as_ref(),
            };
            let unseen = match tag {
                None => shown(&message.content),
                Some(tag) => self
                    .state
                    .groups
                    .get(&groups::group_id_of(&tag.key))
                    .is_none_or(|g| g.revision > 0 && (!g.accepted || g.left)),
            };
            if unseen {
                return Ok(());
            }
        }
        let both_in = self.both_in(message.group.as_ref(), user);
        let outlived = message.group.filter(|_| !both_in && !self.came_once).map(|tag| groups::group_id_of(&tag.key));
        let outlived = outlived.filter(|id| self.waited_from_member(id, user, device, message.sent_at_ms));
        // Also while the group, or a change of it, is still to be fetched: until then it is held (`group_yo`).
        let held = message.group.is_some_and(|tag| {
            let group = self.state.groups.get(&groups::group_id_of(&tag.key));
            group.is_none_or(|g| !g.left && g.revision < tag.revision)
        });
        if message.group.is_some() && both_in || outlived.is_some() || held {
            self.came_again(user, device, message.sent_at_ms);
        }
        // A copy resent for a decryption error and seen already (3.2): messages differ at least in their time.
        if !self.first_time(user, device, plaintext)
            || message.group.is_some() && self.was_opened_late(device, message.sent_at_ms)
        {
            return Ok(());
        }
        self.note_reads(user, device, plaintext, &message)?;
        // A Yo to a group: `group_yo` decides alone, its receipt too.
        if let Some(tag) = message.group.filter(|_| control.is_none()) {
            let sent_at = message.sent_at_ms;
            if let Some(id) = outlived {
                self.was_member_in = true;
                let shown = self.group_yo(user, device, tag, sent_at, message.content);
                self.was_member_in = false;
                // A key it carried is of use only to what still waits (`retry_waiting`).
                if !self.waits_for_chain(&id, user, device) && !self.may_keep_chain(&id, user, device) {
                    self.records.sender_keys.forget(&crate::signal::chain_name(&id, user, device));
                }
                return shown;
            }
            self.group_yo(user, device, tag, sent_at, message.content)?;
            // Its group known by it.
            self.take_sender_key(user, device, plaintext, Some(tag), sent_at);
            return Ok(());
        }
        // Everything but a receipt may get a receipt so the ratchet moves on (spec 3.2, `Receipts`); not a request yet
        // (3.3), and not on a stateless account (4.3: a service's devices answer on their own without extra receipts).
        let friend = self.state.contacts.get(user).is_some_and(|c| c.accepted && !c.blocked);
        if !self.state.stateless && friend && !matches!(control, Some(Control::Receipt)) {
            self.owe_receipt(user, device, self.new_session, in_group);
        }
        match (control, message.content) {
            (Some(Control::Receipt), _) => Ok(()),
            (Some(Control::ProfileKey(key)), _) => {
                self.take_key(user, key, 0, message.sent_at_ms);
                // Always answered at once, however rare the app has receipts: until then it is sent again
                // (`Client::key_heard`).
                if !self.state.stateless {
                    if let Some(contact) = self.state.contacts.get_mut(user).filter(|c| c.accepted && !c.blocked) {
                        contact.receipt_due = true;
                    }
                }
                Ok(())
            }
            (Some(Control::Group(tag)), _) => {
                self.group_named(tag, user);
                Ok(())
            }
            // A name from an app before profiles went: kept, so old apps' names still show.
            (Some(Control::Profile { name }), _) => {
                if let Some(contact) = self.state.contacts.get_mut(user) {
                    contact.name = Some(name.clone());
                }
                self.push_event(Event::Profile { user: user.to_owned(), name });
                Ok(())
            }
            (_, content) => {
                let contact = self.state.contacts.get_mut(user).ok_or(Error::Internal("contact"))?;
                if !std::mem::replace(&mut contact.chat, true) {
                    self.push_event(Event::NewChat { user: user.to_owned() });
                }
                let content = self.forget_keys(content);
                self.push_event(Event::Message { user: user.to_owned(), sent_at_ms: message.sent_at_ms, content });
                Ok(())
            }
        }
    }

    /// A `DecryptionErrorMessage` from a contact's device (spec 3.2), taken as Signal does: the session is archived if
    /// it still sends with the named ratchet key, and the message sent at the named time goes again if kept (else a
    /// receipt starts the new session). A forger (not the session's peer) gets at most a message the contact has
    /// already.
    pub(super) fn decryption_error(
        &mut self,
        user: &str,
        device: Key,
        address: &ProtocolAddress,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(error) = PlaintextContent::try_from(bytes)
            .ok()
            .and_then(|content| extract_decryption_error_message_from_serialized_content(content.body()).ok())
        else {
            self.drop_one("a plaintext that is no decryption error".into());
            return Ok(());
        };
        if error.device_id() != u32::from(self.state.device_number) {
            self.drop_one("a decryption error for another device".into());
            return Ok(());
        }
        let archived = match error.ratchet_key() {
            Some(key) => self.records.archive_if_current(address, key)?,
            // Of a message encrypted once for a group.
            None => {
                self.lost_chains(&device);
                false
            }
        };
        let sent_at = error.timestamp().epoch_millis();
        // A sibling's: syncs are not kept to resend; a receipt starts the new session, as for a contact.
        if user == self.state.user_id {
            if archived {
                self.queue_own(C::from_control(Control::Receipt))?;
            }
            return Ok(());
        }
        self.take_trail(user)?;
        let Some(contact) = self.state.contacts.get(user) else { return Ok(()) };
        let went = contact.sent_devices.get(&sent_at).is_some_and(|keys| keys.contains(&device));
        let intended = went || !contact.sent_devices.contains_key(&sent_at);
        let kept = contact
            .sent
            .iter()
            .filter(|_| intended)
            .find(|m| Message::<C>::decode(m).is_ok_and(|m| m.sent_at_ms == sent_at))
            .cloned();
        match kept {
            Some(message) => {
                // A group's message while both are still in it, or one encrypted once that went to this very device
                // while they were: it is no loss that somebody left since. Nothing newer goes so.
                let tag = Message::<C>::decode(&message).ok().and_then(|m| m.group);
                let in_group = self.both_in(tag.as_ref(), user);
                if in_group || error.ratchet_key().is_none() && went {
                    // As it first went, to the byte: a build of before knows it by nothing else. The sender key it lacks
                    // comes with the next (`lost_chains`).
                    self.enqueue_with_urgency(user, encode(&Plain { to: None, content: message.into() }), true);
                    let item = self.state.outbox.back_mut().expect("enqueued");
                    (item.audience, item.resent) = (vec![device], !in_group);
                }
            }
            None if archived => {
                if let Some(contact) = self.state.contacts.get_mut(user).filter(|c| c.accepted && !c.blocked) {
                    contact.receipt_due = true;
                }
            }
            None => {}
        }
        Ok(())
    }

    /// The receipts and decryption errors due (spec 3.2).
    pub(super) fn answer_due(&mut self) -> Result<()> {
        // Those the index names (never every contact).
        let due: Vec<(String, bool, Vec<Key>, Vec<DecryptionError>)> =
            (self.state.contacts.indexed(&Ix::Answer).into_iter())
                .filter_map(|user| Some((self.state.contacts.get(&user)?, user)))
                .filter(|(c, _)| !c.blocked && !c.gone && !c.unconfirmed)
                .map(|(c, user)| {
                    // Not to a request not said yes to (3.3); one whose first message never opened gets one so its session
                    // heals, and one for a group message that waits here goes too.
                    let answers = c.accepted || !c.chat || self.in_joined_group(&user);
                    let errors: Vec<DecryptionError> = c
                        .decryption_errors
                        .iter()
                        .filter(|e| !self.key_may_come(&user, e) && (answers || self.holds_waiting(&user, e)))
                        .cloned()
                        .collect();
                    (user.clone(), c.receipt_due && !c.devices.is_empty(), self.receipts_owed(&user), errors)
                })
                .filter(|(_, receipt, owed, errors)| *receipt || !owed.is_empty() || !errors.is_empty())
                .collect();
        for (user, receipt, owed, errors) in due {
            self.atomic(|c| {
                for error in &errors {
                    c.enqueue_plaintext(&user, error.device, error.content.clone());
                }
                if receipt || !owed.is_empty() {
                    c.send_message(&user, C::from_control(Control::Receipt))?;
                }
                // To all their devices, or only to those whose sessions wait for one.
                if !receipt && !owed.is_empty() {
                    c.state.outbox.back_mut().expect("enqueued").audience = owed.clone();
                }
                let contact = c.state.contacts.get_mut(&user).ok_or(Error::Internal("contact"))?;
                if receipt {
                    contact.owe_nothing();
                }
                contact.turns.iter_mut().filter(|t| owed.contains(&t.device)).for_each(|t| t.due = 0);
                contact.decryption_errors.retain(|e| !errors.contains(e));
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// A copy's session message by its kind (spec 3.2).
pub(crate) fn session_message(kind: u8, bytes: &[u8]) -> Result<CiphertextMessage> {
    match kind {
        KIND_PREKEY => PreKeySignalMessage::try_from(bytes).map(CiphertextMessage::PreKeySignalMessage),
        KIND_MESSAGE => SignalMessage::try_from(bytes).map(CiphertextMessage::SignalMessage),
        _ => return Err(Error::Protocol("message type")),
    }
    .map_err(signal::signal)
}
