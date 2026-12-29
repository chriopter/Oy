//! A contact's profile key (spec 3.3): which of the keys seen of them is used, whatever arrives when.
//!
//! A key carried by a message has a generation, the word of a new one (type 10) and the storage's none; two devices of
//! theirs may make a new one at once, and one not up to date yet may still name the old one. So a later generation wins,
//! without one the message made later, a key left for a later one never comes back beside one held, and none is thrown
//! away: refused by the hub, the next best goes at once, sealed as well.

use crate::state::{Contact, KeyAside};
use crate::{is_key, passed, AppContent, Client, HOUR_MS};
use oyip::seal::control::Control;

/// The keys kept beside the one used.
const KEYS_ASIDE: usize = 6;
/// The latest key refused is tried again after 3 s, 9 s, 27 s, then once a minute, after ten minutes once an hour: the
/// hub may not have been told of it yet, mostly for seconds.
const TRY_SOON_MS: u64 = 3_000;
const TRY_AGAIN_MS: u64 = 60_000;
/// When this account's key goes again to a contact with a device that did not show it: so long after the first, then ...
/// (the hub keeps an envelope 30 days: one away for longer finds the last).
const KEY_AGAIN_MS: [u64; 5] = [5 * 60_000, HOUR_MS, 24 * HOUR_MS, 7 * 24 * HOUR_MS, 14 * 24 * HOUR_MS];
/// Told the hub, the new key is the only one taken on every node after this.
const TOLD_EVERYWHERE_MS: u64 = 60_000;
/// Of this account's key with a friend's key of before (`word_key`): so many a day while no new key of theirs comes, and
/// none sooner after the last than they answer again (`identified_from`).
const WORDS_A_DAY: usize = 2;
const WORD_AGAIN_MS: u64 = 60_000;
/// How often those are looked for.
const UNHEARD_EVERY_MS: u64 = 60_000;

/// Which of a contact's two keys was made later: by generation, where one is not told by the message that named it.
fn made(a: &KeyAside, b: &KeyAside) -> std::cmp::Ordering {
    match a.generation > 0 && b.generation > 0 {
        true => (a.generation, a.at).cmp(&(b.generation, b.at)),
        false => a.at.cmp(&b.at),
    }
}

/// The pause after a try `since` ms after the refusal.
fn again_after(since: u64) -> u64 {
    since.saturating_mul(2).clamp(TRY_SOON_MS, TRY_AGAIN_MS)
}

/// Whether a key refused first at `refused_at`, last at `tried_at`, is tried again.
fn again_now(now: u64, refused_at: u64, tried_at: u64) -> bool {
    let seldom = passed(now, refused_at, 10 * TRY_AGAIN_MS);
    passed(now, tried_at, if seldom { HOUR_MS } else { again_after(tried_at.saturating_sub(refused_at)) })
}

impl Contact {
    /// A key named by a message made at `at`, of `generation` (0: not told): both the contact's word, only ever compared
    /// with other words of theirs. Whether it is the one used now.
    pub(crate) fn key_named(&mut self, key: [u8; 32], generation: u32, at: u64) -> bool {
        // One held only from the storage says nothing of when: once the contact names the one held, it is the latest of
        // all they named.
        let unnamed = self.profile_key.is_some() && self.key_at == 0;
        self.key_word(key, generation, at);
        if let Some(key) = self.profile_key.filter(|_| unnamed && self.key_at > 0) {
            let held = KeyAside { key, generation: self.key_held_gen, at: self.key_at, ..Default::default() };
            let named = self.keys_aside.iter().filter(|k| k.refused_at == 0 && k.at > 0);
            let latest = named.max_by(|a, b| made(a, b)).filter(|k| made(k, &held).is_gt()).cloned();
            if let Some(k) = latest {
                self.use_key(k.key, k.generation, k.at);
            }
        }
        self.profile_key == Some(key)
    }

    fn key_word(&mut self, key: [u8; 32], generation: u32, at: u64) -> bool {
        let older = generation > 0 && generation < self.key_gen;
        self.key_gen = self.key_gen.max(generation);
        if self.profile_key == Some(key) {
            self.key_held_gen = self.key_held_gen.max(generation);
            self.key_at = self.key_at.max(at);
            return true;
        }
        let carried = generation > 0;
        let known = self.keys_aside.iter_mut().find(|k| k.key == key);
        // Refused, and no later word of theirs than before it.
        let refused = known.as_ref().is_some_and(|k| k.refused_at > 0 && generation <= k.generation && at <= k.at);
        let aside = known.is_some();
        // Left for another one after a word of theirs, not only known from the storage.
        let left = known.as_ref().is_some_and(|k| k.at > 0);
        let generation = match known {
            Some(k) => {
                (k.generation, k.at) = (k.generation.max(generation), k.at.max(at));
                // Named anew: theirs still, or again (a phone set up from an older storage).
                if !refused {
                    (k.refused_at, k.tried_at) = (0, 0);
                }
                k.generation
            }
            None => generation,
        };
        let told = generation > 0 && self.key_held_gen > 0 && generation != self.key_held_gen;
        let later = match self.profile_key {
            None => !older,
            Some(_) if told => generation > self.key_held_gen,
            // One left before only with its generation: a type 10 of before may still come, a refusal is no proof.
            Some(_) => !older && (!left || carried) && at > self.key_at,
        };
        if later && !refused {
            self.use_key(key, generation, at);
            return true;
        }
        if !aside {
            self.put_aside(KeyAside { key, generation, at, ..Default::default() });
        }
        false
    }

    /// A key a sibling keeps in the storage, later than what this device wrote there: used unless it is known here as
    /// left or refused. When the contact named it is not told there, so any word of theirs is later.
    pub(crate) fn key_stored(&mut self, key: [u8; 32]) -> bool {
        if self.profile_key == Some(key) {
            return true;
        }
        if self.keys_aside.iter().any(|k| k.key == key) {
            return false;
        }
        self.use_key(key, 0, 0);
        true
    }

    fn use_key(&mut self, key: [u8; 32], generation: u32, at: u64) {
        self.keys_aside.retain(|k| k.key != key);
        if let Some(held) = self.profile_key.replace(key) {
            let (generation, at) = (self.key_held_gen, self.key_at);
            self.put_aside(KeyAside { key: held, generation, at, ..Default::default() });
        }
        (self.key_held_gen, self.key_at, self.key_refused_at) = (generation, at, 0);
    }

    fn put_aside(&mut self, key: KeyAside) {
        self.keys_aside.push(key);
        if self.keys_aside.len() > KEYS_ASIDE {
            self.keys_aside.remove(0);
        }
    }

    /// The hub refused `key`: the latest one it has not refused is used instead, if there is one.
    pub(crate) fn key_refused(&mut self, key: [u8; 32], now: u64) {
        let now = now.max(1);
        if self.profile_key != Some(key) {
            if let Some(k) = self.keys_aside.iter_mut().find(|k| k.key == key) {
                k.tried_at = now;
            }
            return;
        }
        self.profile_key = None;
        let (generation, at) = (self.key_held_gen, self.key_at);
        self.put_aside(KeyAside { key, generation, at, refused_at: now, tried_at: now });
        let next = self.keys_aside.iter().filter(|k| k.refused_at == 0).max_by(|a, b| made(a, b)).cloned();
        if let Some(k) = next {
            self.use_key(k.key, k.generation, k.at);
        }
    }

    /// The hub took a delivery showing `key`: it is theirs. One refused though later than it (the hub not told yet)
    /// counts again.
    pub(crate) fn key_worked(&mut self, key: [u8; 32]) {
        if self.profile_key.is_none() {
            if let Some(k) = self.keys_aside.iter().find(|k| k.key == key).cloned() {
                self.use_key(k.key, k.generation, k.at);
            }
        }
        if self.profile_key == Some(key) {
            let held = KeyAside { key, generation: self.key_held_gen, at: self.key_at, ..Default::default() };
            for k in self.keys_aside.iter_mut().filter(|k| made(k, &held).is_gt()) {
                (k.refused_at, k.tried_at) = (0, 0);
            }
        }
    }

    /// The key refused that is tried again: the latest, and of several of its generation (two of their devices each made
    /// one) the one not tried for longest. With when they were refused first, and one of them tried last.
    fn key_refused_latest(&self) -> Option<(&KeyAside, u64, u64)> {
        if self.profile_key.is_some() || self.key_refused_at == 0 {
            return None;
        }
        let latest = self.keys_aside.iter().max_by(|a, b| made(a, b))?;
        let as_late = |k: &&KeyAside| k.key == latest.key || k.generation > 0 && k.generation == latest.generation;
        let among = || self.keys_aside.iter().filter(as_late);
        let next = among().min_by(|a, b| a.tried_at.cmp(&b.tried_at).then_with(|| made(b, a)))?;
        Some((next, among().map(|k| k.refused_at).max()?, among().map(|k| k.tried_at).max()?))
    }

    /// While a friend's new key is awaited: the latest one refused, when it may be tried again.
    pub(crate) fn key_again(&self, now: u64) -> Option<[u8; 32]> {
        let (next, refused_at, tried_at) = self.key_refused_latest()?;
        again_now(now, refused_at, tried_at).then_some(next.key)
    }

    /// The one that would be tried again next, whenever.
    pub(crate) fn key_latest_refused(&self) -> Option<[u8; 32]> {
        self.key_refused_latest().map(|(next, ..)| next.key)
    }

    /// In how many ms that is, for as long as it is soon (ten minutes): nobody is woken for the hourly ones. One due by
    /// now is on its way, or held by something else: the time of the one after it.
    fn key_again_due(&self, now: u64) -> Option<u64> {
        let (_, refused_at, tried_at) = self.key_refused_latest()?;
        if passed(now, refused_at, 10 * TRY_AGAIN_MS) {
            return None;
        }
        let at = tried_at.saturating_add(again_after(tried_at.saturating_sub(refused_at)));
        Some(at.checked_sub(now).filter(|ms| *ms > 0).unwrap_or_else(|| again_after(now - refused_at)))
    }

    /// A key of theirs made later than the one used, that the hub is not known to refuse now: it was not told of it when
    /// it took the one used.
    fn later_key(&self) -> Option<KeyAside> {
        let held =
            KeyAside { key: self.profile_key?, generation: self.key_held_gen, at: self.key_at, ..Default::default() };
        let later = self.keys_aside.iter().filter(|k| k.refused_at == 0 && k.at > 0 && made(k, &held).is_gt());
        later.max_by(|a, b| made(a, b)).cloned()
    }

    /// Of the keys left or refused the latest one `but` does not have.
    fn key_of_before(&self, but: &std::collections::BTreeSet<[u8; 32]>) -> Option<[u8; 32]> {
        self.keys_aside.iter().filter(|k| !but.contains(&k.key)).max_by(|a, b| made(a, b)).map(|k| k.key)
    }
}

impl<C: AppContent> Client<C> {
    /// In how many ms a friend's new key is worth another try for what waits for it (`Contact::key_again`): no sync waits
    /// longer. None: nothing waits so, or a guest, which has no outbox to send.
    pub fn key_due(&self) -> Option<u64> {
        if self.guest_events.is_some() {
            return None;
        }
        let now = (self.clock)();
        let users: std::collections::BTreeSet<&String> = self.state.outbox.iter().map(|item| &item.user).collect();
        let due = users.into_iter().filter_map(|user| {
            let contact = self.state.contacts.get(user).filter(|c| !c.blocked)?;
            contact.key_again_due(now).filter(|_| self.waits_for_key(user))
        });
        due.min()
    }

    /// A contact's key a message named (`Contact::key_named`): kept, also in the storage (spec 4.3), and what waits for
    /// them goes now as a contact's.
    pub(crate) fn take_key(&mut self, user: &str, key: [u8; 32], generation: u32, at: u64) {
        // No word is later than the hub had it: one of a fast clock would stay the latest, whatever they name after it.
        let at = self.received_ms.filter(|ms| *ms > 0).map_or(at, |ms| at.min(ms));
        let Some(contact) = self.state.contacts.get_mut(user) else { return };
        let before = contact.profile_key;
        // One not seen before answers what asked for it; one the hub refused already does not.
        if before != Some(key) && !contact.keys_aside.iter().any(|k| k.key == key) {
            contact.words_unanswered.clear();
        }
        // It answers who added them again, too: what the hub refuses of it from now on waits as ever.
        if !contact.keys_aside.iter().any(|k| k.key == key && k.refused_at > 0) {
            contact.added_again = 0;
        }
        let named = contact.key_named(key, generation, at);
        match contact.profile_key {
            Some(used) if named || before != Some(used) => self.key_used(user, used),
            _ => {}
        }
    }

    pub(crate) fn key_used(&mut self, user: &str, key: [u8; 32]) {
        self.store_key(user, Some(key));
        self.state.request_wait.remove(user);
        self.beside.refused_until_read.remove(user);
        self.word_tried.remove(user);
    }

    /// Before a delivery to `user`: their later key goes first from now on, if the hub may know it by now. Refused, the
    /// one used until now goes in the same go, and it is tried again less and less often (`later_refused`).
    pub(crate) fn later_key_first(&mut self, user: &str) {
        let Some(later) = self.state.contacts.get(user).and_then(|c| c.later_key()) else { return };
        let now = (self.clock)();
        let refused = self.later_refused.get(user).filter(|(key, ..)| *key == later.key);
        if refused.is_some_and(|(_, first, last)| !again_now(now, *first, *last)) {
            return;
        }
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.use_key(later.key, later.generation, later.at);
        }
    }

    /// The key of theirs this account's key is shown with while a friend's new one is awaited: the hub takes one they had
    /// before for it (`api::HEADER_RETIRED`). One it was never told of it refuses, so each is tried, the latest first.
    pub(crate) fn word_key(&self, user: &str) -> Option<[u8; 32]> {
        if !self.key_awaited(user) || self.group_send_token(user).is_some() {
            return None;
        }
        let none = std::collections::BTreeSet::new();
        self.state.contacts.get(user)?.key_of_before(self.word_tried.get(user).map_or(&none, |(tried, _)| tried))
    }

    /// Whether this account's key can go to `user` so, now or later.
    pub(crate) fn word_way(&self, user: &str) -> bool {
        self.key_awaited(user) && self.state.contacts.get(user).is_some_and(|c| !c.keys_aside.is_empty())
    }

    /// The hub took this account's key for `user`, shown with one of theirs of before.
    pub(crate) fn word_asked(&mut self, user: &str) {
        let now = (self.clock)();
        self.word_tried.remove(user);
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.words_unanswered.retain(|at| !passed(now, *at, 24 * HOUR_MS));
            contact.words_unanswered.push(now);
        }
    }

    /// Whether the next such word to `user` waits: they have been asked, and it is their turn.
    pub(crate) fn word_waits(&self, user: &str) -> bool {
        let now = (self.clock)();
        self.state.contacts.get(user).is_some_and(|contact| {
            let today = contact.words_unanswered.iter().filter(|at| !passed(now, **at, 24 * HOUR_MS)).count();
            today >= WORDS_A_DAY || contact.words_unanswered.iter().any(|at| !passed(now, *at, WORD_AGAIN_MS))
        })
    }

    /// Not with `key`: with the next one; all tried, with the latest when that is tried again, then all once more.
    pub(crate) fn word_refused(&mut self, user: &str, key: [u8; 32]) {
        let (tried, _) = self.word_tried.entry(user.to_owned()).or_default();
        if !tried.insert(key) {
            *tried = std::collections::BTreeSet::from([key]);
        }
    }

    /// The hub refused the key shown for `user` (spec 3.3).
    pub(crate) fn their_key_refused(&mut self, user: &str, key: [u8; 32]) {
        let now = (self.clock)().max(1);
        let Some(contact) = self.state.contacts.get_mut(user) else { return };
        let held = contact.profile_key == Some(key);
        contact.key_refused(key, now);
        if !held {
            return;
        }
        let mut next = contact.profile_key;
        match self.later_refused.get_mut(user).filter(|(later, ..)| *later == key) {
            Some((_, _, last)) => *last = now,
            None => _ = self.later_refused.insert(user.to_owned(), (key, now, now)),
        }
        // A sibling may have the new one already: only the refused one is forgotten there.
        self.open_page_of(user);
        let stored = self.state.lists.key(user).unwrap_or_default();
        let other = stored.value.as_deref().and_then(oyip::seal::storage::decode_key).filter(|k| *k != key);
        if let (None, Some(other), Some(contact)) = (next, other, self.state.contacts.get_mut(user)) {
            next = contact.key_stored(other).then_some(other);
        }
        match next {
            Some(next) => self.key_used(user, next),
            None => {
                if other.is_none() && stored.value.is_some() {
                    self.store_key(user, None);
                }
                // A friend's: what goes to them waits for the new one (`key_awaited`).
                if self.is_friend(user) {
                    if let Some(contact) = self.state.contacts.get_mut(user) {
                        contact.key_refused_at = now;
                    }
                }
            }
        }
    }

    /// The hub took what showed `key` for `user`: theirs, also in the storage, whatever a sibling wrote there.
    pub(crate) fn their_key_worked(&mut self, user: &str, key: [u8; 32]) {
        let settled = |c: &Contact| c.profile_key == Some(key) && c.keys_aside.is_empty() && c.added_again == 0;
        if self.state.contacts.get(user).is_some_and(|c| !settled(&c)) {
            if let Some(contact) = self.state.contacts.get_mut(user) {
                contact.added_again = 0;
                contact.key_worked(key);
            }
        }
        if self.state.contacts.get(user).is_some_and(|c| c.profile_key == Some(key)) {
            self.store_key(user, Some(key));
        }
    }

    /// The vault or the storage has a key of this account's made by another device: it is the key from now on, and who
    /// made it gives it to the contacts (`take_over_rotation`, should that device be gone). With a block here the hub was
    /// not told of, the other device may have given its key to the blocked one: a new one is made.
    pub(crate) fn own_key_taken(&mut self, key: [u8; 32], generation: u32) {
        // Of two first keys the other stays (`record_met`): whoever was given this one, perhaps with a message, gets that.
        let of_two = self.state.profile_key.is_some() && self.state.profile_key_gen == generation;
        // A first one was in the storage before anyone had it, or nobody has.
        if !of_two {
            self.key_untold(self.state.profile_key.filter(|_| !self.state.access_key_told));
        }
        (self.state.profile_key, self.state.profile_key_gen) = (Some(key), generation);
        (self.state.key_walk, self.state.key_walk_gen) = (None, 0);
        if of_two {
            self.key_due_to_all();
        }
        self.drop_old_key_words();
        self.key_due_to_unanswered();
        self.state.profile_key_taken = true;
        // The hub's check is told again; it may be this key's already.
        self.key_told_anew();
        if self.state.block_access_due {
            self.rotate_profile_key();
        }
    }

    /// The hub is told of the present key, once more if it was.
    pub(crate) fn key_told_anew(&mut self) {
        (self.state.access_key_told, self.state.access_key_unread) = (false, None);
    }

    /// `key` is this account's no more, and the hub may not have heard of it.
    pub(crate) fn key_untold(&mut self, key: Option<[u8; 32]>) {
        let Some(key) = key else { return };
        let untold = &mut self.state.access_keys_untold;
        untold.retain(|k| *k != key);
        untold.push(key);
        // As many as the hub keeps.
        let more = untold.len().saturating_sub(8);
        untold.drain(..more);
    }

    // ---- this account's key, until each contact's devices have it ----

    /// The word of this account's key went to `user`, or was lost: due again until each of their devices showed it.
    pub(crate) fn key_went(&mut self, user: &str, devices: &[crate::Key]) {
        let (hub, now) = (self.wall(), (self.clock)());
        let Some(contact) = self.state.contacts.get_mut(user) else { return };
        if contact.key_tries == 0 {
            contact.key_unheard = devices.to_vec();
        }
        (contact.key_sent_ms, contact.key_sent_at) = (hub, now);
        contact.key_tries = contact.key_tries.saturating_add(1);
    }

    /// Something sealed of `device` came, which the hub took at `received_ms`: it has this account's key if that was
    /// after the key's word, and after the hub took the new key alone. With a group in common, whose endorsement may stand
    /// for the key, only a receipt counts (every version answers the key's word with one). In doubt the key goes once more.
    pub(crate) fn key_heard(&mut self, user: &str, device: &crate::Key, received_ms: u64, receipt: bool) {
        let unheard = |c: &Contact| c.key_unheard.contains(device) && received_ms > c.key_sent_ms;
        if !self.state.contacts.get(user).is_some_and(|c| unheard(&c)) {
            return;
        }
        let told = self.state.access_key_told && self.state.access_key_told_ms > 0;
        let shown = told && received_ms > self.state.access_key_told_ms + TOLD_EVERYWHERE_MS;
        if !shown || !receipt && self.in_joined_group(user) {
            return;
        }
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.key_unheard.retain(|d| d != device);
        }
    }

    /// Contacts with a device that did not show the key since it went to them get it again, at growing times. Only what
    /// can go sealed: signed, it would name the two again and again, and who took no request takes none now.
    pub(crate) fn key_due_again(&mut self) {
        let now = self.monotonic();
        if now < self.beside.key_unheard_next {
            return;
        }
        self.beside.key_unheard_next = now + UNHEARD_EVERY_MS;
        let now = (self.clock)();
        for user in self.state.contacts.indexed(&crate::state::Ix::KeyUnheard) {
            let due = self.state.contacts.get(&user).is_some_and(|c| {
                let wait = KEY_AGAIN_MS[(c.key_tries.saturating_sub(1) as usize).min(KEY_AGAIN_MS.len() - 1)];
                let there = c.key_unheard.iter().any(|key| c.devices.iter().any(|d| d.key == *key));
                there && c.accepted && passed(now, c.key_sent_at, wait)
            });
            if due && (self.sealable(&user) || self.word_way(&user)) {
                if let Some(contact) = self.state.contacts.get_mut(&user) {
                    contact.key_due = true;
                }
            }
        }
    }

    /// The words of a key of this account's that is no longer its own leave the outbox: the present one goes instead.
    pub(crate) fn drop_old_key_words(&mut self) {
        let own = self.state.profile_key;
        let old: Vec<(u64, String)> = (self.state.outbox.iter())
            .filter(|item| crate::key_word::<C>(item).is_some_and(|key| Some(key) != own))
            .map(|item| (item.seq, item.user.clone()))
            .collect();
        for (seq, user) in old {
            self.state.outbox.retain(|item| item.seq != seq);
            if let Some(contact) = self.state.contacts.get_mut(&user) {
                (contact.key_due, contact.key_tries) = (!contact.blocked && !contact.gone, 0);
            }
        }
    }

    /// Whom this device wrote to and gave the key before, and who has not answered: no other device of the account knows
    /// more of them than their name on the list, so the new key goes from here.
    fn key_due_to_unanswered(&mut self) {
        self.note_written_before();
        for user in self.state.contacts.indexed(&crate::state::Ix::KeyUnheard) {
            let unanswered = |c: &Contact| c.accepted && c.profile_key.is_none() && c.key_refused_at == 0;
            if self.state.contacts.get(&user).is_some_and(|c| unanswered(&c)) {
                if let Some(contact) = self.state.contacts.get_mut(&user) {
                    (contact.key_due, contact.key_tries) = (true, 0);
                }
            }
        }
    }

    /// Whether the word of this account's key still leaves the outbox for someone it can go to now.
    pub(crate) fn key_words_leaving(&self) -> bool {
        self.state.outbox.iter().any(|item| {
            is_key::<C>(item)
                && self.has_key(&item.user) // else it waits for more than the line: endorsements, which need the hub told
                && self.state.contacts.get(&item.user).is_some_and(|c| !c.blocked && !c.gone && !c.unconfirmed)
        })
    }
}

/// The key a type 10 in the outbox names.
pub(crate) fn key_word<C: AppContent>(item: &crate::state::Outgoing) -> Option<[u8; 32]> {
    if item.device.is_some() {
        return None;
    }
    let plain = oyip::decode::<oyip::seal::envelope::Plain>(&item.plain).ok()?;
    let message = crate::Message::<C>::decode(plain.content.as_slice()).ok()?;
    match message.content.control() {
        Some(Control::ProfileKey(key)) if plain.to.is_none() => Some(key),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 32] = [1; 32];
    const B: [u8; 32] = [2; 32];
    const C: [u8; 32] = [3; 32];

    /// Every order in which the words of three keys can arrive, with and without their generations, each once more at
    /// the end from a device not up to date: the last key made is used.
    #[test]
    fn an_older_key_never_replaces_a_newer_one() {
        let made = [(A, 1, 10), (B, 2, 20), (C, 3, 30)];
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            for told in 0..8u32 {
                let mut c = Contact::default();
                for i in order {
                    let (key, generation, at) = made[i];
                    c.key_named(key, if told >> i & 1 == 1 { generation } else { 0 }, at);
                }
                assert_eq!(c.profile_key, Some(C), "{order:?} {told:03b}");
                for i in [0, 1] {
                    c.key_named(made[i].0, 0, 99);
                    assert_eq!(c.profile_key, Some(C), "named again by another device: {order:?} {told:03b}");
                    c.key_named(made[i].0, made[i].1, 5);
                    assert_eq!(c.profile_key, Some(C), "a Yo sent again: {order:?} {told:03b}");
                }
            }
        }
    }

    /// A sibling's storage names one of the keys as well, before, between or after the contact's own words, which say
    /// nothing of when: once all of those are here, the last key made is used (seen in the gate, chaos seed 63: the new
    /// key lay beside an older one used).
    #[test]
    fn a_key_from_the_storage_never_keeps_the_last_one_away() {
        let made = [(A, 1, 10), (B, 2, 20), (C, 3, 30)];
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            for told in 0..8u32 {
                for stored in [A, B, C] {
                    for when in 0..3 {
                        let mut c = Contact::default();
                        for (n, i) in order.into_iter().enumerate() {
                            if n == when {
                                c.key_stored(stored);
                            }
                            let (key, generation, at) = made[i];
                            c.key_named(key, if told >> i & 1 == 1 { generation } else { 0 }, at);
                        }
                        let what = format!("{order:?} {told:03b}, {} stored before word {when}", stored[0]);
                        assert_eq!(c.profile_key, Some(C), "{what}");
                    }
                }
            }
        }
    }

    /// A message of before, come late, does not bring its old key back over a newer one a sibling stored.
    #[test]
    fn a_late_message_does_not_replace_a_newer_key_from_the_storage() {
        let mut c = Contact::default();
        c.key_named(A, 1, 10);
        c.key_named(B, 3, 30);
        assert!(c.key_stored(C) && !c.key_named([4; 32], 2, 20));
        assert_eq!(c.profile_key, Some(C));
    }

    /// Named again by a late message, the key before is used once more; refused, it makes way for the stored one, which
    /// is still held: a delivery refused more, none lost.
    #[test]
    fn a_stored_key_pushed_aside_by_a_late_message_is_used_after_the_refusal() {
        for (late, generation, at) in [(B, 3, 25), (B, 3, 35), ([4; 32], 0, 20)] {
            let mut c = Contact::default();
            c.key_named(A, 1, 10);
            c.key_named(B, 3, 30);
            assert!(c.key_stored(C));
            c.key_named(late, generation, at);
            let mut refused = 0;
            while let Some(key) = c.profile_key.filter(|k| *k != C) {
                c.key_refused(key, 100 + refused);
                refused += 1;
                assert!(refused < 4, "never back at the stored one");
            }
            assert_eq!(c.profile_key, Some(C), "late {generation} at {at}");
        }
    }

    /// A node that had not heard of the new key yet refuses it, the one before still works there: the new one is used
    /// again as soon as it is named again, whatever is known of the one held.
    #[test]
    fn a_key_refused_too_early_is_used_again_once_named_again() {
        for held in [0, 1, 2] {
            let mut c = Contact::default();
            c.key_named(A, held, 10);
            assert!(c.key_named(B, 2, 20));
            c.key_refused(B, 100);
            c.key_worked(A);
            assert_eq!(c.profile_key, Some(A));
            assert!(held == 1 || !c.key_named(B, 2, 9), "a message of before");
            assert!(c.key_named(B, 2, 30) && c.profile_key == Some(B), "generation held: {held}");
            // The one before, named by a device of theirs that has not heard of it: not again.
            assert!(!c.key_named(A, 1, 40), "generation held: {held}");
        }
    }

    #[test]
    fn a_refused_key_is_not_taken_again_and_the_next_best_is_used() {
        let mut c = Contact::default();
        c.key_named(A, 1, 10);
        c.key_refused(A, 100);
        c.key_refused_at = 100;
        assert_eq!((c.profile_key, c.key_named(A, 0, 10), c.key_named(A, 1, 5)), (None, false, false));
        assert!(!c.key_stored(A) && c.profile_key.is_none(), "nor from the storage");
        assert_eq!(c.key_again(100), None);
        assert_eq!(c.key_again(100 + TRY_AGAIN_MS), Some(A), "the hub may not have known it yet");
        assert!(c.key_named(B, 0, 20) && c.key_again(HOUR_MS).is_none());

        // Soon at first, as the hub mostly hears of it within seconds, then less and less often.
        let (mut c, mut tries) = (Contact::default(), Vec::new());
        c.key_named(C, 0, 30);
        let at = 1_000_000;
        c.key_refused(C, at);
        c.key_refused_at = at;
        for now in (at..=at + 2 * HOUR_MS).step_by(1000) {
            if let Some(key) = c.key_again(now) {
                tries.push((now - at) / 1000);
                c.key_refused(key, now);
            }
        }
        assert_eq!(tries, [3, 9, 27, 81, 141, 201, 261, 321, 381, 441, 501, 561, 4161]);

        // Two of their devices made a key at once: the wrong one refused, the other goes in the same go.
        let mut c = Contact::default();
        c.key_named(A, 2, 10);
        c.key_named(B, 2, 11);
        assert_eq!(c.profile_key, Some(B));
        c.key_refused(B, 100);
        assert_eq!(c.profile_key, Some(A));

        // The new key before the hub was told: the old one still goes, then the new one.
        let mut c = Contact::default();
        c.key_named(A, 1, 10);
        c.key_named(B, 2, 20);
        c.key_refused(B, 100);
        assert_eq!(c.profile_key, Some(A));
        c.key_worked(A);
        c.key_refused(A, 101);
        assert_eq!(c.profile_key, Some(B));
    }

    /// Two of their devices made a key of one generation, and both were refused before the hub knew the right one: each
    /// is tried again in turn, in no more tries than one alone; one of an earlier generation is not.
    #[test]
    fn of_two_keys_as_late_both_are_tried_again() {
        for right in [A, B] {
            let mut c = Contact::default();
            c.key_named(C, 7, 5);
            c.key_named(A, 8, 10);
            c.key_named(B, 8, 11);
            let at = 1_000_000;
            for key in [B, A, C] {
                assert_eq!(c.profile_key, Some(key));
                c.key_refused(key, at);
            }
            c.key_refused_at = at;
            let mut tries = Vec::new();
            for now in (at..=at + 2 * HOUR_MS).step_by(1000) {
                if let Some(key) = c.key_again(now) {
                    tries.push(key);
                    c.key_refused(key, now);
                }
            }
            assert!(tries[..2].contains(&right) && !tries.contains(&C), "{tries:?}");
            assert_eq!(tries.len(), 13, "as many as for one");
        }
    }

    /// A key theirs again after another (their phone set up from an older storage): used once the one held is refused, at
    /// the latest.
    #[test]
    fn a_key_made_theirs_again_is_used_again() {
        let mut c = Contact::default();
        c.key_named(A, 1, 10);
        c.key_refused(A, 15);
        c.key_named(B, 2, 20);
        c.key_named(A, 0, 30);
        c.key_refused(B, 31);
        assert_eq!(c.profile_key, Some(A));
        c.key_refused(A, 32);
        c.key_named(B, 2, 20);
        assert_eq!(c.profile_key, None);
        assert!(c.key_named(A, 3, 40), "its new generation told");
    }

    /// The later generation wins, also if the device that made it has its clock behind.
    #[test]
    fn a_later_generation_wins_whatever_the_clocks() {
        let mut c = Contact::default();
        c.key_named(A, 2, 100);
        assert!(c.key_named(B, 3, 50) && !c.key_named(A, 2, 200));
        assert_eq!(c.profile_key, Some(B));
    }

    /// A key named anew after a refusal is used again however far this device's clock is ahead of theirs, and of two
    /// refused the later generation is the one tried again.
    #[test]
    fn a_refusal_is_never_measured_against_their_clock() {
        let two_days = 48 * HOUR_MS;
        let mut c = Contact::default();
        c.key_named(A, 0, 10);
        c.key_refused(A, two_days);
        assert!(c.key_named(A, 0, 20), "their word of after the last one");
        c.key_refused(A, two_days);
        assert!(c.key_named(A, 1, 20), "its generation told");
        // The device that made the later one has its clock behind.
        let mut c = Contact::default();
        c.key_named(A, 2, 100);
        c.key_named(B, 3, 50);
        c.key_refused(B, two_days);
        c.key_refused(A, two_days);
        c.key_refused_at = two_days;
        assert_eq!(c.key_again(two_days + TRY_AGAIN_MS), Some(B));
        // Kept in the storage by a sibling whose clock is ahead: their next word is later all the same.
        let mut c = Contact::default();
        assert!(c.key_stored(A) && c.key_named(B, 0, 1));
    }

    /// Their clock was an hour fast for one word, and right again for the next: the next is the later one, taken and,
    /// refused before the hub had it, the one tried again.
    #[test]
    fn a_word_of_a_fast_clock_is_no_later_than_the_hub_had_it() {
        let user = "ab".repeat(16);
        for refused in [false, true] {
            let mut c = client(&user, B);
            c.received_ms = Some(1_000);
            c.take_key(&user, A, 0, 1_000 + HOUR_MS);
            assert_eq!(c.state.contacts.get(&user).unwrap().profile_key, Some(A));
            if refused {
                c.their_key_refused(&user, A);
                c.their_key_refused(&user, B);
            }
            c.received_ms = Some(2_000);
            c.take_key(&user, C, 0, 2_000);
            assert_eq!(c.state.contacts.get(&user).unwrap().profile_key, Some(C), "refused before: {refused}");
            c.their_key_refused(&user, C);
            if !refused {
                c.their_key_refused(&user, A);
                c.their_key_refused(&user, B);
            }
            assert_eq!(c.state.contacts.get(&user).unwrap().key_latest_refused(), Some(C), "refused before: {refused}");
        }
    }

    /// A friend's new key awaited: this account's word goes with each of theirs of before, the latest first, once; then
    /// again with the next try of the latest. Never for one whose key is here, nor for one with no key at all.
    #[test]
    fn the_word_of_a_key_is_tried_with_each_key_of_before() {
        let user = "ab".repeat(16);
        let mut c = client(&user, B);
        assert_eq!((c.word_key(&user), c.word_way(&user)), (None, false), "their key is here");
        c.state.contacts.get_mut(&user).unwrap().put_aside(KeyAside { key: A, at: 1, ..Default::default() });
        c.state.contacts.get_mut(&user).unwrap().key_at = 2;
        c.their_key_refused(&user, B);
        c.their_key_refused(&user, A);
        assert!(c.word_way(&user));
        for key in [B, A] {
            assert_eq!(c.word_key(&user), Some(key));
            c.word_refused(&user, key);
        }
        assert_eq!(c.word_key(&user), None, "each once");
        c.word_refused(&user, B);
        assert_eq!(c.word_key(&user), Some(A), "the latest tried again: the others too");
        c.take_key(&user, C, 0, 9);
        assert_eq!((c.word_key(&user), c.word_way(&user), c.word_tried.len()), (None, false, 0));
    }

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

    fn client(friend: &str, held: [u8; 32]) -> Client<crate::demo::Demo> {
        let line = std::sync::Arc::new(Offline);
        let mut client = Client::registering(line, "KEYS", None, None, None, crate::Push::none(), None).unwrap();
        client
            .state
            .contacts
            .insert(friend.into(), Contact { accepted: true, profile_key: Some(held), ..Default::default() });
        client
    }

    /// The held key refused, a sibling has another in the storage: used at once; or, refused here before, left there.
    #[test]
    fn a_siblings_key_in_the_storage_is_used_and_never_wiped() {
        let user = "ab".repeat(16);
        for refused_before in [false, true] {
            let mut c = client(&user, A);
            c.store_key(&user, Some(B));
            if refused_before {
                c.state.contacts.get_mut(&user).unwrap().put_aside(KeyAside {
                    key: B,
                    refused_at: 1,
                    ..Default::default()
                });
            }
            c.their_key_refused(&user, A);
            let held = c.state.contacts.get(&user).unwrap().profile_key;
            assert_eq!(held, (!refused_before).then_some(B));
            assert_eq!(c.state.lists.key(&user).unwrap().value, Some(oyip::b64(&B)), "kept for the sibling");
        }
    }

    /// The word of a group's change leaves the endorsement of an earlier word as it is.
    #[test]
    fn a_groups_word_touches_no_earlier_one() {
        let user = "ab".repeat(16);
        let mut c = client(&user, A);
        c.enqueue(&user, vec![1]);
        c.state.outbox[0].parting = Some("theirs".into());
        c.state
            .groups
            .insert("g".into(), crate::state::Group { key: "07".repeat(32), revision: 1, ..Default::default() });
        let _ = c.tell("g", None);
        assert_eq!(c.state.outbox[0].parting.as_deref(), Some("theirs"));
    }

    #[test]
    fn the_keys_kept_are_bounded() {
        let mut c = Contact::default();
        for i in 0..100u8 {
            c.key_named([i; 32], 0, u64::from(i));
        }
        assert_eq!((c.profile_key, c.keys_aside.len()), (Some([99; 32]), KEYS_ASIDE));
    }
}
