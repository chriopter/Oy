use super::*;

/// What sending means once the message is queued and saved: no answer, a `429` or any other "not now" is no failure,
/// it waits. Nor is a failed save after it: the saved outbox still has it, and a second copy is known by its plaintext.
pub(crate) fn queued(result: Result<()>) -> Result<()> {
    match result {
        Err(error) if retry_later(&error) => Ok(()),
        other => other,
    }
}

/// Too many requests, as the hub said it or for the rest of the time it named (`Client::asking`).
pub(crate) fn is_limit(error: &Error) -> bool {
    matches!(error, Error::Limited(_) | Error::Refused(status::RATE_LIMITED))
}

/// How long a message waits for a friend's new key after the hub refused the one held (spec 3.3): a rotation reaches
/// everyone within minutes, or when the friend's app next runs.
const KEY_WAIT_MS: u64 = 24 * HOUR_MS;

impl<C: AppContent> Client<C> {
    /// Sends the outbox now, the message just queued and saved. What cannot go now waits: the send succeeded (3.2), so
    /// the app never sends it a second time.
    pub(crate) fn deliver_now(&mut self) -> Result<()> {
        queued(self.deliver())
    }

    /// Makes the envelopes of what waits for `user` where its session is there (local work; the rest at send).
    pub(super) fn encrypt_waiting(&mut self, user: &str) {
        if self.delivering.contains(user)
            || self.devices_of(user).is_empty()
            || self.no_session(user)
            || self.blocked(user)
        {
            return;
        }
        for i in 0..self.state.outbox.len() {
            let item = &self.state.outbox[i];
            if item.user != user || !item.payloads.is_empty() || item.device.is_some() || !self.still_in_group(item) {
                continue;
            }
            let plain = item.plain.clone();
            let audience = item.audience.clone();
            if let Ok((payloads, made_for)) = self.atomic(|c| c.encrypt_for(user, &plain, false, &audience)) {
                let item = &mut self.state.outbox[i];
                item.payloads = payloads;
                item.made_for = made_for;
                self.beside.envelopes_unsaved.set(true);
            }
        }
    }

    pub(super) fn enqueue(&mut self, user: &str, plain: Vec<u8>) {
        self.enqueue_with_urgency(user, plain, false);
    }

    pub(super) fn enqueue_with_urgency(&mut self, user: &str, plain: Vec<u8>, non_urgent: bool) {
        self.state.next_seq += 1;
        let (queued_at, seq, user) = ((self.clock)(), self.state.next_seq, user.to_owned());
        self.state.outbox.push_back(Outgoing { queued_at, seq, user, plain, non_urgent, ..Default::default() });
        self.prune_outbox();
    }

    /// Keep recent envelopes, newest first for the cap, without changing their delivery order.
    pub(super) fn prune_outbox(&mut self) -> bool {
        let now = (self.clock)();
        let mut counts = BTreeMap::new();
        let mut dropped = Vec::new();
        for item in self.state.outbox.iter().rev() {
            let count = counts.entry(item.user.clone()).or_insert(0usize);
            if now.saturating_sub(item.queued_at) > OUTBOX_KEPT_MS || *count >= OUTBOX_PER_RECIPIENT {
                dropped.push(item.seq);
            } else {
                *count += 1;
            }
        }
        for seq in &dropped {
            self.end_waiting(*seq, "outbox retention limit");
        }
        !dropped.is_empty()
    }

    /// Takes a message that goes no more out of the outbox.
    fn forget_waiting(&mut self, seq: u64, why: &str) -> Option<Outgoing> {
        let at = self.state.outbox.iter().position(|item| item.seq == seq)?;
        let item = self.state.outbox.get(at).cloned()?;
        self.key_lost(seq, &item.user);
        self.state.outbox.remove(at);
        self.drop_one(why.to_owned());
        Some(item)
    }

    /// Ends a message's wait: it goes no more, and the app is told if the user sent it (`Event::NotSent`).
    pub(crate) fn end_waiting(&mut self, seq: u64, why: &str) {
        let Some(item) = self.forget_waiting(seq, why) else { return };
        if !urgent::<C>(&item.plain, item.non_urgent || item.device.is_some()) {
            return;
        }
        let plain = decode::<Plain>(&item.plain).ok();
        if let Some(message) = plain.and_then(|p| Message::<C>::decode(p.content.as_slice()).ok()) {
            let group = message.group.map(|tag| groups::group_id_of(&tag.key));
            let (sent_at_ms, content) = (message.sent_at_ms, message.content);
            self.push_event(Event::NotSent { user: item.user, group, sent_at_ms, content });
        }
    }

    /// Whether `user` is on the account's friend list (added, written to or accepted; a stateless account has none).
    pub(crate) fn is_friend(&mut self, user: &str) -> bool {
        self.open_page_of(user);
        self.state.lists.friend(user).is_some_and(|f| !f.removed.value)
    }

    /// Whether the hub refused the key held of a friend and the new one is not here yet (spec 3.3).
    pub(crate) fn key_awaited(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|c| c.key_refused_at > 0 && c.profile_key.is_none())
    }

    /// Ends what waited `KEY_WAIT_MS` for a friend's new key; called with the inbox read, where it would be.
    pub(crate) fn end_unkeyed(&mut self) {
        let now = (self.clock)();
        let refused_at = |user: &str| self.state.contacts.get(user).map_or(0, |c| c.key_refused_at);
        let ended: Vec<u64> = (self.state.outbox.iter())
            .filter(|item| now.saturating_sub(item.queued_at) > KEY_WAIT_MS && !item.as_request)
            .filter(|item| self.key_awaited(&item.user) && self.group_send_token(&item.user).is_none())
            .filter(|item| now.saturating_sub(refused_at(&item.user)) > KEY_WAIT_MS)
            .map(|item| item.seq)
            .collect();
        for seq in ended {
            self.forget_waiting(seq, "a friend's new key did not come");
        }
    }

    /// The person chose to send what waits for `user` as a request (spec 3.3): signed, so the hub learns who writes to
    /// them; a friend answers it with their new key. Only what waits now, never what is written later. After
    /// `Event::NotSent`: `send` its content again, then this.
    pub fn send_as_request(&mut self, user: &str) -> Result<Vec<Event<C>>> {
        let result = (|| {
            for item in self.state.outbox.iter_mut().filter(|item| item.user == user) {
                item.as_request = true;
            }
            self.persist()?;
            self.deliver_now()
        })();
        self.finish(result)
    }

    /// Queues a `PlaintextContent` for one device of a user (a decryption error, spec 3.2): no session needed.
    pub(super) fn enqueue_plaintext(&mut self, user: &str, device: Key, content: Vec<u8>) {
        self.enqueue(user, content);
        if let Some(item) = self.state.outbox.back_mut() {
            item.device = Some(device);
        }
    }

    /// Someone taken off the list: what waits for them alone goes no more (messages, this account's key), nor a
    /// message's copy to the own devices. What goes to them as a group's member stays.
    pub(crate) fn drop_waiting(&mut self, user: &str) {
        let member = self.in_joined_group(user);
        let to = user_bytes(user).ok();
        let dropped: Vec<u64> = (self.state.outbox.iter())
            .filter(|item| {
                let Ok(plain) = decode::<Plain>(&item.plain) else { return false };
                let Ok(message) = Message::<C>::decode(plain.content.as_slice()) else { return false };
                let key = matches!(message.content.control(), Some(Control::ProfileKey(_)));
                let theirs = item.user == user && (shown(&message.content) || key && !member);
                let copy = item.user == self.state.user_id && plain.to.is_some() && plain.to == to;
                message.group.is_none() && (theirs || copy && shown(&message.content))
            })
            .map(|item| item.seq)
            .collect();
        for seq in &dropped {
            self.key_lost(*seq, user);
        }
        self.state.outbox.retain(|item| !dropped.contains(&item.seq));
    }

    /// Whether this blob went to the user already in the same conversation (1:1 or that group), among the last kept.
    pub(crate) fn sent_media(&self, user: &str, id: &[u8; 16], group: Option<&oyip::seal::control::GroupKey>) -> bool {
        self.state.contacts.get(user).is_some_and(|c| {
            c.sent.iter().any(|plaintext| {
                Message::<C>::decode(plaintext).is_ok_and(|m| {
                    m.group.as_ref().map(|g| &g.key) == group && m.content.media().is_some_and(|media| &media.id == id)
                })
            })
        })
    }

    // ---- delivery ----

    /// Sends the outbox in order per user, taking in any device the hub names (3.2), until the outbox moves.
    pub(super) fn deliver(&mut self) -> Result<()> {
        // One that fetches the certificate others wait for is a round more; it may be signed anew once.
        let (mut rounds, mut fetches) = (DEVICE_ROUNDS, 2);
        while rounds > 0 {
            rounds -= 1;
            self.prepare()?;
            let deliveries = self.deliveries()?;
            let answers = deliveries.send();
            let certified = self.certified(&deliveries, &answers);
            let again = self.delivered(&deliveries, answers)?;
            let certified = certified? && deliveries.awaited;
            if certified && fetches > 0 {
                (rounds, fetches) = (rounds + 1, fetches - 1);
            } else if !again {
                break;
            }
        }
        Ok(())
    }

    /// Takes the answer to the certificate asked for with `deliveries`, if one was: whether what waits for it may go
    /// on (`certificate_answered`).
    pub(super) fn certified(&mut self, deliveries: &Deliveries, answers: &[Option<Answer>]) -> Result<bool> {
        if deliveries.certificate.is_none() {
            return Ok(true);
        }
        let unanswered = Err("no answer".to_owned());
        let answer = answers.get(deliveries.items.len()).and_then(Option::as_ref);
        self.certificate_answered(answer.unwrap_or(&unanswered))
    }

    /// Holds what shares the limit a `429` named for its time (spec 4.1): every delivery, or what goes signed.
    pub(super) fn limit_holds(&mut self, response: &Response) {
        let now = self.monotonic();
        match limit_of(response) {
            Some(Limit::Address(wait) | Limit::All(wait)) => {
                // Not all phones behind one address at once (one told outside has it in it).
                let wait = match ohttp::limit_told(response) {
                    Some(ms) => ms,
                    None => wait + ohttp::jitter(wait),
                };
                self.held_until.deliveries = self.held_until.deliveries.max(now + wait);
            }
            Some(Limit::Device(wait)) => self.held_until.signed = self.held_until.signed.max(now + wait),
            Some(Limit::Recipient(_)) | None => {}
        }
    }

    /// Whether a queued message may still go: one of a group only while this account and its user are in the group.
    pub(super) fn still_in_group(&self, item: &Outgoing) -> bool {
        let tag = decode::<oyip::seal::envelope::Plain>(&item.plain)
            .ok()
            .and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok())
            .and_then(|m| m.group);
        self.both_in(tag.as_ref(), &item.user)
    }

    /// The sessions the outbox needs, from the hub. A user it cannot get them for now waits.
    pub(super) fn prepare(&mut self) -> Result<()> {
        if self.prune_outbox() {
            self.persist()?;
        }
        let now = (self.clock)();
        let outdated = self.state.contacts.indexed(&crate::state::Ix::Outdated);
        for user in outdated {
            self.note_updated(&user);
        }
        let users: BTreeSet<String> = self
            .state
            .outbox
            .iter()
            .filter(|item| item.device.is_none() && !self.blocked(&item.user) && !self.delivering.contains(&item.user))
            .filter(|item| self.roster_unknown(&item.user) || self.missing_session(&item.user, &item.audience))
            .filter(|item| !self.state.contacts.get(&item.user).is_some_and(|c| c.unconfirmed))
            .filter(|item| {
                self.state.contacts.get(&item.user).is_none_or(|c| passed(now, c.outdated_at, OUTDATED_RETRY_MS))
            })
            .map(|item| item.user.clone())
            .collect();
        // A `429` to a lookup (or to what goes signed) holds them all for its time: never asked again at once.
        let mono = self.monotonic();
        if self.held_until.lookups > mono || self.held_until.signed > mono {
            return Ok(());
        }
        self.lookup_wait.retain(|_, until| *until > mono);
        // A group without any, or not to be had now: another one with the same member in it does as well.
        let mut tried = BTreeSet::new();
        while let Some(id) = self.endorsements_to_ask(&tried) {
            tried.insert(id.clone());
            match self.fetch_endorsements(&id) {
                Ok(()) => {}
                Err(error) if self.limited(&error) => return Ok(()),
                Err(error @ (Error::Save(_) | Error::Replaced)) => return Err(error),
                // Not now: what needs them waits on (`deliveries`). No answer at all: none for the others either.
                Err(Error::Refused(_)) => {}
                Err(_) => break,
            }
        }
        for user in users {
            if self.lookup_wait.contains_key(&user) {
                continue;
            }
            match self.fetch_bundles(&user) {
                // No device or no bundle for one (a contact's is `outdated_at`'s), as below.
                Ok(()) if self.roster_unknown(&user) || (user == self.state.user_id && self.no_session(&user)) => {
                    self.lookup_wait.insert(user, mono + OUTDATED_RETRY_MS);
                }
                Ok(()) => {}
                Err(error) if self.limited(&error) => break,
                Err(error) if retryable(&error) || error == Error::Unconfirmed => {}
                Err(error @ (Error::Save(_) | Error::Replaced)) => return Err(error),
                Err(Error::NoSuchAccount) => self.user_gone(&user),
                // Kept (an answer that does not verify must not lose a message), asked again in a while only.
                Err(error) => {
                    self.lookup_wait.insert(user, mono + OUTDATED_RETRY_MS);
                    self.drop_one(format!("sessions: {error}"));
                }
            }
        }
        Ok(())
    }

    /// Whether `error` is a `429` to a request the outbox needs first (a lookup, a group's endorsements): those then
    /// wait for its time, and after an address's limit every delivery too.
    pub(crate) fn limited(&mut self, error: &Error) -> bool {
        let now = self.monotonic();
        match error {
            Error::Limited(ms) => {
                self.held_until.lookups = self.held_until.lookups.max(now + ms);
                self.held_until.deliveries = self.held_until.deliveries.max(now + ms);
            }
            Error::Refused(status::RATE_LIMITED) => self.held_until.lookups = now + LOOKUP_LIMIT_WAIT_MS,
            _ => return false,
        }
        true
    }

    /// `Limited` for the rest of the time a `429` holds lookups: nobody asks the hub meanwhile.
    pub(crate) fn lookups_held(&self) -> Result<()> {
        match self.held_until.lookups.saturating_sub(self.monotonic()) {
            0 => Ok(()),
            wait => Err(Error::Limited(wait)),
        }
    }

    /// One request a send needs first: who a name is, somebody's keys, a group's endorsements. Not made while a `429`
    /// holds them (`Limited`, the time left); one it meets holds the next (`limited`: only what the hub said itself).
    pub(crate) fn asking<T>(&mut self, ask: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.lookups_held()?;
        let asked = ask(self);
        if let Err(error) = &asked {
            self.limited(error);
        }
        asked
    }

    /// What of the outbox can go now, in order per user, encrypted for the user's device with its device check (3.2);
    /// its users are marked as on their way. Local work: `Deliveries::send` posts, `delivered` takes the answers.
    pub(super) fn deliveries(&mut self) -> Result<Deliveries> {
        if self.replaced.get() {
            return Err(Error::Replaced);
        }
        if self.prune_outbox() {
            self.persist()?;
        }
        if self.state.block_access_due {
            return Ok(self.no_deliveries());
        }
        // Users whose envelopes another flush is sending, or that cannot be written to now: theirs wait, in order.
        let mut waiting = self.delivering.clone();
        let now = self.monotonic();
        // A request's hold ends at its time or with their key, however it came (an extension may have taken it in).
        let contacts = &self.state.contacts;
        self.state
            .request_wait
            .retain(|user, (until, _)| *until > now && contacts.get(user).is_none_or(|c| c.profile_key.is_none()));
        self.contact_wait.retain(|_, until| *until > now);
        let mut encrypted = false;
        let mut i = 0;
        while i < self.state.outbox.len() {
            let user = self.state.outbox[i].user.clone();
            // Nothing goes to a blocked user (3.3), nor to one whose new key waits for confirmation (2.3).
            let held = self.blocked(&user) || self.state.contacts.get(&user).is_some_and(|c| c.unconfirmed);
            if waiting.contains(&user) || held {
                waiting.insert(user);
                i += 1;
                continue;
            }
            // A group's Yo or media only while both are still in it (a change goes to everyone and carries no tag).
            if !self.still_in_group(&self.state.outbox[i]) {
                self.state.outbox.remove(i);
                self.note("a group's message after its member left".into());
                continue;
            }
            let current = self.roster_keys(&user);
            let item = &self.state.outbox[i];
            // Never redirect a repair or transcript to a device that joined later.
            if item.device.is_some_and(|key| !current.contains(&key))
                || (!item.audience.is_empty() && !item.audience.iter().any(|key| current.contains(key)))
            {
                self.state.outbox.remove(i);
                continue;
            }
            let item = &self.state.outbox[i];
            if item.payloads.is_empty() || item.made_for != current {
                // A plaintext (a decryption error) needs no session, only the device.
                if (item.device.is_none() && self.missing_session(&user, &item.audience)) || self.roster_unknown(&user)
                {
                    waiting.insert(user);
                    i += 1;
                    continue;
                }
                let (plain, plaintext) = (item.plain.clone(), item.device.is_some());
                let audience = item.device.map_or_else(|| item.audience.clone(), |d| vec![d]);
                match self.atomic(|c| c.encrypt_for(&user, &plain, plaintext, &audience)) {
                    Ok((payloads, made_for)) => {
                        let item = &mut self.state.outbox[i];
                        item.payloads = payloads;
                        item.made_for = made_for;
                        encrypted = true;
                        self.beside.envelopes_unsaved.set(true);
                    }
                    Err(Error::Protocol("no devices")) => {
                        self.state.outbox.remove(i);
                        self.drop_one("encrypt: protocol: no devices".into());
                        self.beside.envelopes_unsaved.set(true);
                        continue;
                    }
                    Err(error) => {
                        self.note(format!("encrypt: {error}"));
                        waiting.insert(user);
                    }
                }
            }
            i += 1;
        }
        // Saved before anything leaves: a crash after the hub took an envelope must not bring back the ratchet that
        // made it. A repeat after a crash is harmless: the receiver skips it.
        if encrypted || self.beside.envelopes_unsaved.get() {
            self.persist()?;
        }
        let mut items = Vec::new();
        let mut too_large = Vec::new();
        // What goes sealed waits for a certificate in date: never identified instead, that names its sender (4.1).
        let certificate = self.certificate();
        let mut awaited = false;
        let own = identity::account_pair(&self.state.account_secret)?;
        let mut first = BTreeSet::new();
        // Users one of whose envelopes a `429` holds (4.1): their next ones wait behind it, in order.
        let mut limited = BTreeSet::new();
        let unendorsed = self.endorsements_due();
        for item in &self.state.outbox {
            if item.payloads.is_empty() {
                continue;
            }
            if waiting.contains(&item.user) || self.beside.refused_until_read.contains(&item.user) {
                continue;
            }
            // A request held back by the hub's limit (`429`) waits, all but the key ahead of it: keys first (3.3).
            let leading = first.insert(item.user.clone());
            let key_may = leading && is_key::<C>(item);
            if self.state.request_wait.get(&item.user).is_some_and(|(_, key_refused)| *key_refused || !key_may) {
                continue;
            }
            // To this account's other devices: identified and signed, so the hub leaves out this one (Signal's sync).
            let sibling = item.user == self.state.user_id;
            let (account_key, access) = if sibling {
                (self.my_account_key(), None)
            } else if let Some(contact) = self.state.contacts.get(&item.user) {
                (contact.account_key, contact.profile_key)
            } else {
                continue;
            };
            let Ok(user) = user_bytes(&item.user) else { continue };
            let hash = oyip::net::devices::hash(&account_key, &item.made_for);
            let mut headers = vec![
                (api::HEADER_DEVICES.to_owned(), oyip::b64(&hash)),
                (api::HEADER_COPIES.to_owned(), "1".to_owned()),
                (
                    api::HEADER_URGENT.to_owned(),
                    urgent::<C>(&item.plain, item.non_urgent || item.device.is_some()).to_string(),
                ),
            ];
            if let Some(key) = access {
                headers.push((api::HEADER_ACCESS.to_owned(), oyip::b64(&access_key(&key))));
            }
            // Without their key, a fellow member's group send token (spec 3.4): sealed all the same.
            let endorsement = match access {
                None if !sibling && !item.as_request => {
                    self.group_send_token(&item.user).or_else(|| item.parting.clone())
                }
                _ => None,
            };
            let endorsed = endorsement.is_some();
            if let Some(token) = endorsement {
                headers.push((api::HEADER_GROUP_SEND.to_owned(), token));
            }
            // Identified only as a request (spec 3.3) or to an own device; an envelope per device.
            let identity = signal::identity_of(&account_key)?;
            let seals = access.is_some() || endorsed;
            // Held by a `429` for the time it named: not posted again before (4.1), so a limit is never hammered. Or
            // until the group's endorsements are here, or the hub takes them again (3.4), or a friend's new key (3.3):
            // signed instead, it names its sender. Only the person may choose that (`send_as_request`).
            if limited.contains(&item.user)
                || (!seals && !item.as_request && unendorsed.contains_key(&item.user))
                || (access.is_none() && !item.as_request && self.unendorsed(item.seq))
                || (!seals && !item.as_request && self.key_awaited(&item.user))
                || self.held_until.deliveries > now
                || (!seals && self.held_until.signed > now)
                || self.contact_wait.get(&item.user).is_some_and(|until| *until > now)
            {
                limited.insert(item.user.clone());
                continue;
            }
            let sealed = certificate.as_ref().filter(|_| seals);
            if seals && sealed.is_none() {
                awaited = true;
                limited.insert(item.user.clone());
                continue;
            }
            let copies: Result<Vec<api::CopyFor>> = item
                .payloads
                .iter()
                .map(|p| {
                    let envelope = match sealed {
                        Some(certificate) => {
                            sealed::seal(certificate, &own, &identity, &p.payload, self.small_envelopes)?
                        }
                        None => oyip::seal::envelope::pad(&p.payload, &oyip::seal::envelope::BUCKETS)?,
                    };
                    Ok(api::CopyFor { device: p.device, envelope: envelope.into() })
                })
                .collect();
            // Too large for an envelope (or a delivery): dropped, it can never go.
            let body = copies.map(|copies| encode(&api::Copies { copies }));
            let body = match body {
                Ok(body) if body.len() <= oyip::net::limits::MAX_DELIVERY_BODY => body,
                _ => {
                    too_large.push(item.seq);
                    continue;
                }
            };
            items.push(Delivery {
                access,
                endorsed,
                sealed: sealed.is_some(),
                seq: item.seq,
                user: item.user.clone(),
                path: api::deliver_path(&user),
                headers,
                envelope: body,
            });
        }
        if !too_large.is_empty() {
            self.state.outbox.retain(|item| !too_large.contains(&item.seq));
            for _ in &too_large {
                self.drop_one("too large for an envelope".into());
            }
        }
        for delivery in items.iter_mut().filter(|d| !d.sealed) {
            let (signed, _) = self.sign("POST", &delivery.path, &delivery.envelope);
            delivery.headers.extend(signed);
        }
        self.delivering.extend(items.iter().map(|d| d.user.clone()));
        let certificate = if awaited { self.certificate_ask(true) } else { None };
        let awaited = certificate.is_some();
        Ok(Deliveries { transport: self.transport.clone(), items, to: None, certificate, awaited })
    }

    /// Takes the hub's answers: what it took leaves the outbox, what it refused for good is dropped, the rest waits.
    /// A `409` names the user's device as it is: taken in, and `true`, so the outbox goes again for it.
    pub(super) fn delivered(&mut self, deliveries: &Deliveries, answers: Vec<Option<Answer>>) -> Result<bool> {
        let mut done = BTreeSet::new();
        let mut gone = BTreeSet::new();
        let mut save_wait = false;
        let mut recover = BTreeSet::new();
        let mut changed = false;
        let mut result = Ok(());
        for (item, answer) in deliveries.items.iter().zip(answers) {
            self.delivering.remove(&item.user);
            // Signed with a time the hub's window missed: its clock kept, the envelope goes again, signed anew.
            if let Some(Ok(response)) = &answer {
                if !item.sealed && self.hub_told_time(response) {
                    changed = true;
                    continue;
                }
            }
            if let Some(answer) = &answer {
                self.last_answer.insert(item.user.clone(), answer.as_ref().map_or(0, |r| r.status));
            }
            match answer {
                Some(Ok(response)) if response.status == status::ACCEPTED => {
                    done.insert(item.seq);
                    if item.endorsed {
                        self.endorsed_sent += 1;
                    }
                }
                Some(Ok(response)) if response.status == status::CONFLICT => {
                    let roster = decode::<api::Devices>(&response.body).map_err(Error::from);
                    match roster.and_then(|devices| crate::validate_roster(&devices.devices).map(|()| devices)) {
                        Ok(devices) => match self
                            .read_before_roster(&item.user, &devices.devices)
                            .and_then(|()| self.take_devices(&item.user, devices.account_key, &devices.devices, None))
                        {
                            Ok(()) => {
                                self.lookup_wait.remove(&item.user);
                                // A device the pinned identity does not vouch for yet: its newer roster asked for.
                                self.refresh_identity(&item.user);
                                changed = true;
                            }
                            // The inbox could not be read first: the envelope waits like any "not now".
                            Err(error) if retryable(&error) => self.note(format!("roster later: {error}")),
                            Err(error) => result = Err(error),
                        },
                        // The hub did not take it: kept, and tried again like any "not now".
                        Err(_) => self.note("hub answered 409 without a readable roster".into()),
                    }
                }
                Some(Ok(response)) if response.status == status::NOT_FOUND => {
                    done.insert(item.seq);
                    gone.insert(item.user.clone());
                }
                // The key shown is not the recipient's any more, or they take no requests and this account is no
                // contact (3.3).
                Some(Ok(response))
                    if response.status == status::FORBIDDEN
                        || (response.status == status::UNAUTHORIZED && item.access.is_some()) =>
                {
                    // A contact's key that changed: forgotten, the new one may wait in the inbox; it goes again after
                    // the next receive. Only a request's `403` drops it: a forgotten key never loses a message.
                    if let Some(contact) =
                        self.state.contacts.get_mut(&item.user).filter(|c| c.profile_key == item.access)
                    {
                        contact.profile_key = None;
                        self.forget_key_stored(&item.user);
                        // A friend's: what goes to them waits for the new one (`key_awaited`).
                        if item.access.is_some() && self.is_friend(&item.user) {
                            let now = (self.clock)().max(1);
                            if let Some(contact) = self.state.contacts.get_mut(&item.user) {
                                contact.key_refused_at = now;
                            }
                        }
                    }
                    // A group send token refused (expired): the endorsements are fetched anew, it goes again after the
                    // next read.
                    if item.endorsed && self.endorsement_refused(item.seq, &item.user) {
                        let old = self.state.outbox.iter().any(|o| o.seq == item.seq && self.waited_out(o));
                        if old {
                            self.end_waiting(item.seq, "a group's member, its endorsement refused");
                            continue;
                        }
                    }
                    match self.state.outbox.iter_mut().find(|o| o.seq == item.seq) {
                        Some(kept) if item.access.is_some() || item.endorsed => {
                            // One refresh for this envelope; then it waits (`key_awaited`, `unendorsed`), or to
                            // someone neither a friend nor in a group goes as a request.
                            if !kept.refused {
                                recover.insert(item.user.clone());
                            }
                            kept.refused = true;
                            changed = true;
                        }
                        _ => self.end_waiting(item.seq, "the recipient takes no requests"),
                    }
                }
                // A `429` holds what shares its limit for the time it names (spec 4.1), then it goes by itself.
                Some(Ok(response)) if limit_of(&response).is_some() => {
                    let now = self.monotonic();
                    match limit_of(&response) {
                        // A contact's delivery past the recipient's inbound bytes: theirs wait, key or not.
                        Some(Limit::Recipient(wait)) if item.access.is_some() || item.endorsed => {
                            self.contact_wait.insert(item.user.clone(), now + wait);
                        }
                        // A request past its bucket (3.3): until then, or until their key comes.
                        Some(Limit::Recipient(wait)) => {
                            let key_refused = self.state.request_wait.contains_key(&item.user);
                            self.state.request_wait.insert(item.user.clone(), (now + wait, key_refused));
                            save_wait = true;
                        }
                        _ => self.limit_holds(&response),
                    }
                }
                Some(Ok(response)) if gone_for_good(response.status) => {
                    done.insert(item.seq);
                    self.key_lost(item.seq, &item.user);
                    self.drop_one(format!("hub refused delivery: {}", response.status));
                    self.refused_for_good.insert(item.user.clone(), response.status);
                }
                // Rate limit, hub trouble, no network, or held behind such an answer: later, in the same order.
                _ => {}
            }
        }
        self.state.outbox.retain(|item| !done.contains(&item.seq));
        let outbox = &self.state.outbox;
        self.endorse_refused.retain(|seq, _| outbox.iter().any(|o| o.seq == *seq));
        for user in gone {
            self.user_gone(&user);
        }
        if save_wait {
            self.persist()?;
        }
        for user in recover {
            // The hub never has the plaintext profile key: its encrypted update is read first, then the device
            // refreshed; not a friend's, as a signed lookup right after the refusal names who wrote to whom.
            self.receive_all(0)?;
            if !self.is_friend(&user) {
                self.fetch_bundles(&user)?;
            }
        }
        result.map(|()| changed)
    }

    /// A key's envelope the hub would not take: due again with the next occasion (spec 3.3).
    pub(super) fn key_lost(&mut self, seq: u64, user: &str) {
        if self.state.outbox.iter().any(|o| o.seq == seq && is_key::<C>(o)) {
            if let Some(contact) = self.state.contacts.get_mut(user) {
                (contact.key_given, contact.key_resent_at) = (false, 0);
            }
        }
    }

    /// The hub knows no such user any more (`404`): its session and what waits for it go, its handles are forgotten
    /// (the name may be someone else's now), and sending to it is `NotOnYo`.
    pub(super) fn user_gone(&mut self, user: &str) {
        let Some(contact) = self.state.contacts.get_mut(user) else { return };
        contact.gone = true;
        contact.handles.clear();
        self.forget_device(user);
        self.state.outbox.retain(|item| item.user != user);
    }
}
