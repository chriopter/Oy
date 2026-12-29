use super::*;

/// How long the hub is not asked again whether this device is still listed after it did not say (`Client::ask_listed`):
/// what waits for that waits alone.
const LISTED_PAUSE_MS: u64 = 30_000;

/// What sending means once the message is queued and saved: no answer, a `429` or any other "not now" is no failure,
/// it waits. Nor is a failed save after it: the saved outbox still has it, and a second copy is known by its plaintext.
pub(crate) fn queued(result: Result<()>) -> Result<()> {
    match result {
        Err(error) if retry_later(&error) => Ok(()),
        other => other,
    }
}

/// Too many requests, as the hub said it or for the rest of the time it named (`Client::asking`); of the inbox's too.
pub(crate) fn is_limit(error: &Error) -> bool {
    matches!(error, Error::Limited(_) | Error::InboxBusy | Error::Refused(status::RATE_LIMITED))
}

/// How long a message waits for a friend's new key after the hub refused the one held (spec 3.3): a rotation reaches
/// everyone within minutes, or when the friend's app next runs.
const KEY_WAIT_MS: u64 = 24 * HOUR_MS;
/// How long the inbox counts as just read (`settle`): the round that read it.
const INBOX_READ_MS: u64 = 60_000;

/// Whether the hub was not asked yet for a message that is none of this account's key (`Outgoing::untold`).
fn is_fresh<C: AppContent>(item: &Outgoing) -> bool {
    !item.untold && !item.as_request && !is_key::<C>(item)
}

impl<C: AppContent> Client<C> {
    /// Sends the outbox now, the message just queued and saved. What cannot go now waits: the send succeeded (3.2), so
    /// the app never sends it a second time.
    pub(crate) fn deliver_now(&mut self) -> Result<()> {
        queued(self.deliver())
    }

    /// For a client behind a lock: what a step would deliver itself only waits, for envelopes go on several threads, and
    /// the lock's turn is one thread's. The caller sends it once the lock is free (`shared::deliver_left`).
    pub fn leave_outbox(&mut self) {
        self.leaves_outbox = Some(false);
    }

    /// For a step behind a lock whose end says what became of its delivery: it goes in it, on the turn's own thread.
    pub fn deliver_here(&mut self, here: bool) {
        self.delivers_here = here;
    }

    /// Whether the step since `leave_outbox` left something to go.
    pub fn outbox_left(&mut self) -> bool {
        self.leaves_outbox.take().unwrap_or(false)
    }

    /// Makes the envelopes of what waits for `user` where its session is there (local work; the rest at send).
    pub(super) fn encrypt_waiting(&mut self, user: &str) {
        if self.on_its_way(user) || self.devices_of(user).is_empty() || self.no_session(user) || self.blocked(user) {
            return;
        }
        self.split_for_roster();
        for i in 0..self.state.outbox.len() {
            let item = &self.state.outbox[i];
            if item.user != user || !item.payloads.is_empty() || item.device.is_some() || !self.still_in_group(item) {
                continue;
            }
            if self.goes_once(item.seq) {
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
        self.settle();
    }

    /// The one place that ends what waits: past the retention limit; or, with the inbox just read to its end (a key may
    /// have been there), after `KEY_WAIT_MS` for a friend's new key, or `UNENDORSED_MS` for an endorsement once the hub
    /// said "no" again. Never what is on its way. Called when something is queued, the inbox was read, or the hub said
    /// "no". Whether anything ended. Copies that wait for the signed roster have a cap of their own: they push out none
    /// that can go.
    pub(super) fn settle(&mut self) -> bool {
        let now = (self.clock)();
        let read = self.beside.inbox_read_at.is_some_and(|at| !passed(self.monotonic(), at, INBOX_READ_MS));
        let mut counts = BTreeMap::new();
        let (mut kept, mut unendorsed, mut unkeyed) = (Vec::new(), Vec::new(), Vec::new());
        for item in self.state.outbox.iter().rev() {
            let count = counts.entry((item.user.as_str(), self.waits_for_roster(item))).or_insert(0usize);
            let age = now.saturating_sub(item.queued_at);
            if self.on_its_way(&item.user) {
                *count += 1;
            } else if age > OUTBOX_KEPT_MS || *count >= OUTBOX_PER_RECIPIENT && !is_key::<C>(item) {
                // This account's key stays: one at most waits, and an answer to it brings theirs.
                kept.push(item.seq);
            } else {
                *count += 1;
                if !read || age <= KEY_WAIT_MS || item.as_request {
                    continue;
                }
                let refused = self.unendorsed(item.seq) && !self.has_key(&item.user);
                let due = self.endorsement_due(item);
                if refused || due.is_some() {
                    let no = refused || due.is_some_and(|id| !self.may_ask_endorsements(&id));
                    if no && age > groups::UNENDORSED_MS {
                        unendorsed.push(item.seq);
                    }
                } else if self.key_awaited(&item.user)
                    && self.group_send_token(&item.user).is_none()
                    && item.parting.is_none()
                    && now.saturating_sub(self.state.contacts.get(&item.user).map_or(0, |c| c.key_refused_at))
                        > KEY_WAIT_MS
                {
                    unkeyed.push(item.seq);
                }
            }
        }
        let ended = !kept.is_empty() || !unendorsed.is_empty() || !unkeyed.is_empty();
        for seq in kept {
            self.end_waiting(seq, "outbox retention limit");
        }
        for seq in unendorsed {
            self.end_waiting(seq, "a group's member without an endorsement");
        }
        for seq in unkeyed {
            self.end_waiting(seq, "a friend's new key did not come");
        }
        ended
    }

    /// Takes a message that goes no more out of the outbox.
    fn forget_waiting(&mut self, seq: u64, why: &str) -> Option<Outgoing> {
        let item = self.take_waiting(seq)?;
        self.drop_one(why.to_owned());
        Some(item)
    }

    fn take_waiting(&mut self, seq: u64) -> Option<Outgoing> {
        let at = self.state.outbox.iter().position(|item| item.seq == seq)?;
        let item = self.state.outbox.get(at).cloned()?;
        self.key_lost(seq, &item.user);
        self.forget_sent(&item);
        self.state.outbox.remove(at);
        Some(item)
    }

    /// What did not go is not among what was sent: sent again, a photo is not taken for one that arrived (`sent_media`).
    fn forget_sent(&mut self, item: &Outgoing) {
        let plain = decode::<Plain>(&item.plain).ok().filter(|_| item.device.is_none());
        let Some(message) = plain.and_then(|p| Message::<C>::decode(p.content.as_slice()).ok()) else { return };
        if message.content.media().is_none() {
            return;
        }
        if let Err(error) = self.take_trail(&item.user) {
            self.note(format!("resend trail: {error}"));
        }
        let at = message.sent_at_ms;
        if let Some(contact) = self.state.contacts.get_mut(&item.user) {
            contact.sent.retain(|sent| Message::<C>::decode(sent).map_or(true, |m| m.sent_at_ms != at));
            contact.sent_devices.remove(&at);
        }
    }

    fn forget_unsent_group(&mut self, item: &Outgoing) {
        let plain = decode::<Plain>(&item.plain).ok().filter(|_| item.device.is_none());
        let Some(message) = plain.and_then(|p| Message::<C>::decode(p.content.as_slice()).ok()) else { return };
        if let Err(error) = self.take_trail(&item.user) {
            self.note(format!("resend trail: {error}"));
        }
        let at = message.sent_at_ms;
        if let Some(contact) = self.state.contacts.get_mut(&item.user) {
            contact.sent.retain(|sent| Message::<C>::decode(sent).map_or(true, |m| m.sent_at_ms != at));
            contact.sent_devices.remove(&at);
        }
    }

    /// Whether `item` asks for a group's message, is one sent again to who is no fellow member now (`Outgoing::resent`),
    /// or a step's key 1.1 left here (`TYPE_MESSAGE_KEY`): sealed only.
    fn is_group_repair(&self, item: &Outgoing) -> bool {
        if item.user == self.state.user_id {
            return false;
        }
        if item.resent {
            return true;
        }
        match item.device.is_some() {
            true => crate::kept_once::is_sender_key_ask(&item.plain),
            false => decode::<Plain>(&item.plain)
                .ok()
                .and_then(|p| oyip::seal::control::Frame::decode(p.content.as_slice()).ok())
                .is_some_and(|frame| frame.kind == oyip::seal::control::TYPE_MESSAGE_KEY),
        }
    }

    /// Ends a message's wait: it goes no more, and the app is told if the user sent it (`Event::NotSent`).
    pub(crate) fn end_waiting(&mut self, seq: u64, why: &str) {
        // For a friend's key alone: untold, as it may be a block, and to a caller's id as if taken.
        if self.state.outbox.iter().any(|item| item.seq == seq && self.waits_untold(item)) {
            self.commands_taken(&BTreeSet::from([seq]));
            self.take_waiting(seq);
            return;
        }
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

    /// Taken off the list and added again, no key of theirs here since: written to as a new contact, but told as a friend.
    /// Whether the hub takes that many requests, or they any, is not told: blocking stays local.
    pub(crate) fn anew(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|c| c.added_again > 0 && c.profile_key.is_none())
    }

    /// The first the person wrote to who was added again went as a request: enough to have their key for an answer, and
    /// what follows waits for it, sealed, so no limit of requests is met.
    fn asked_again(&mut self, user: &str, seq: u64) {
        let wrote = |i: &Outgoing| i.seq == seq && urgent::<C>(&i.plain, i.non_urgent || i.device.is_some());
        if !self.anew(user) || !self.state.outbox.iter().any(wrote) {
            return;
        }
        let now = (self.clock)().max(1);
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.added_again = 0;
            contact.key_refused_at = now;
        }
    }

    /// Something waits for `user` that the hub was not asked for yet (`Outgoing::untold`): it asks at once.
    pub(crate) fn fresh(&self, user: &str) -> bool {
        self.state.outbox.iter().any(|item| item.user == user && is_fresh::<C>(item))
    }

    fn all_fresh(&self) -> BTreeSet<String> {
        self.state.outbox.iter().filter(|item| is_fresh::<C>(item)).map(|item| item.user.clone()).collect()
    }

    /// The hub was asked for what waits for `user`, up to `seq`, and their key alone was wanting.
    fn now_untold(&mut self, user: &str, seq: u64) {
        if self.key_awaited(user)
            || self.anew(user)
            || self.state.contacts.get(user).is_some_and(|c| c.key_refused_at > 0)
        {
            for item in self.state.outbox.iter_mut().filter(|item| item.user == user && item.seq <= seq && !item.untold)
            {
                item.untold = true;
            }
        }
    }

    pub(crate) fn has_key(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|c| c.profile_key.is_some())
    }

    /// Whether this account said yes to `user`, however this device learned it: added, written to or accepted here, on
    /// another device, or on the friend list. A stateless account has no friends.
    pub(crate) fn is_friend(&mut self, user: &str) -> bool {
        self.open_page_of(user);
        self.befriended(user)
    }

    fn befriended(&self, user: &str) -> bool {
        self.state.lists.friend(user).is_some_and(|f| !f.removed.value)
            || !self.state.stateless && self.state.contacts.get(user).is_some_and(|c| c.accepted)
    }

    /// Whether what goes next to `user` waits for a friend's new key, no group standing for it.
    pub(crate) fn waits_for_key(&self, user: &str) -> bool {
        self.key_awaited(user)
            && self.group_send_token(user).is_none()
            && self.state.outbox.iter().find(|item| item.user == user).is_some_and(|item| !item.as_request)
    }

    /// Whether the hub refused the key held of a friend and the new one is not here yet (spec 3.3): here, or as the
    /// storage tells it, forgotten by another device or by a build that did not note it.
    pub(crate) fn key_awaited(&self, user: &str) -> bool {
        if self.has_key(user) {
            return false;
        }
        if self.state.contacts.get(user).is_some_and(|c| c.added_again > 0) {
            return false;
        }
        self.state.contacts.get(user).is_some_and(|c| c.key_refused_at > 0)
            || self.befriended(user) && self.state.lists.key(user).is_some_and(|f| f.value.is_none() && !f.unset())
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
        // In rounds its way is the caller's, once they are done (`shared::rounds`).
        if let Some(line) = self.line.as_mut() {
            line.delivers = true;
            return Ok(());
        }
        if let Some(left) = self.leaves_outbox.as_mut() {
            *left = true;
            return Ok(());
        }
        // One that fetches the certificate others wait for is a round more; it may be signed anew once.
        let (mut rounds, mut fetches) = (DEVICE_ROUNDS, 2);
        while rounds > 0 {
            rounds -= 1;
            self.prepare()?;
            let deliveries = self.next_deliveries()?;
            let none = deliveries.is_empty();
            let answers = if self.delivers_here { deliveries.send_on(1) } else { deliveries.send() };
            let certified = self.certified(&deliveries, &answers);
            let again = self.delivered(&deliveries, answers)?;
            let certified = certified? && deliveries.awaited;
            if certified && fetches > 0 {
                (rounds, fetches) = (rounds + 1, fetches - 1);
            } else if !again && (none || !self.listed_due()) {
                break;
            }
        }
        self.still_listed()
    }

    /// `deliveries`, or where nothing else can go now, what waits for `ask_listed`: nobody else's waits for that answer.
    pub(super) fn next_deliveries(&mut self) -> Result<Deliveries> {
        let deliveries = self.deliveries()?;
        if !deliveries.is_empty() || !self.listed_due() {
            return Ok(deliveries);
        }
        self.ask_listed()?;
        self.deliveries()
    }

    /// Whether something of `user` goes again only once the hub said that this device is still listed. Only beside other
    /// devices, one of which removes it: their copy goes signed, so this question tells the hub nothing new of who
    /// writes when.
    pub(super) fn listed_first(&self, user: &str) -> bool {
        !self.state.siblings.is_empty() && self.state.outbox.iter().any(|item| item.ask_listed && item.user == user)
    }

    /// Whether to ask now (`ask_listed`): something waits for it that nothing else holds.
    pub(super) fn listed_due(&self) -> bool {
        let now = self.monotonic();
        self.listed_pause <= now
            && self.held_until.deliveries <= now
            && self.held_until.signed <= now
            && !self.state.siblings.is_empty()
            && self.state.outbox.iter().any(|item| {
                item.ask_listed
                    && !self.on_its_way(&item.user)
                    && !self.blocked(&item.user)
                    && !self.contact_wait.get(&item.user).is_some_and(|until| *until > now)
            })
    }

    /// Before what the hub took is told as sent, where nothing signed that went with it said that this device is still one
    /// of its account (`unsure`): asked once. Removed: `Error::Replaced`. No answer: it is with the hub all the same.
    pub(super) fn still_listed(&mut self) -> Result<()> {
        // Alone, the question would tell the hub who wrote just now; beside other devices the signed copies do anyway.
        let unsure = std::mem::take(&mut self.beside.unsure) && !self.state.siblings.is_empty();
        if !unsure || self.held_until.signed > self.monotonic() {
            return Ok(());
        }
        match self.signed("GET", api::DEVICES, &[]) {
            _ if self.replaced.get() => Err(Error::Replaced),
            Err(error) if line::is_closed(&error) || matches!(error, Error::Save(_)) => Err(error),
            Ok(response) => {
                self.limit_holds(&response);
                Ok(())
            }
            Err(_) => Ok(()),
        }
    }

    /// Whether, of these answers, something sealed was taken while nothing signed says that this device is still listed:
    /// its copy for the own devices had no answer, or it went again (`Outgoing::tried`). What had none is tried from here
    /// on.
    fn note_unsure(&mut self, deliveries: &Deliveries, answers: &[Option<Answer>]) {
        let unsaid = |answer: &Option<Answer>| match answer {
            Some(Ok(response)) => response.status >= 500 && response.status != status::INSUFFICIENT_STORAGE,
            Some(Err(_)) => true,
            None => false,
        };
        let (mut taken_again, mut taken, mut known, mut copy_unsaid) = (false, false, false, false);
        for (item, answer) in deliveries.items.iter().zip(answers) {
            if !item.sealed {
                known |= answer.is_some() && !unsaid(answer);
                copy_unsaid |= unsaid(answer) && item.user == self.state.user_id;
                continue;
            }
            let accepted = matches!(answer, Some(Ok(response)) if response.status == status::ACCEPTED);
            let limited = matches!(answer, Some(Ok(response)) if limit_of(response).is_some());
            let again = unsaid(answer) || limited;
            taken |= accepted;
            let of_it = |entry: &Outgoing| match item.once.is_empty() {
                true => entry.seq == item.seq,
                false => item.once.iter().any(|(_, seq)| *seq == entry.seq),
            };
            for entry in self.state.outbox.iter_mut().filter(|entry| of_it(entry)) {
                taken_again |= accepted && entry.tried;
                entry.tried |= again;
            }
        }
        self.beside.unsure |= !known && (taken_again || taken && copy_unsaid);
    }

    /// Before what a `409` held up goes again: whether this device is still one of its account. Sealed, the hub takes a
    /// message whoever sends it; the answer to a signed request says whether the device is listed. Removed:
    /// `Error::Replaced`, and it does not go. No answer: it waits, and is asked for again after a pause.
    fn ask_listed(&mut self) -> Result<()> {
        match self.signed("GET", api::DEVICES, &[]) {
            Ok(response) if response.status == status::OK => {
                self.listed = true;
                return Ok(());
            }
            _ if self.replaced.get() => return Err(Error::Replaced),
            Err(error) if line::is_closed(&error) || matches!(error, Error::Save(_)) => return Err(error),
            Ok(response) => self.limit_holds(&response),
            Err(_) => {}
        }
        self.listed_pause = self.monotonic() + LISTED_PAUSE_MS;
        self.note("whether this device is still listed: no answer, later".into());
        Ok(())
    }

    /// This entry was refused for the recipient's devices: `ask_listed` before it goes again.
    pub(super) fn ask_before_again(&mut self, seq: u64) {
        let own = self.state.user_id.clone();
        // One to the own devices is signed: the hub sees whose it is.
        if let Some(item) = self.state.outbox.iter_mut().find(|item| item.seq == seq && item.user != own) {
            item.ask_listed = true;
        }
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

    /// Answers no step took in, for it got no turn or was not saved: the pauses they name hold all the same.
    pub(crate) fn hold_for_answers(&mut self, answers: &[Option<Answer>]) {
        for answer in answers.iter().flatten().flatten() {
            self.limit_holds(answer);
        }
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

    /// Whether a queued message may still go: one of a group only while this account and its user are in the group, or
    /// again to a device it went to while they were (`Outgoing::resent`).
    pub(super) fn still_in_group(&self, item: &Outgoing) -> bool {
        if item.resent {
            return true;
        }
        let tag = decode::<oyip::seal::envelope::Plain>(&item.plain)
            .ok()
            .and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok())
            .and_then(|m| m.group);
        self.both_in(tag.as_ref(), &item.user)
    }

    /// The sessions the outbox needs, from the hub. A user it cannot get them for now waits.
    pub(super) fn prepare(&mut self) -> Result<()> {
        let mono = self.monotonic();
        if self.asks_held() {
            return Ok(());
        }
        // First, so a device listed by now gets its session below.
        match self.ask_vault_for_unlisted() {
            Err(error) if self.limited(&error) => return Ok(()),
            asked => asked?,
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
            .filter(|item| item.device.is_none() && !self.blocked(&item.user) && !self.on_its_way(&item.user))
            .filter(|item| !self.waits_for_roster(item))
            .filter(|item| self.roster_unknown(&item.user) || self.missing_session(&item.user, &item.audience))
            .filter(|item| !self.state.contacts.get(&item.user).is_some_and(|c| c.unconfirmed))
            .filter(|item| {
                self.state.contacts.get(&item.user).is_none_or(|c| passed(now, c.outdated_at, OUTDATED_RETRY_MS))
            })
            .map(|item| item.user.clone())
            .collect();
        self.lookup_wait.retain(|_, until| *until > mono);
        // A group without any, or not to be had now: another one with the same member in it does as well.
        let mut tried = BTreeSet::new();
        while let Some(id) = self.endorsements_to_ask(&tried) {
            tried.insert(id.clone());
            match self.fetch_endorsements(&id) {
                Ok(()) => {}
                Err(error) if self.limited(&error) => return Ok(()),
                Err(error @ (Error::Save(_) | Error::Replaced)) => return Err(error),
                Err(error) if line::is_closed(&error) => {}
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

    /// Whether a `429` to a lookup (or to what goes signed) holds them all for its time: never asked again at once.
    pub(crate) fn asks_held(&self) -> bool {
        let now = self.monotonic();
        self.held_until.lookups > now || self.held_until.signed > now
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
        if self.line_open() {
            return Err(line::closed());
        }
        if self.replaced.get() {
            return Err(Error::Replaced);
        }
        // Whether a friend's key was refused is on their page of the storage too.
        let unkeyed: BTreeSet<String> =
            (self.state.outbox.iter()).filter(|i| !self.has_key(&i.user)).map(|i| i.user.clone()).collect();
        let unread: BTreeSet<String> = unkeyed.into_iter().filter(|user| !self.open_page_of(user)).collect();
        self.split_for_roster();
        self.settle_once()?;
        // Users whose envelopes another flush is sending, or that cannot be written to now: theirs wait, in order.
        let mut waiting = self.on_their_way();
        if !std::mem::take(&mut self.listed) && !self.state.siblings.is_empty() {
            waiting.extend(self.state.outbox.iter().filter(|item| item.ask_listed).map(|item| item.user.clone()));
        }
        let now = self.monotonic();
        // A request's hold ends at its time or with their key, however it came (an extension may have taken it in).
        let contacts = &self.state.contacts;
        self.state
            .request_wait
            .retain(|user, (until, _)| *until > now && contacts.get(user).is_none_or(|c| c.profile_key.is_none()));
        self.contact_wait.retain(|_, until| *until > now);
        let to: BTreeSet<String> = self.state.outbox.iter().map(|item| item.user.clone()).collect();
        for user in to.difference(&waiting) {
            self.later_key_first(user);
        }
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
                let removed = self.state.outbox.remove(i).expect("checked");
                self.forget_unsent_group(&removed);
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
            if self.waits_for_roster(item) || self.goes_once(item.seq) {
                i += 1;
                continue;
            }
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
        let (mut too_large, mut unsealed, mut receipts) = (Vec::new(), Vec::new(), Vec::new());
        // What goes sealed waits for a certificate in date: never identified instead, that names its sender (4.1).
        let certificate = self.certificate();
        let mut awaited = false;
        let own = identity::account_pair(&self.state.account_secret)?;
        let mut first = BTreeSet::new();
        // Users one of whose envelopes a `429` holds (4.1): their next ones wait behind it, in order.
        let mut limited = BTreeSet::new();
        let mut alone = Vec::new();
        let unendorsed = self.endorsements_due();
        let fresh = self.all_fresh();
        // Messages encrypted once, each with the accounts it goes to now.
        let mut went_once = BTreeMap::new();
        let mut once: Vec<Vec<(String, u64)>> = vec![Vec::new(); self.state.sent_once.len()];
        for item in &self.state.outbox {
            if let Some(at) = self.state.sent_once.iter().position(|once| once.entries.contains(&item.seq)) {
                // The first of theirs, and what comes after it waits for it.
                let held = waiting.contains(&item.user)
                    || self.contact_wait.get(&item.user).is_some_and(|until| *until > now)
                    || self.held_until.deliveries > now;
                // Several to one group go one after the other, as those to one account.
                let group = &self.state.sent_once[at].group;
                let next = went_once.get(&item.user) == Some(group);
                let leads = first.insert(item.user.clone()) && !limited.contains(&item.user);
                limited.insert(item.user.clone());
                if !held && (leads || next) {
                    went_once.insert(item.user.clone(), group.clone());
                    once[at].push((item.user.clone(), item.seq));
                } else {
                    went_once.remove(&item.user);
                }
                continue;
            }
            // Made before the roster dropped its device, or before the vault was enforced: not sent all the same.
            if item.payloads.is_empty() || self.waits_for_roster(item) {
                continue;
            }
            if waiting.contains(&item.user) || self.beside.refused_until_read.contains(&item.user) {
                continue;
            }
            // A request held back by the hub's limit (`429`) waits, all but the key ahead of it: keys first (3.3).
            let leading = first.insert(item.user.clone());
            let key_may = leading && is_key::<C>(item);
            // One just written to who was added again asks the hub all the same, with the old key: that is no request.
            let held = self.state.request_wait.get(&item.user);
            let asks = held.is_some() && self.anew(&item.user) && fresh.contains(&item.user);
            if held.is_some_and(|(_, key_refused)| *key_refused || !key_may) && !asks {
                continue;
            }
            // To this account's other devices: identified and signed, so the hub leaves out this one (Signal's sync).
            let sibling = item.user == self.state.user_id;
            let (account_key, access, word) = if sibling {
                (self.my_account_key(), None, false)
            } else if let Some(contact) = self.state.contacts.get(&item.user) {
                // One just written asks the hub as any does, so it takes as long and knows a network that is down.
                let again = match fresh.contains(&item.user) && !is_key::<C>(item) {
                    // None of theirs left: any key is refused the same.
                    true if self.key_awaited(&item.user) => {
                        contact.key_latest_refused().or_else(|| Some(new_profile_key()))
                    }
                    true => contact.key_latest_refused(),
                    false => contact.key_again((self.clock)()),
                };
                let again = again.filter(|_| !item.as_request);
                let again = again.filter(|_| self.group_send_token(&item.user).is_none());
                // This account's key goes with a key of theirs of before: only it brings two together who both have a
                // new one the other does not know (spec 3.3).
                let anew = contact.added_again > 0;
                let again = again.filter(|_| !anew || asks);
                let word = contact.profile_key.is_none() && !item.as_request && !anew && is_key::<C>(item);
                let before = if word { self.word_key(&item.user) } else { None };
                (contact.account_key, contact.profile_key.or(before).or(again), word)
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
                if word {
                    headers.push((api::HEADER_RETIRED.to_owned(), api::RETIRED_WORD.to_owned()));
                }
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
            // That word with no key left to show holds nothing back: what the person wrote behind it asks the hub.
            if word && !seals && fresh.contains(&item.user) && self.key_awaited(&item.user) {
                if leading {
                    first.remove(&item.user);
                }
                continue;
            }
            // Held by a `429` for the time it named: not posted again before (4.1), so a limit is never hammered. Or
            // until the group's endorsements are here, or the hub takes them again (3.4), or a friend's new key (3.3):
            // signed instead, it names its sender. Only the person may choose that (`send_as_request`).
            if limited.contains(&item.user)
                || (!seals && !item.as_request && unendorsed.contains_key(&item.user))
                || (access.is_none() && !item.as_request && self.unendorsed(item.seq))
                || (!seals && !item.as_request && (self.key_awaited(&item.user) || unread.contains(&item.user)))
                || self.held_until.deliveries > now
                || (!seals && self.held_until.signed > now)
                || self.contact_wait.get(&item.user).is_some_and(|until| *until > now)
            {
                limited.insert(item.user.clone());
                continue;
            }
            // That word alone waits: behind it their latest key is tried again, which the hub may know by now.
            let tried = self.word_tried.get(&item.user);
            if word && (self.word_waits(&item.user) || tried.is_some_and(|(_, until)| *until > now)) {
                // Nor what goes to several at once.
                if leading {
                    first.remove(&item.user);
                }
                continue;
            }
            // An answer to a friend goes sealed only: it waits for their key. "Could not be read" stays for that long,
            // as their session heals by it, and holds nothing else back; a receipt is owed again with their next word.
            let repair = self.is_group_repair(item);
            if !seals && !sibling && !item.as_request && self.befriended(&item.user) {
                let written = self.state.contacts.get(&item.user).is_some_and(|c| c.written_to);
                if repair || (item.device.is_some() && !written) {
                    continue;
                }
                if is_receipt::<C>(item) {
                    receipts.push(item.seq);
                    continue;
                }
            }
            if !seals && (repair || self.is_parting(item) || self.stray_key(item)) {
                unsealed.push(item.seq);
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
                word: word && access.is_some(),
                endorsed,
                sealed: sealed.is_some(),
                seq: item.seq,
                user: item.user.clone(),
                path: api::deliver_path(&user),
                headers,
                envelope: body,
                once: Vec::new(),
            });
        }
        for (at, to) in once.into_iter().enumerate().filter(|(_, to)| !to.is_empty()) {
            let Some(certificate) = &certificate else {
                awaited = true;
                continue;
            };
            match self.delivery_once(&self.state.sent_once[at], to, certificate) {
                Ok(delivery) => items.push(delivery),
                Err(error) => {
                    self.note(format!("a message for several at once: {error}"));
                    alone.push(at);
                }
            }
        }
        for at in alone.into_iter().rev() {
            self.state.sent_once.remove(at);
        }
        if !too_large.is_empty() {
            self.state.outbox.retain(|item| !too_large.contains(&item.seq));
            for _ in &too_large {
                self.drop_one("too large for an envelope".into());
            }
        }
        // No message is lost with a receipt: not counted among the dropped.
        self.state.outbox.retain(|item| !receipts.contains(&item.seq));
        for seq in unsealed {
            self.forget_waiting(seq, "a word to who cannot be told sealed");
        }
        for delivery in items.iter_mut().filter(|d| !d.sealed) {
            let (signed, _) = self.sign("POST", &delivery.path, &delivery.envelope);
            delivery.headers.extend(signed);
        }
        if items.iter().any(|d| d.user == self.state.user_id) {
            self.storage_cache.told = None;
        }
        let going = Arc::new(());
        self.delivering.retain(|_, going| going.strong_count() > 0);
        let users = items.iter().flat_map(|d| d.once.iter().map(|(user, _)| user).chain([&d.user]));
        self.delivering.extend(users.map(|user| (user.clone(), Arc::downgrade(&going))));
        let certificate = if awaited { self.certificate_ask(true) } else { None };
        let awaited = certificate.is_some();
        Ok(Deliveries {
            transport: self.transport.clone(),
            items,
            to: None,
            certificate,
            awaited,
            again: 0,
            last_seq: self.state.next_seq,
            _going: going,
        })
    }

    /// Takes the hub's answers: what it took leaves the outbox, what it refused for good is dropped, the rest waits.
    /// A `409` names the user's device as it is: taken in, and `true`, so the outbox goes again for it.
    pub(super) fn delivered(&mut self, deliveries: &Deliveries, answers: Vec<Option<Answer>>) -> Result<bool> {
        let mut done = BTreeSet::new();
        let mut taken = BTreeSet::new();
        let mut gone = BTreeSet::new();
        let mut save_wait = false;
        let mut recover = BTreeSet::new();
        let mut changed = false;
        let mut result = Ok(());
        self.note_unsure(deliveries, &answers);
        for (item, answer) in deliveries.items.iter().zip(answers) {
            self.delivering.remove(&item.user);
            if !item.once.is_empty() {
                item.once.iter().for_each(|(user, _)| drop(self.delivering.remove(user)));
                match self.delivered_once(item, answer) {
                    Ok(sent) => {
                        done.extend(&sent.taken);
                        taken.extend(&sent.taken);
                        changed |= sent.changed;
                    }
                    Err(error) => result = Err(error),
                }
                continue;
            }
            // Signed with a time the hub's window missed: its clock kept, the envelope goes again, signed anew.
            if let Some(Ok(response)) = &answer {
                if !item.sealed && self.hub_told_time(response) {
                    changed = true;
                    continue;
                }
            }
            // Signed, and this device is gone: nothing was sent from here, whatever the hub took beside it.
            if let Some(Ok(response)) = answer.as_ref().filter(|_| !item.sealed) {
                if response.status == status::GONE {
                    self.signed_answer(response);
                    result = Err(Error::Replaced);
                    continue;
                }
            }
            if let Some(answer) = &answer {
                self.last_answer.insert(item.user.clone(), answer.as_ref().map_or(0, |r| r.status));
            }
            match answer {
                Some(Ok(response)) if response.status == status::ACCEPTED => {
                    done.insert(item.seq);
                    taken.insert(item.seq);
                    if item.endorsed {
                        self.endorsed_sent += 1;
                    }
                    match item.access {
                        // Taken: their key comes back, or the next Yo finds out.
                        Some(_) if item.word => self.word_asked(&item.user),
                        Some(key) => self.their_key_worked(&item.user, key),
                        None => {}
                    }
                    self.key_word_taken(item.seq);
                    if item.access.is_none() && !item.endorsed {
                        self.asked_again(&item.user, item.seq);
                    }
                    if let Some(sent) = self.state.outbox.iter().find(|o| o.seq == item.seq).cloned() {
                        self.chain_given(&sent);
                        self.ask_went(&sent);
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
                                self.ask_before_again(item.seq);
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
                    let awaited = self.key_awaited(&item.user);
                    if let Some(key) = item.access {
                        self.their_key_refused(&item.user, key);
                        if item.word {
                            self.word_refused(&item.user, key);
                        }
                    }
                    // A group send token refused (expired): the endorsements are fetched anew, it goes again after the
                    // next read.
                    if item.endorsed {
                        self.endorsement_refused(item.seq, &item.user);
                    }
                    // The last of their keys: only now does it wait for the new one.
                    let last = !awaited && self.key_awaited(&item.user);
                    if !item.word && (item.access.is_some() || item.endorsed || self.anew(&item.user)) {
                        // All that waited when it went: they are held behind it.
                        self.now_untold(&item.user, deliveries.last_seq);
                    }
                    match self.state.outbox.iter_mut().find(|o| o.seq == item.seq) {
                        Some(kept) if item.access.is_some() || item.endorsed => {
                            // One refresh for this envelope, and one with their last key; then it waits (`key_awaited`,
                            // `unendorsed`), or to someone neither a friend nor in a group goes as a request.
                            if !kept.refused || last {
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
                        // Too many with keys of before: that word alone waits, never what goes with their new key.
                        Some(Limit::Recipient(wait)) if item.word => {
                            self.word_tried.entry(item.user.clone()).or_default().1 = now + wait;
                        }
                        // A contact's delivery past the recipient's inbound bytes: theirs wait, key or not.
                        Some(Limit::Recipient(wait)) if item.access.is_some() || item.endorsed => {
                            self.contact_wait.insert(item.user.clone(), now + wait);
                        }
                        // A request past its bucket (3.3): until then, or until their key comes.
                        Some(Limit::Recipient(wait)) => {
                            let key_refused = self.state.request_wait.contains_key(&item.user);
                            self.state.request_wait.insert(item.user.clone(), (now + wait, key_refused));
                            if self.anew(&item.user) {
                                self.now_untold(&item.user, deliveries.last_seq);
                            }
                            save_wait = true;
                        }
                        _ => self.limit_holds(&response),
                    }
                }
                Some(Ok(response)) if gone_for_good(response.status) => {
                    done.insert(item.seq);
                    self.forget_waiting(item.seq, &format!("hub refused delivery: {}", response.status));
                    self.refused_for_good.insert(item.user.clone(), response.status);
                }
                // Rate limit, hub trouble, no network, or held behind such an answer: later, in the same order.
                _ => {}
            }
        }
        // What is encrypted once waits for a delivery of an account's own before it.
        let outbox = &self.state.outbox;
        let reached: BTreeSet<&String> = outbox.iter().filter(|o| taken.contains(&o.seq)).map(|o| &o.user).collect();
        changed |= outbox.iter().any(|o| !taken.contains(&o.seq) && reached.contains(&o.user) && self.goes_once(o.seq));
        self.commands_taken(&taken);
        self.state.outbox.retain(|item| !done.contains(&item.seq));
        let outbox = &self.state.outbox;
        self.endorse_refused.retain(|seq, _| outbox.iter().any(|o| o.seq == *seq));
        self.settle();
        for user in gone {
            self.user_gone(&user);
        }
        if save_wait {
            self.persist()?;
        }
        for user in recover {
            // The hub never has the plaintext profile key: its encrypted update is read first, then the device
            // refreshed; not a friend's or a fellow member's, nor for a group's last word: a signed lookup right after
            // the refusal names who wrote to whom.
            let read = self.receive_all(0);
            // Not in the inbox: they answer this account's key with theirs, also who never had it or lost it (`word_key`).
            if self.key_awaited(&user) && self.is_friend(&user) {
                if let Some(contact) = self.state.contacts.get_mut(&user) {
                    contact.key_due = !contact.blocked && !contact.gone;
                }
            }
            read?;
            let request = self.state.outbox.iter().any(|item| item.user == user && !self.is_parting(item));
            if request && !self.is_friend(&user) && !self.in_joined_group(&user) {
                self.fetch_bundles(&user)?;
            }
        }
        result.map(|()| changed)
    }

    /// The hub took the word of this account's key for `user`'s devices.
    fn key_word_taken(&mut self, seq: u64) {
        let Some(item) = self.state.outbox.iter().find(|item| item.seq == seq) else { return };
        let Some(key) = crate::key_word::<C>(item) else { return };
        if Some(key) == self.state.profile_key {
            let (user, devices) = (item.user.clone(), item.made_for.clone());
            self.key_went(&user, &devices);
        }
    }

    /// This account's key for who was a fellow member and is none any more, never written to from here and with nothing
    /// else to say to them: signed, it would name the two.
    fn stray_key(&self, item: &Outgoing) -> bool {
        let user = &item.user;
        let key = |item: &Outgoing| crate::key_word::<C>(item).is_some();
        let more = |other: &Outgoing| other.user == *user && !key(other) && !self.is_parting(other);
        key(item)
            && !self.in_joined_group(user)
            && !self.state.contacts.get(user).is_some_and(|c| c.written_to)
            && !self.state.outbox.iter().any(more)
    }

    /// A key's word that goes no more, not taken: due again in a while like one that went, if it can go sealed then
    /// (`key_due_again`, spec 3.3).
    pub(super) fn key_lost(&mut self, seq: u64, user: &str) {
        if self.state.outbox.iter().any(|o| o.seq == seq && is_key::<C>(o)) {
            let Some(contact) = self.state.contacts.get_mut(user) else { return };
            (contact.key_given, contact.key_resent_at) = (false, 0);
            let devices: Vec<Key> = contact.devices.iter().map(|d| d.key).collect();
            self.key_went(user, &devices);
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
