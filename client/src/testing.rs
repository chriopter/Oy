//! Hooks for tests and the fuzz targets (feature `test-support`); the apps never call them.

use crate::*;
use std::sync::Mutex;

/// A state as saved: a restart (`Client::restore`) reads it through the database tables.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(bound = "C: AppContent")]
pub struct Saved<C> {
    pub state: State<C>,
    pub records: signal::Entries,
}

impl<C: AppContent> Saved<C> {
    pub fn of(state: &State<C>, records: &signal::Entries) -> Saved<C> {
        Saved { state: state.clone(), records: records.clone() }
    }

    /// Written to the tables and read back, as a restart reads it.
    fn reread(&self) -> Result<(State<C>, signal::Entries)> {
        statedb::round_trip(&self.state, &self.records)
    }
}

/// A store keeping the last state saved, in memory.
pub struct Memory<C>(Mutex<Option<Saved<C>>>);

impl<C> Default for Memory<C> {
    fn default() -> Self {
        Memory(Mutex::new(None))
    }
}

impl<C: AppContent> Memory<C> {
    pub fn last(&self) -> Option<Saved<C>> {
        self.0.lock().unwrap().clone()
    }
}

impl<C: AppContent> Store<C> for Memory<C> {
    fn save_state(&self, state: &State<C>, records: signal::Entries) -> std::result::Result<(), String> {
        *self.0.lock().unwrap() = Some(Saved::of(state, &records));
        Ok(())
    }
}

/// A key of a chain (its name and number) and a place in it.
type Place = ([u8; 16], u32, u32);
static LEFT: Mutex<BTreeMap<Place, Vec<u8>>> = Mutex::new(BTreeMap::new());

/// What left this process encrypted once so far (`left_once`), by its place.
pub fn places_left() -> Vec<(Place, Vec<u8>)> {
    let left = LEFT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    left.iter().map(|(place, message)| (*place, message.clone())).collect()
}

/// Every message encrypted once that left this process, by its place in its chain: again only as it was.
pub(crate) fn left_once(message: &[u8]) {
    let made = libsignal_protocol::SenderKeyMessage::try_from(message).expect("a message encrypted once");
    let place = (*made.distribution_id().as_bytes(), made.chain_id(), made.iteration());
    let mut left = LEFT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let first = left.entry(place).or_insert_with(|| message.to_vec());
    assert!(first.as_slice() == message, "a place in a chain twice, with other content: {place:?}");
}

impl<C: AppContent> Client<C> {
    /// What a step left in memory that says something is under way, though none is: nothing may be there between two
    /// steps while nothing is on its way.
    pub fn under_way(&self) -> Vec<String> {
        let on_way = self.on_their_way();
        [
            (!on_way.is_empty()).then(|| format!("on their way: {on_way:?}")),
            (self.line.is_some() || self.before.is_some()).then(|| "in a round".into()),
            (self.atomic_depth > 0).then(|| format!("in {} transactions", self.atomic_depth)),
            self.beside.save_due.then(|| "a save due".into()),
            self.beside.envelopes_unsaved.get().then(|| "envelopes unsaved".into()),
            (self.leaves_outbox == Some(true)).then(|| "the outbox left".into()),
            self.delivers_here.then(|| "delivers in its turn".into()),
            self.hand_unsaved.then(|| "hands out unsaved".into()),
            self.command.is_some().then(|| "a command".into()),
            self.receiving.is_some().then(|| "receiving".into()),
            (!self.parked.is_empty()).then(|| "parked beside the state".into()),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// What an answer about group `id` would be for (`Client::about`).
    pub fn answer_about_group(&self, id: &str) -> Option<[u8; 32]> {
        let path = format!("{}/{}", api::GROUPS, oyip::b64(&state::unhex(id).unwrap()));
        self.about("POST", &path, &[])
    }

    /// A Yo (`content`) or the word of a change from `from` names a group at `revision`: taken in, no group fetched yet.
    pub fn names_group(&mut self, id: &str, revision: u32, from: &str, content: Option<C>) {
        let key = state::unhex(&self.state.groups[id].key).unwrap().try_into().unwrap();
        let tag = oyip::seal::control::GroupTag { key, revision };
        match content {
            Some(content) => self.group_yo(from, &[7; 32], tag, 1, content).unwrap(),
            None => _ = self.group_named(tag, from),
        }
        self.persist().unwrap();
    }

    /// A group got to know of here, that the hub then said this account is not in.
    pub fn group_came_and_went(&mut self, id: &str) {
        self.state.groups.insert(id.to_owned(), Default::default());
        self.out_of(id);
        self.persist().unwrap();
    }

    /// Pauses that end later than `ms` from now, and work still put off: for a client that had its time to do it all.
    pub fn still_waits(&self, ms: u64) -> Vec<String> {
        let (mono, now) = (self.monotonic() + ms, (self.clock)());
        let held = &self.held_until;
        let users = |waits: &BTreeMap<String, u64>| waits.values().any(|until| *until > mono);
        [
            (held.deliveries.max(held.signed).max(held.lookups) > mono).then(|| "a limit".into()),
            (users(&self.contact_wait) || users(&self.lookup_wait)).then(|| "a person's limit".into()),
            (self.key_pause.0 > mono || self.vault_pause.0 > mono || self.vault_step_at > mono)
                .then(|| "a pause of the vault or the key".into()),
            self.state.roster_asked.values().any(|at| *at > now + 60 * 60_000).then(|| "a roster asked".into()),
            self.put_off.map(|put_off| format!("put off {put_off:?}")),
            self.after_due.then(|| "work after a sync".into()),
            (!self.unacked.is_empty()).then(|| format!("{} not told to the hub", self.unacked.len())),
            (!self.received_ids.is_empty()).then(|| format!("{} received, not handed out", self.received_ids.len())),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// The state as saved now.
    pub fn saved(&self) -> Saved<C> {
        Saved::of(&self.state, &self.records.export().expect("the records read"))
    }

    /// What the state says of refused lookups (`REFUSED_MS`) was `ms` earlier.
    pub fn refused_earlier_for_tests(&mut self, ms: u64) {
        if let Some((since, last, _)) = self.state.lookups_refused.as_mut() {
            (*since, *last) = (*since - ms, *last - ms);
        }
    }

    /// The client a restart opens from `saved`.
    pub fn restore(transport: Arc<dyn Transport>, saved: &Saved<C>) -> Result<Client<C>> {
        let (state, records) = saved.reread()?;
        Ok(Client::from_snapshot(transport, state, records, false)?.0)
    }

    /// `restore` as another process of the device (an extension) opens it.
    pub fn restore_guest(transport: Arc<dyn Transport>, saved: &Saved<C>) -> Result<Client<C>> {
        let (state, records) = saved.reread()?;
        Ok(Client::from_snapshot(transport, state, records, true)?.0)
    }

    /// Takes in what another process saved meanwhile.
    pub fn reload(&mut self, saved: &Saved<C>) -> Result<()> {
        let (state, records) = saved.reread()?;
        self.reload_snapshot(state, records)
    }

    /// The clock that decides when prekeys rotate and receipts are due.
    pub fn set_clock(&mut self, clock: Clock) {
        self.clock = clock;
    }

    /// The phone's clock `ms` off (spec 4.1: signed requests are within 5 minutes of the hub's).
    pub fn set_clock_skew(&mut self, ms: i64) {
        self.skew_ms = ms;
    }

    /// The next `times` envelopes fail at the end of their receive, as if the state could not be saved: all of it is
    /// taken back and they come again.
    pub fn fail_receives_for_tests(&mut self, times: usize) {
        self.failing_receives = times;
    }

    /// Says from now on what a build says that does not read a group's messages encrypted once.
    pub fn say_no_reads_for_tests(&mut self) {
        self.says_no_reads = true;
    }

    /// A group's messages go once from this many accounts on: for a test whose group is smaller.
    pub fn set_least_at_once_for_tests(&mut self, accounts: usize) {
        self.least_at_once = accounts;
    }

    /// When the blocks of `user` ended, as the storage has it.
    pub fn block_ends_for_tests(&self, user: &str) -> Vec<u64> {
        self.state.lists.friend(user).map_or(Vec::new(), |f| f.blocks.value.iter().map(|(_, to)| *to).collect())
    }

    /// How many blocks of `user` the storage still has the times of.
    pub fn block_spans_for_tests(&self, user: &str) -> usize {
        self.state.lists.friend(user).map_or(0, |f| f.blocks.value.len())
    }

    /// How many messages the person sent wait, also those nobody is told of (`waits_untold`).
    pub fn unsent_for_tests(&self) -> usize {
        let theirs = |item: &&state::Outgoing| urgent::<C>(&item.plain, item.non_urgent || item.device.is_some());
        self.state.outbox.iter().filter(theirs).count()
    }

    /// Whether all that waits for `user` is this account's key, held back by how often it goes (`word_waits`).
    pub fn only_key_words_wait_for_tests(&self, user: &str) -> bool {
        let limited = self.word_tried.get(user).is_some_and(|(_, until)| *until > self.monotonic());
        let word = |item: &state::Outgoing| {
            !item.as_request
                && key_word::<C>(item).is_some()
                && self.state.contacts.get(user).is_some_and(|c| c.profile_key.is_none())
        };
        (limited || self.word_waits(user)) && self.state.outbox.iter().filter(|item| item.user == user).all(word)
    }

    pub(crate) fn received_for_tests(&mut self) -> Result<()> {
        if self.failing_receives == 0 {
            return Ok(());
        }
        self.failing_receives -= 1;
        Err(Error::Network("failed for a test".into()))
    }

    /// `ms` more passed on the monotonic clock that times what waits in memory (a `429`'s wait, the group key's pause).
    pub fn pass_time_for_tests(&mut self, ms: u64) {
        self.passed_ms += ms;
    }

    /// `ms` later for what receipts wait by (`Receipts::Rare`), and for nothing else: a day of a group in a minute, its
    /// certificates still good.
    pub fn pass_receipt_time_for_tests(&mut self, ms: u64) {
        for user in self.state.contacts.users_after(None, usize::MAX) {
            for turn in self.state.contacts.get_mut(&user).into_iter().flat_map(|c| &mut c.turns) {
                turn.sent = turn.sent.saturating_sub(ms);
                turn.due = if turn.due > 0 { turn.due.saturating_sub(ms).max(1) } else { 0 };
            }
        }
    }

    /// How far off the hub told this device's clock is (spec 4.1), ms.
    pub fn hub_offset_for_tests(&self) -> i64 {
        self.hub_offset_ms.get()
    }

    /// Every event handed out so far acknowledged.
    pub fn acknowledge_events(&mut self) {
        self.acknowledge_only(|_| true);
    }

    pub fn sender_certificate_for_tests(&self) -> Option<Vec<u8>> {
        self.state.sender_certificate.as_ref().map(|(bytes, _)| bytes.clone())
    }

    /// The sender certificate replaced (one from another root, an old one), as if fetched now.
    pub fn set_sender_certificate_for_tests(&mut self, bytes: Option<Vec<u8>>) {
        self.state.sender_certificate = bytes.map(|b| (b, (self.clock)()));
        self.state.certificate_clock = (self.clock)();
        self.certificate_unasked();
    }

    /// The storage read from the hub now (its pages and its record), as a sibling's StorageChanged makes it.
    pub fn read_storage_for_tests(&mut self) -> Result<()> {
        self.read_storage()?;
        self.persist()
    }

    /// A copy for these own devices, queued and not sent yet.
    pub fn queue_own_for_tests(&mut self, to: Vec<Key>, content: C) -> Result<()> {
        let content = Message { sent_at_ms: self.next_sent_at(), group: None, content }.encode()?;
        let own = self.state.user_id.clone();
        let friend = Some(user_bytes("000102030405060708090a0b0c0d0e0f")?);
        self.enqueue(&own, encode(&Plain { to: friend, content: content.into() }));
        self.state.outbox.back_mut().expect("enqueued").audience = to;
        self.persist()
    }

    /// Content for `user` as only a broken or a lying client would send it: `send` takes no control content.
    pub fn send_as_it_is_for_tests(&mut self, user: &str, content: C) -> Result<Vec<Event<C>>> {
        let result = self.send_message(user, content).and_then(|()| self.persist()).and_then(|()| self.deliver_now());
        self.finish_sent(result)
    }

    /// The own devices a copy queued now goes to.
    pub fn own_audience_for_tests(&self) -> Vec<Key> {
        self.own_audience()
    }

    /// Any request, signed by this device, as only a broken client would send it.
    pub fn signed_for_tests(&mut self, method: &str, path: &str, body: &[u8]) -> Result<Response> {
        self.signed(method, path, body)
    }

    /// This account's access key as a delivery shows it (`Yo-Access`), once its profile key is made.
    pub fn access_key_for_tests(&self) -> Option<String> {
        self.state.profile_key.map(|key| oyip::b64(&access_key(&key)))
    }

    pub fn reset_recovery_limits_for_tests(&mut self) {
        self.state.roster_asked.clear();
        self.state.recovery_lookups = (0, 0);
    }

    /// One sealed envelope's payload processed as if it came from the inbox.
    pub fn receive_for_fuzzing(&mut self, payload: &[u8]) -> Result<()> {
        let opened = [&[0u8; 16][..], payload].concat();
        self.receive(&opened, &mut Default::default(), &mut false)
    }
}
