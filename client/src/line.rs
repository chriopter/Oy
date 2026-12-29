//! The line to the hub while a client is held behind a lock: closed. The one place that keeps the network and the lock
//! apart (`shared::rounds`).
//!
//! A step runs in rounds, and a round counts whole or not at all. One that lacks an answer notes its question and is
//! taken back entirely, state and memory, as if it had never run; the questions are asked without the lock, and the
//! step runs from its beginning with the answers. So a step never sees what it does today without a lock: each answer
//! it goes on with was asked for after those before it were here.
//!
//! What cannot be taken back is what changes something at the hub. Before such a request all of the round so far
//! stands and is saved, as it must for a process that dies right after it; one goes in a round. A later round begins
//! from there, as after a restart. The same before the hub is told what was received (without the lock). One the hub did
//! not take now is not asked for again in the step: a later round goes on with that answer.
//!
//! An answer is for the state it was asked under: another step or process saved meanwhile, and it is asked anew, unless
//! what it is about is as it was: a Yo sent meanwhile changes nothing about who somebody is.
//!
//! | Question            | Let go once this changed (`Client::about`)                                              |
//! |---------------------|-----------------------------------------------------------------------------------------|
//! | any                 | this account: its keys, devices, profile key, vault, storage key, its own lists         |
//! |                     | (`Client::own_part`); what is parked here to be tried again                             |
//! | a user by id        | all known of them but what a Yo to or from them changes, and what they are called here:   |
//! |                     | contact, list entry, identity                                                           |
//! |                     | (`Client::known_of`); which devices have a session here is in the question itself        |
//! | a user by their key | the same; nobody known by it: whoever the answer names is known by more than their id    |
//! |                     | (`Client::fits`)                                                                         |
//! | either              | the username the answer names is somebody else's here (`Client::fits`)                   |
//! | a group             | anything of it: members, revision, a newer one named, left, endorsements; its entry in   |
//! |                     | the account's storage; its Yos held here; that one not known is known now. Any of them:  |
//! |                     | one was known in between, or a message named a change past the next (`groups_forgotten`) |
//! | a day's credential  | this account                                                                             |
//! | a member's          | nothing, nor this account: who, and by which key, is in the question itself              |
//! | credential          |                                                                                          |
//! | the inbox           | anything received or held meanwhile, by whoever                                         |
//! | all others          | any save (own devices, storage, vault, certificate, a name)                             |
//!
//! Where
//! others save faster than the hub answers, what can wait is put off for a later step (`Client::puts_off`), for so many
//! steps and so long only. The rest is asked in the hold itself, one by one on the thread that has the turn, and only
//! while the app is in front (`Locked::front`): a process that may be suspended never waits for the hub in its turn.

use super::*;
use crate::asking::{Asking, Mine};
use std::time::Duration;

/// Why a request was not made: the line is closed (`Error::Network`, so "not now" for whoever asked).
const CLOSED: &str = "the line is closed under the lock";
/// The most questions asked at the same time.
const TOGETHER: usize = 8;

/// Whether a step lacks an answer it noted the question of: this round is taken back.
pub(crate) fn is_closed(error: &Error) -> bool {
    matches!(error, Error::Network(why) if why == CLOSED)
}

pub(crate) fn closed() -> Error {
    Error::Network(CLOSED.into())
}

/// The hub asks for a pause: nobody asks the same, or one of its kind, again in this step, whatever is saved meanwhile.
fn pauses(q: &Question) -> bool {
    matches!(&q.answer, Some(Ok(answer)) if answer.status == status::RATE_LIMITED)
}

/// What limits of the hub's go by: lookups, groups, or the very path.
fn limit_kind(path: &str) -> &str {
    [api::LOOKUP, api::GROUPS].into_iter().find(|kind| path.starts_with(kind)).unwrap_or(path)
}

/// Whether it asks who somebody is of whom nothing is known here but the account key.
fn asks_a_sender(q: &Question) -> bool {
    q.path == api::LOOKUP
        && q.whom.is_none()
        && decode::<api::Lookup>(&q.body).is_ok_and(|asked| asked.handle.kind == oyip::net::handle::KIND_ACCOUNT_KEY)
}

struct Question {
    /// What is asked, without what is new in each request (its time, its signature), and how many times the round had
    /// the answer to the same before: the inbox read twice is asked twice.
    key: ([u8; 32], u32),
    transport: Arc<dyn Transport>,
    /// The inbox: who asks it waits for the others of this client that do (`Client::inbox_turn`).
    turn: Option<Arc<Mutex<()>>>,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// When it was signed, and noted by the client's clock.
    time: (u64, u64),
    /// Signed anew after a `401`: once.
    resigned: bool,
    /// Whom a lookup asks about (`Client::asks_about`).
    whom: Option<String>,
    /// What it is about, as it was then (`Client::about`).
    about: Option<[u8; 32]>,
    /// One of the day's lookups for recovery (`Client::recovery_lookup`): asked anew, it is one more of them.
    recovery: bool,
    /// With which others it was asked.
    asked: u32,
    answer: Option<Answer>,
}

/// The turn to ask about unknown senders (`Line::asks_senders`).
pub(crate) enum Turn {
    /// None needed, or it did not come in time: asked without it.
    None,
    Mine(Mine),
    Known(Mine),
}

/// What a step's rounds know, between them without the client.
#[derive(Default)]
pub struct Line {
    questions: Vec<Question>,
    /// How often was asked.
    asked: u32,
    /// `Client::saves` the answers are for.
    saves: u64,
    /// How often answers were let go because somebody saved meanwhile.
    lost: usize,
    /// Somebody waits for the step: its answers are let go once only.
    waited: bool,
    /// Part of the step can wait (`Client::puts_off`).
    can_wait: bool,
    /// That part is left out.
    later: bool,
    /// How often an extension went on asking (`crowds`).
    went_on: usize,
    /// Something was left out.
    skipped: bool,
    /// A round stands: it took the answers in, pauses too.
    pub(crate) stood: bool,
    /// The app is in front: it may ask in a hold.
    pub(crate) front: bool,
    /// Others save faster than the hub answers, and nothing more can wait.
    pub(crate) crowded: bool,
    /// As `crowded`, and no turn may be held for an answer: the step ends as not now.
    pub(crate) out: bool,
    /// The last round changed something at the hub: what follows is for another hold.
    wrote_last: bool,
    /// Randomness of requests, the same in each round: a later one asks what an earlier one has the answer to.
    seeds: BTreeMap<[u8; 32], [u8; 32]>,
    /// Inbox ids the hub was told of in these rounds: an answer read again passes over them.
    acked: BTreeSet<u64>,
    /// The hub is told of what was received before the next round.
    pub(crate) tells: bool,
    /// It did not take that: the inbox is not asked on.
    pub(crate) untold: bool,
    /// Some of what a round received is to be told of though nothing more is asked.
    pub(crate) received: bool,
    /// Something was queued that would have gone at once: its way is the caller's (`shared`).
    pub(crate) delivers: bool,
    /// The step cannot run again from a point within it: taken back to its beginning, or not run in rounds at all.
    whole: bool,
    /// How often each write went: the same again and again makes no way.
    wrote: BTreeMap<String, usize>,
    /// Writes the hub did not take now, each by its path and which one to it this was in its round: that holds for the
    /// step. The next step tries again.
    untaken: BTreeMap<(String, usize), Answer>,
    /// What the step did that the state says nothing of, and is not done again in it (`Client::done_in_step`).
    did: BTreeSet<[u8; 32]>,
    /// No rounds for this one: it runs as without a line.
    gives_up: bool,
    /// Whose fetch asks about unknown senders, and how many had asked as the last round began.
    asking: Option<(Arc<Asking>, u64)>,
    round: Round,
}

/// What one round knows.
#[derive(Default)]
struct Round {
    /// It lacks an answer, or has more to write: it is taken back, and there is another.
    open: bool,
    /// The first question that has no answer: only more of the same kind are noted with it, for they do not depend on
    /// what it says.
    kind: Option<&'static str>,
    /// The next lookup is one of the day's for recovery.
    recovery: bool,
    /// How many times each question's answer was taken.
    taken: BTreeMap<[u8; 32], u32>,
    /// The latest asking an answer was taken from: none older after it.
    latest: u32,
    /// When the answer taken last was asked for.
    answered: (u64, u64),
    /// How many writes went to each path, or were known as not taken.
    tried: BTreeMap<String, usize>,
    /// It changed something at the hub.
    wrote: bool,
    /// The hub refused that for its time: it may go once more.
    refused: bool,
    failed: Option<Error>,
}

/// A client as it was: everything a round may change. What is left out: `Client::atomic`'s reasons for the clocks and
/// `replaced`, the certainties about the hub.
pub(crate) struct Before<C: AppContent> {
    state: State<C>,
    beside: Beside<C>,
    storage_cache: storage::Cache,
    memory: Memory,
    /// The transactions open before it.
    depth: usize,
    delivers: bool,
    received: bool,
}

macro_rules! memory {
    ($($field:ident: $type:ty),* $(,)?) => {
        /// The client's own fields beside the state.
        struct Memory { $($field: $type),* }

        impl Memory {
            fn of<C: AppContent>(client: &Client<C>) -> Memory {
                Memory { $($field: client.$field.clone()),* }
            }

            fn back<C: AppContent>(self, client: &mut Client<C>) {
                $(client.$field = self.$field;)*
            }
        }
    };
}

memory! {
    prekeys_known_ms: u64,
    dropped: u64,
    drop_reasons: Vec<String>,
    delivering: BTreeMap<String, std::sync::Weak<()>>,
    last_answer: BTreeMap<String, u16>,
    refused_for_good: BTreeMap<String, u16>,
    contact_wait: BTreeMap<String, u64>,
    lookup_wait: BTreeMap<String, u64>,
    held_until: Held,
    taken_ids: BTreeSet<u64>,
    endorse_refused: BTreeMap<u64, Option<u64>>,
    guest_events: Option<usize>,
    guest_more: bool,
    guest_left: bool,
    parked: std::collections::VecDeque<Vec<u8>>,
    refreshed: (Key, BTreeSet<Key>),
    removed_told: Vec<(String, api::RemovedDevice)>,
    late_told: Vec<late::Told>,
    word_tried: BTreeMap<String, (BTreeSet<[u8; 32]>, u64)>,
    later_refused: BTreeMap<String, ([u8; 32], u64, u64)>,
    missed: bool,
    missed_told: Option<u64>,
    unacked: Vec<u64>,
    names_asked: BTreeSet<String>,
    received_ids: Vec<u64>,
    handed_pending: bool,
    after_due: bool,
    asked: certificate::Asked,
    group_auth: Option<GroupAuth>,
    key_pause: (u64, u64),
    vault_pause: (u64, u64),
    inbox_busy_until: u64,
    vault_step_at: u64,
    migration_ended: Option<(u8, String)>,
    endorsed_sent: u64,
}

impl Line {
    /// For a step that takes answers in once (`Client::send_end`): it stands as a whole or not at all.
    pub(crate) fn whole() -> Line {
        Line { whole: true, ..Line::default() }
    }

    /// For a step a part of which can wait.
    pub(crate) fn can_wait() -> Line {
        Line { can_wait: true, ..Line::default() }
    }

    /// For a step somebody waits for.
    pub(crate) fn waited() -> Line {
        Line { waited: true, ..Line::default() }
    }

    /// Asks what the last round noted in the hold: one after the other on this thread, which has the turn, so the turn's
    /// time and its end hold for each. False: `may` ended it before all were asked.
    pub(crate) fn ask_here(&mut self, may: impl Fn() -> bool) -> bool {
        self.keep_pauses();
        let mut refused: Vec<(String, Answer)> = Vec::new();
        let mut lost: Option<String> = None;
        for q in self.questions.iter_mut().filter(|q| q.answer.is_none()) {
            if !may() {
                return false;
            }
            let paused = refused.iter().find(|(kind, _)| kind == limit_kind(&q.path));
            q.answer = Some(match (&lost, paused) {
                (Some(lost), _) => Err(lost.clone()),
                (None, Some((_, answer))) => answer.clone(),
                (None, None) => q.transport.request(&q.method, &q.path, &q.headers, &q.body),
            });
            // No network: the turn is not held for as many more requests that end so.
            if let Some(Err(why)) = &q.answer {
                lost.get_or_insert_with(|| why.clone());
            }
            if pauses(q) {
                refused.push((limit_kind(&q.path).to_owned(), q.answer.clone().expect("just asked")));
            }
        }
        self.asked();
        true
    }

    /// Asks what the last round noted, without the client: `TOGETHER` at a time. Whether more is to be asked.
    pub(crate) fn ask(&mut self) -> bool {
        self.keep_pauses();
        let group: Vec<usize> = (0..self.questions.len()).filter(|n| self.questions[*n].answer.is_none()).collect();
        let more = group.len() > TOGETHER;
        let mut due: Vec<&mut Question> = self.questions.iter_mut().filter(|q| q.answer.is_none()).collect();
        let ask = |q: &mut Question| {
            let turn = q.turn.clone();
            let _turn = turn.as_ref().map(|turn| turn.lock().unwrap_or_else(PoisonError::into_inner));
            q.answer = Some(q.transport.request(&q.method, &q.path, &q.headers, &q.body));
        };
        due.truncate(TOGETHER);
        let mine = due.pop();
        std::thread::scope(|scope| {
            let mut left = Vec::new();
            for question in due {
                // One a thread cannot be started for is asked here, after its own.
                let slot = Arc::new(Mutex::new(Some(question)));
                let theirs = slot.clone();
                let work = move || {
                    if let Some(q) = theirs.lock().unwrap_or_else(PoisonError::into_inner).take() {
                        ask(q);
                    }
                };
                if std::thread::Builder::new().spawn_scoped(scope, work).is_err() {
                    left.push(slot);
                }
            }
            mine.into_iter().for_each(ask);
            for slot in left {
                if let Some(q) = slot.lock().unwrap_or_else(PoisonError::into_inner).take() {
                    ask(q);
                }
            }
        });
        // None of a whole group was answered: no network, or no time left. The others are not asked in this step.
        let why = |n: &usize| self.questions[*n].answer.as_ref().and_then(|answer| answer.as_ref().err()).cloned();
        let lost: Option<Vec<String>> = group.iter().take(TOGETHER).map(why).collect();
        if let (true, Some(why)) = (more, lost.and_then(|all| all.into_iter().next())) {
            for q in self.questions.iter_mut().filter(|q| q.answer.is_none()) {
                q.answer = Some(Err(why.clone()));
            }
            return false;
        }
        more
    }

    /// What the hub refused for a pause is the answer to all others of its kind that were not asked yet.
    fn keep_pauses(&mut self) {
        let refused: Vec<(String, Option<Answer>)> = self
            .questions
            .iter()
            .filter(|q| pauses(q))
            .map(|q| (limit_kind(&q.path).to_owned(), q.answer.clone()))
            .collect();
        for q in self.questions.iter_mut().filter(|q| q.answer.is_none()) {
            if let Some((_, answer)) = refused.iter().find(|(kind, _)| kind == limit_kind(&q.path)) {
                q.answer = answer.clone();
            }
        }
    }

    /// Before unknown senders are asked about: a fetch waits for another one's turn to end, no longer than `patience`.
    /// `Known`: another had it since the last round began, so what that round lacked may be known now.
    pub(crate) fn asks_senders(&mut self, patience: &mut Duration) -> Turn {
        if !self.can_wait || !self.questions.iter().any(|q| q.answer.is_none() && asks_a_sender(q)) {
            return Turn::None;
        }
        let Some((asking, ended)) = &self.asking else { return Turn::None };
        match asking.take(patience) {
            Some((mine, before)) if before != *ended => {
                self.questions.retain(|q| q.answer.is_some());
                Turn::Known(mine)
            }
            Some((mine, _)) => Turn::Mine(mine),
            None => Turn::None,
        }
    }

    /// Whether what it learned of unknown senders is not in the state yet.
    pub(crate) fn has_senders(&self) -> bool {
        self.questions.iter().any(asks_a_sender)
    }

    /// Whether the hub asked for a pause.
    pub(crate) fn paused(&self) -> bool {
        self.questions.iter().any(pauses)
    }

    /// All of the last round's questions are asked.
    pub(crate) fn asked(&mut self) {
        self.asked += 1;
    }

    /// The hub was told of `ids`: what the inbox answered before that is old.
    pub(crate) fn told(&mut self, ids: &[u64]) {
        self.acked.extend(ids);
        self.questions.retain(|q| !q.path.starts_with(api::INBOX) || pauses(q));
    }

    /// Whether the step is to run without rounds: `rounds` were not enough, or it cannot be taken back.
    pub(crate) fn gives_up(&self, rounds: usize) -> bool {
        self.gives_up || rounds >= ROUNDS && self.front
    }

    /// Whether it ends as not now: no turn may be held for its answers.
    pub(crate) fn ends(&self, rounds: usize) -> bool {
        !self.gives_up && (self.out || rounds >= ROUNDS && !self.front)
    }

    /// Whether what the last round noted is asked in the same hold, for others save faster than it is answered. So each
    /// hold ends the step, or gets it past something that stands (a write, what the hub is told).
    pub(crate) fn asks_held(&self, rounds: usize) -> bool {
        self.crowded && self.front && !self.gives_up(rounds) && !self.tells && !self.wrote_last
    }
}

/// The most rounds since the hub was last told of something.
const ROUNDS: usize = 64;
/// The most writes of one kind.
const WRITES: usize = 8;
/// The most times answers are let go before something is put off, or asked in a hold.
const LOST: usize = 4;
/// How many steps in a row, and how long, may put off what can wait while the app is in front.
const LATER_STEPS: u32 = 8;
const LATER_MS: u64 = 60_000;
/// The most times an extension goes on: within `ROUNDS`.
const WENT_ON: usize = 8;

/// Opens the line again however the step ends (a panic).
struct Closed<'a, C: AppContent>(&'a mut Client<C>);

impl<C: AppContent> Drop for Closed<'_, C> {
    fn drop(&mut self) {
        self.0.line = None;
        if let Some(before) = self.0.before.take() {
            self.0.take_back(*before);
        }
    }
}

/// An entry that says only what somebody is called here.
fn only_named(entry: &lists::Entry) -> bool {
    let named = |f: &oyip::seal::storage::Friend| {
        !f.removed.value && !f.blocked.value && f.binding.unset() && f.extra.is_empty()
    };
    entry.key.is_none() && entry.friend.as_ref().is_none_or(named)
}

/// Whether the hub asked for a pause with it.
fn is_pause(answer: &Answer) -> bool {
    matches!(answer, Ok(r) if r.status == status::RATE_LIMITED)
}

impl<C: AppContent> Client<C> {
    /// One round of `step`; `None`: taken back, its questions are in `line`. Else the step's end, saved if it asked for
    /// a save; one that fails takes it back too.
    pub(crate) fn round<T>(
        &mut self,
        line: &mut Line,
        step: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<Option<Result<T>>> {
        let mut own = std::mem::take(line);
        own.round = Round::default();
        own.asking = Some((self.asking_turn.clone(), self.asking_turn.ended()));
        if own.saves != self.saves {
            // Another state: what was not taken of the one before may be taken now. Not before a pause is over.
            own.untaken.retain(|_, answer| is_pause(answer));
        }
        if own.saves != self.saves && !own.questions.is_empty() {
            let had = own.questions.len();
            let mut again = 0;
            own.questions.retain(|q| {
                let fits = self.fits(q);
                // One without an answer never counted (`Client::ask_roster`).
                let answered = matches!(&q.answer, Some(Ok(answer)) if answer.status < 500);
                again += u32::from(!fits && q.recovery && answered);
                fits
            });
            own.lost += usize::from(own.questions.len() < had);
            // Asked is asked, for the day's limit too, though the step runs anew.
            if again > 0 {
                self.day_of_lookups().1 += again;
            }
        }
        self.crowds(&mut own);
        self.line = Some(Box::new(own));
        let held = Closed(self);
        held.0.stands_here();
        let result = step(held.0);
        let ended = held.0.round_ends();
        if let Some(own) = held.0.line.take() {
            *line = *own;
        }
        drop(held);
        if matches!(ended, Ok(true)) {
            match line.skipped {
                true => {
                    let since = self.put_off.map_or_else(|| self.monotonic(), |(_, since)| since);
                    self.put_off = Some((self.put_off.map_or(0, |(steps, _)| steps) + 1, since));
                }
                // All of the work after a sync was done.
                false if !self.after_due => self.put_off = None,
                false => {}
            }
        }
        // Of the state the next round begins from, not of what this one made on its way.
        for q in line.questions.iter_mut().filter(|q| q.answer.is_none()) {
            q.about = self.about(&q.method, &q.path, &q.body);
        }
        line.saves = self.saves;
        Ok(ended?.then_some(result))
    }

    /// Whether the answer to `q` is one to this state too, though somebody saved since it was asked (the table above). In
    /// doubt it is not.
    fn fits(&self, q: &Question) -> bool {
        if pauses(q) {
            return true;
        }
        if q.about.is_none() || q.about != self.about(&q.method, &q.path, &q.body) {
            return false;
        }
        let Some(Ok(answer)) = q.answer.as_ref().filter(|_| q.path == api::LOOKUP) else { return true };
        if answer.status != status::OK {
            return true;
        }
        let (Ok(asked), Ok(told)) = (decode::<api::Lookup>(&q.body), api::LookupRemoved::read(&answer.body)) else {
            return false;
        };
        let named = told.identity.bot.named;
        let user = hex(&named.found.user_id);
        // A name goes from one to another: this answer may be from before.
        let taken = spelled(named.username).is_some_and(|name| {
            let holders = self.state.contacts.indexed(&state::Ix::Name(oyip::net::handle::skeleton(&name)));
            holders.iter().any(|holder| *holder != user)
        });
        if taken {
            return false;
        }
        // Asked for by a key nobody had here: what is known by now of whom it names may be newer.
        asked.handle.kind != oyip::net::handle::KIND_ACCOUNT_KEY
            || self.user_with(&asked.handle).is_some_and(|with| with == user)
            || self.only_an_id(&user)
    }

    /// The account a lookup asks about, as far as it is known here.
    fn asks_about(&self, path: &str, body: &[u8]) -> Option<String> {
        let handle = (path == api::LOOKUP).then(|| decode::<api::Lookup>(body).ok())??.handle;
        match handle.kind {
            oyip::net::handle::KIND_USER => Some(hex(handle.value.as_slice())),
            oyip::net::handle::KIND_ACCOUNT_KEY => self.user_with(&handle),
            _ => None,
        }
    }

    /// Who is known here by the account key `handle` is.
    fn user_with(&self, handle: &Handle) -> Option<String> {
        let key: Key = handle.value.as_slice().try_into().ok()?;
        self.state.contacts.find(&state::Ix::Key(key)).map(|(user, _)| user)
    }

    /// Somebody of whom no more is known than that they are, as a member of a group, or that they were let in and called
    /// something: this account's own choice says nothing of who they are.
    fn only_an_id(&self, user: &str) -> bool {
        let blank = |c: &Contact| {
            c.account_key == [0; 32]
                && c.devices.is_empty()
                && c.handles.is_empty()
                && !(c.blocked || c.gone || c.unconfirmed || c.verified || c.probe_service)
        };
        user != self.state.user_id
            && !self.state.identities.contains_key(user)
            && !self.state.bots.contains(user)
            && self.state.lists.get(user).is_none_or(|entry| only_named(&entry))
            && self.state.contacts.get(user).is_none_or(|c| blank(&c))
    }

    /// What this device knows of what a question is about. `None`: its answer is only for the very state.
    pub(crate) fn about(&self, method: &str, path: &str, body: &[u8]) -> Option<[u8; 32]> {
        // A large group asks for many: one Yo sent meanwhile is no reason to ask for all of them again.
        if method == "POST" && path == api::GROUP_CREDENTIAL {
            return Some(sha256(&self.answers_for.to_be_bytes()));
        }
        let known = if method == "POST" && path == api::LOOKUP {
            let handle = decode::<api::Lookup>(body).ok()?.handle;
            let user = match handle.kind {
                oyip::net::handle::KIND_USER => Some(hex(handle.value.as_slice())),
                oyip::net::handle::KIND_ACCOUNT_KEY if handle.value.as_slice() != self.my_account_key() => {
                    self.user_with(&handle)
                }
                _ => return None,
            };
            match user {
                Some(user) if user == self.state.user_id => return None,
                Some(user) => self.known_of(&user)?,
                None => Vec::new(),
            }
        } else if method == "GET" && path.starts_with(api::GROUP_AUTH) {
            Vec::new()
        } else if method == "GET" && path.strip_prefix(api::INBOX).is_some_and(|rest| rest.starts_with('?')) {
            // An answer older than the state is taken after a long wait too (`Client::inbox`: what was seen is passed
            // over). Once somebody received meanwhile the newer one saves the work.
            let s = &self.state;
            let mut taken: Vec<u8> = s.seen.iter().chain(&s.received).flatten().copied().collect();
            taken.extend(s.waiting.iter().flat_map(|w| w.hash));
            taken.extend(sha256(&serde_json::to_vec(&s.group_held).ok()?));
            taken
        } else if method == "POST" && path.starts_with(api::GROUPS) {
            let id = Self::group_id_at(path)?;
            let (mark, known) = (self.state.groups_forgotten, self.state.groups.get(&id));
            if mark == 0 {
                return None;
            }
            // Not known here is known too: it is what a new group's Yo begins from. With the Yos that wait for it: an
            // older answer may not have their sender, and they would be dropped.
            let held: Vec<_> = self.state.group_held.iter().filter(|(group, _)| *group == id).collect();
            let waits: Vec<_> = self.state.waiting.iter().filter(|w| hex(&w.group) == id).map(|w| &w.hash).collect();
            serde_json::to_vec(&(mark, known, self.state.storage.groups.get(&id), held, waits)).ok()?
        } else {
            return None;
        };
        // What was parked is tried again in the round that takes the answer: one from before may not know its sender, nor
        // its group's members, and it would be dropped.
        let parked = self.state.deferred.iter().chain(&self.parked).map(|payload| sha256(payload));
        let parked = parked.collect::<Vec<_>>().concat();
        Some(sha256(
            &[&self.answers_for.to_be_bytes()[..], &sha256(&self.own_part()?), &sha256(&parked), &known].concat(),
        ))
    }

    /// All that is known of `user` but what a Yo to them or from them changes.
    fn known_of(&self, user: &str) -> Option<Vec<u8>> {
        let contact = self.state.contacts.get(user).map(|c| {
            let changing =
                (state::SentCache::default(), BTreeMap::new(), BTreeMap::new(), Vec::new(), Vec::new(), false);
            let (sent, sent_devices, sent_keys, turns, reads, receipt_due) = changing;
            Contact { sent, sent_devices, sent_keys, turns, reads, receipt_due, ..Contact::clone(&c) }
        });
        let entry = self.state.lists.get(user);
        // What this account calls them says nothing about who they are.
        let entry = entry.as_ref().map(|e| {
            let friend = e.friend.clone().map(|friend| oyip::seal::storage::Friend {
                name: Default::default(),
                color: Default::default(),
                ..friend
            });
            (friend, &e.key)
        });
        let bot = self.state.bots.contains(user);
        let gone: Vec<_> = self.state.gone_devices.iter().filter(|gone| gone.user == user).collect();
        serde_json::to_vec(&(contact, entry, self.state.identities.get(user), bot, gone)).ok()
    }

    /// This account and device: who they are, their keys, and what opens the account's storage.
    fn own_part(&self) -> Option<Vec<u8>> {
        let s = &self.state;
        let me = (&s.user_id, &s.account_secret, &s.auth_secret, &s.device_key, s.device_number, &s.hub_password);
        let devices = (&s.siblings, &s.siblings_retired, s.own_roster_known, s.roster_serial, &s.roster_devices);
        let profile = (&s.profile_key, s.profile_key_gen, s.requests_open, s.block_access_due, s.stateless);
        let vault = (&s.vault, &s.vault_migrating, s.vault_enforced, s.vault_siblings_due, s.vault_join_due);
        let storage =
            (s.storage_locked, s.storage_vault_only, s.storage_moved, &s.storage_keys_before, &s.legacy_storage_key);
        let blocked = s.contacts.indexed(&state::Ix::Blocked);
        serde_json::to_vec(&(me, devices, profile, vault, storage, blocked)).ok()
    }

    /// For tests: every answer asked for before is one to another state.
    pub fn answers_are_old_for_tests(&mut self) {
        self.answers_for += 1;
        self.saves += 1;
    }

    /// What becomes of a step whose answers were let go too often: first what can wait is left out. The app does that only
    /// so often in a row while it is in front; an extension leaves it to the app.
    fn crowds(&mut self, line: &mut Line) {
        line.crowded = false;
        if line.lost < if line.waited { 1 } else { LOST } {
            return;
        }
        let guest = self.guest_events.is_some();
        let left = self.may_put_off();
        if line.can_wait && !line.later && (guest || !line.front || left) {
            (line.later, line.lost) = (true, 0);
        } else if guest && self.guest_until.is_some() && !self.guest_late() && line.went_on < WENT_ON {
            // It asks on without the turn as long as it has time.
            (line.lost, line.went_on) = (0, line.went_on + 1);
        } else if guest || !line.front {
            line.out = true;
        } else {
            line.crowded = true;
        }
    }

    /// One of the day's lookups for recovery is taken: the next.
    pub(crate) fn recovers(&mut self) {
        if let Some(line) = self.line.as_mut() {
            line.round.recovery = true;
        }
    }

    /// A step that ends without a round that stands: the pauses the hub asked for in it hold all the same.
    pub(crate) fn hold_for(&mut self, line: &Line) {
        for q in line.questions.iter().filter(|q| pauses(q)) {
            if let (Some(Ok(answer)), true) = (&q.answer, limit_kind(&q.path) != q.path || q.path == api::LOOKUP) {
                self.limited(&refused(answer));
            }
        }
    }

    /// Whether an extension's step gets nowhere: it shows what it has.
    pub(crate) fn line_out(&self) -> bool {
        self.guest_events.is_some() && self.line.as_ref().is_some_and(|line| line.out)
    }

    /// Whether what comes next in the step is left for a later one, for others save faster than the hub answers. Only
    /// for what no Yo waits for: not what is received, decrypted, sent, nor what others need to write to this account.
    pub(crate) fn puts_off(&mut self) -> bool {
        let Some(line) = self.line.as_mut().filter(|line| line.later) else { return false };
        line.skipped = true;
        // The app does it after its next sync.
        self.after_due |= self.guest_events.is_none();
        true
    }

    /// Only so many steps in a row, and so long.
    fn may_put_off(&self) -> bool {
        self.put_off
            .is_none_or(|(steps, since)| steps < LATER_STEPS && self.monotonic().saturating_sub(since) < LATER_MS)
    }

    /// Whether the step left something for a later one (`puts_off`, `leaves_the_rest`).
    pub(crate) fn left_in_step(&self) -> bool {
        self.line.as_ref().is_some_and(|line| line.skipped)
    }

    /// Whether what others changed since the step wrote the same goes with a later one, not again in this.
    pub(crate) fn leaves_the_rest(&mut self) -> bool {
        let left = self.may_put_off();
        let Some(line) = self.line.as_mut().filter(|line| line.can_wait && left) else { return false };
        line.skipped = true;
        self.after_due |= self.guest_events.is_none();
        true
    }

    /// Whether the round is the step's last: it stands, or is taken back to where it last stood.
    fn round_ends(&mut self) -> Result<bool> {
        let line = self.line.as_mut().expect("in a round");
        let round = std::mem::take(&mut line.round);
        line.wrote_last = round.wrote;
        if round.failed.is_none() && !round.open {
            let Some(before) = self.before.take() else { return Ok(true) };
            self.atomic_depth -= 1;
            if std::mem::take(&mut self.beside.save_due) {
                if let Err(error) = self.persist() {
                    self.atomic_depth += 1;
                    self.take_back(*before);
                    return Err(error);
                }
            }
            self.records.commit();
            // Also what it changed without a save (`sync_end_unsaved`) is another state to whoever asks meanwhile.
            self.saves += 1;
            return Ok(true);
        }
        match self.before.take() {
            Some(before) => self.take_back(*before),
            // It wrote to the hub and stays, but not what it was to give: nobody hands in the answer.
            None => self.certificate_unasked(),
        }
        if let Some(error) = round.failed {
            return Err(error);
        }
        // What the hub answered to what the round changed there.
        if round.wrote {
            self.persist()?;
        }
        Ok(false)
    }

    /// What follows is taken back to here.
    fn stands_here(&mut self) {
        let depth = self.atomic_depth;
        self.records.begin();
        self.atomic_depth += 1;
        let line = self.line.as_ref();
        self.before = Some(Box::new(Before {
            state: self.state.clone(),
            beside: self.beside.clone(),
            storage_cache: self.storage_cache.clone(),
            memory: Memory::of(self),
            depth,
            delivers: line.is_some_and(|l| l.delivers),
            received: line.is_some_and(|l| l.received),
        }));
    }

    /// After a request that changed something nothing is held to take back, until here.
    pub(crate) fn stands_again(&mut self) {
        if self.line.is_some() && self.before.is_none() && self.atomic_depth == 0 {
            self.stands_here();
        }
    }

    /// All of the round so far is saved and not taken back any more.
    fn stand(&mut self) -> Result<()> {
        self.round_failed()?;
        let Some(before) = self.before.take() else { return Ok(()) };
        self.atomic_depth -= 1;
        self.beside.save_due = false;
        if let Err(error) = self.persist() {
            self.atomic_depth += 1;
            self.before = Some(before);
            return Err(error);
        }
        self.records.commit();
        Ok(())
    }

    /// After `stand`: an answer the round took is in what stands and goes to nobody again, and one it did not take has to
    /// fit what stands now. The inbox's go on with (`seen` passes over what was taken of them), if `inbox`.
    fn stood(&mut self, inbox: bool) {
        let Some(line) = self.line.as_mut() else { return };
        let mut questions = std::mem::take(&mut line.questions);
        let taken = line.round.taken.clone();
        questions.retain(|q| {
            let was_taken = taken.get(&q.key.0).is_some_and(|times| *times > q.key.1);
            match q.path.starts_with(api::INBOX) {
                _ if pauses(q) => true,
                true => inbox || !was_taken,
                false => !was_taken && self.fits(q),
            }
        });
        self.line.as_mut().expect("as above").questions = questions;
    }

    /// A round one save of failed ends as failed, whatever its step makes of that error: from then on it saves nothing
    /// and asks nothing, so nothing of it is told to the hub or stays as handed out.
    pub(crate) fn round_failed(&self) -> Result<()> {
        match self.line.as_ref().and_then(|line| line.round.failed.clone()) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(crate) fn fail_round(&mut self, error: &Error) {
        if let Some(line) = self.line.as_mut() {
            line.round.failed.get_or_insert_with(|| error.clone());
        }
    }

    fn take_back(&mut self, before: Before<C>) {
        // More than one after a panic within a transaction: left open, nothing would be saved any more.
        while self.atomic_depth > before.depth {
            self.atomic_depth -= 1;
            self.records.rollback();
        }
        let mut state = before.state;
        state.contacts = self.state.contacts.rolled_back(std::mem::take(&mut state.contacts));
        state.lists = self.state.lists.rolled_back(std::mem::take(&mut state.lists));
        // Each signature once: what was asked is signed, whatever became of the round.
        state.signed_until = state.signed_until.max(self.state.signed_until);
        self.state = state;
        self.beside = before.beside;
        self.storage_cache = before.storage_cache;
        before.memory.back(self);
        // It stood while an inbox answer was taken in: what is parked is the state's again (`inbox_batch`).
        if !self.parked.is_empty() {
            self.state.deferred = std::mem::take(&mut self.parked);
        }
        if let Some(line) = self.line.as_mut() {
            (line.delivers, line.received) = (before.delivers, before.received);
        }
    }

    /// Whether the step did `what` before (`done_in_step`); without a line nothing runs twice.
    pub(crate) fn did_in_step(&self, what: &[u8]) -> bool {
        self.line.as_ref().is_some_and(|line| line.did.contains(&sha256(what)))
    }

    pub(crate) fn done_in_step(&mut self, what: &[u8]) {
        if let Some(line) = self.line.as_mut() {
            line.did.insert(sha256(what));
        }
    }

    /// Whether this round is taken back when it ends.
    pub(crate) fn line_open(&self) -> bool {
        self.line.as_ref().is_some_and(|line| line.round.open)
    }

    /// When the answer just taken was asked for (signed, by the clock); without a line, `now`.
    pub(crate) fn asked_at(&self, now: (u64, u64)) -> (u64, u64) {
        self.line.as_ref().map_or(now, |line| line.round.answered)
    }

    /// Whether the hub was told of this inbox item in an earlier round.
    pub(crate) fn told_already(&self, id: u64) -> bool {
        self.line.as_ref().is_some_and(|line| line.acked.contains(&id))
    }

    /// A request to the hub: made now without a line. With one, what only reads (`reads`) gets its answer from the
    /// round before or is noted; of the others one is made, on all of the round before it saved.
    pub(crate) fn on_line(
        &mut self,
        reads: bool,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Response> {
        if self.line.is_none() {
            return self.transport.request(method, path, headers, body).map_err(Error::Network);
        }
        self.round_failed()?;
        match reads {
            true => self.asks(method, path, headers, body),
            false => self.writes(method, path, headers, body),
        }
    }

    fn writes(&mut self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response> {
        self.stands_again();
        let (depth, line) = (self.atomic_depth, self.line.as_mut().expect("asked by `on_line`"));
        let again = std::mem::take(&mut line.round.refused);
        let to = format!("{method} {path}");
        let nth = line.round.tried.get(&to).copied().unwrap_or(0);
        // A pause is for each write there, whichever it is.
        let paused = line.untaken.iter().find(|((path, _), answer)| *path == to && is_pause(answer)).map(|(_, a)| a);
        let untaken = paused.or_else(|| line.untaken.get(&(to.clone(), nth)));
        if let Some(answer) = untaken.filter(|_| !line.round.open && !again) {
            line.round.tried.insert(to, nth + 1);
            return answer.clone().map_err(Error::Network);
        }
        if line.round.open || line.round.wrote && !again {
            line.round.open = true;
            return Err(closed());
        }
        let wrote = line.wrote.entry(to.clone()).or_default();
        *wrote += 1;
        // Written again and again, it is for the next step.
        if !line.whole && depth == 1 && *wrote > WRITES {
            let answer: Answer = Err("written too often in one step".into());
            line.untaken.insert((to.clone(), nth), answer.clone());
            line.round.tried.insert(to, nth + 1);
            return answer.map_err(Error::Network);
        }
        if line.whole || depth > 1 {
            (line.gives_up, line.round.open) = (true, true);
            return Err(closed());
        }
        self.stand()?;
        self.stood(false);
        let answer = self.transport.request(method, path, headers, body);
        let line = self.line.as_mut().expect("as above");
        line.round.wrote = true;
        line.round.refused = !again && matches!(&answer, Ok(r) if r.status == status::UNAUTHORIZED);
        if !line.round.refused {
            line.round.tried.insert(to.clone(), nth + 1);
        }
        if answer.as_ref().map_or(true, |r| retryable(&Error::Refused(r.status))) {
            line.untaken.insert((to, nth), answer.clone());
        } else if !line.round.refused {
            // Which one to it a later write is counts anew.
            line.untaken.retain(|(path, _), answer| *path != to || is_pause(answer));
        }
        // What was asked about may be what it changed. The inbox is not.
        line.questions.retain(|q| q.path.starts_with(api::INBOX) || pauses(q));
        answer.map_err(Error::Network)
    }

    fn asks(&mut self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response> {
        self.stands_again();
        // An extension that gets nowhere: as when lookups are refused for now, who needs one is parked, saved, and what
        // comes after is read (`inbox_batch`).
        if self.line_out() && path.starts_with(api::LOOKUP) {
            return Err(Error::Refused(status::RATE_LIMITED));
        }
        let time = (self.last_request_ms, (self.clock)());
        let transport = self.transport.clone();
        let whom = self.asks_about(path, body);
        let turn = path.starts_with(api::INBOX).then(|| self.inbox_turn.clone());
        let line = self.line.as_mut().expect("asked by `on_line`");
        let what = sha256(&[method.as_bytes(), b" ", path.as_bytes(), b"\n", body].concat());
        let key = (what, line.round.taken.get(&what).copied().unwrap_or(0));
        let recovery = path == api::LOOKUP && std::mem::take(&mut line.round.recovery);
        let mut noted = false;
        if let Some(at) = line.questions.iter().position(|q| q.key == key) {
            let question = &line.questions[at];
            match &question.answer {
                Some(answer) if question.asked >= line.round.latest || pauses(question) => {
                    let signed = headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(HEADER_DEVICE));
                    match answer {
                        // As `signed`: once more, signed anew by the hub's time if it told it.
                        Ok(answer) if signed && answer.status == status::UNAUTHORIZED && !question.resigned => {
                            let answer = answer.clone();
                            self.hub_told_time(&answer);
                            let (headers, signed_at) = self.sign(method, path, body);
                            let now = (self.clock)();
                            let line = self.line.as_mut().expect("as above");
                            let question = &mut line.questions[at];
                            (question.headers, question.time) = (headers, (signed_at, now));
                            (question.answer, question.resigned) = (None, true);
                            line.round.open = true;
                            return Err(closed());
                        }
                        Ok(answer) if signed && question.resigned => {
                            let answer = answer.clone();
                            line.round.taken.insert(what, key.1 + 1);
                            (line.round.latest, line.round.answered) = (question.asked, question.time);
                            return self.signed_again(answer);
                        }
                        _ => {}
                    }
                    let answer = answer.clone();
                    line.round.taken.insert(what, key.1 + 1);
                    line.round.latest = line.round.latest.max(question.asked);
                    line.round.answered = question.time;
                    return answer.map_err(Error::Network);
                }
                // Asked before something this round knows by now: older than it.
                Some(_) => _ = line.questions.remove(at),
                None => noted = true,
            }
        }
        let kind = [api::LOOKUP, api::GROUP_CREDENTIAL, api::GROUPS].into_iter().find(|kind| path.starts_with(kind));
        // Nothing older is taken after one of a later asking: noted with others only if none waits on what they say.
        // Two about the same account neither: which of them the hub answers first is not known.
        let beside = !noted && whom.is_some() && line.questions.iter().any(|q| q.answer.is_none() && q.whom == whom);
        if beside {
            // Nor what comes after it: that answer would be older than this one's, and asked for again.
            line.round.kind = None;
        }
        if !noted && !beside && (!line.round.open || (kind.is_some() && kind == line.round.kind)) {
            line.questions.push(Question {
                key,
                transport,
                turn,
                method: method.to_owned(),
                path: path.to_owned(),
                headers: headers.to_vec(),
                body: body.to_vec(),
                time,
                resigned: false,
                whom,
                about: None,
                recovery,
                asked: line.asked + 1,
                answer: None,
            });
        }
        if !line.round.open {
            (line.round.open, line.round.kind) = (true, kind);
        }
        Err(closed())
    }

    /// Before the inbox is asked: what was received is told to the hub, or it would send the same again. In a round
    /// that is done after it, without the lock, on all of it saved.
    pub(crate) fn tell_first(&mut self) -> Result<()> {
        if self.line.is_none() || self.unacked.is_empty() {
            return Ok(());
        }
        self.stands_again();
        let told_of = self.before.as_ref().is_some_and(|before| before.memory.unacked == self.unacked);
        let (depth, line) = (self.atomic_depth, self.line.as_mut().expect("checked"));
        if line.untold {
            return Err(Error::Network("not acknowledged".into()));
        }
        if line.round.open {
            return Err(closed());
        }
        if line.whole || depth > 1 {
            // Known before the round: told of first. Else it cannot stand here.
            line.gives_up = !told_of;
            (line.tells, line.round.open) = (told_of, true);
            return Err(closed());
        }
        self.stand()?;
        self.stood(true);
        self.stands_here();
        let line = self.line.as_mut().expect("checked");
        (line.tells, line.round.open) = (true, true);
        Err(closed())
    }

    /// Inbox ids saved as processed, with a line: told of before the inbox is asked on, or as the step ends.
    pub(crate) fn tell_later(&mut self, ids: Vec<u64>) -> Result<()> {
        self.unacked.extend(ids);
        self.line.as_mut().expect("in a round").received = true;
        // An extension holds little: what it took in goes to the database now, not all of it at the end.
        let line = self.line.as_ref().expect("in a round");
        if self.guest_events.is_some() && !line.round.open && !line.whole && self.atomic_depth == 1 {
            self.stand()?;
            self.stood(true);
            self.stands_here();
        }
        Ok(())
    }

    /// 32 random bytes for a request made of `parts`; the same ones in each round.
    pub(crate) fn random_for(&mut self, parts: &[&[u8]]) -> [u8; 32] {
        match self.line.as_mut() {
            None => identity::random(),
            Some(line) => {
                let hashes: Vec<[u8; 32]> = parts.iter().map(|part| sha256(part)).collect();
                *line.seeds.entry(sha256(&hashes.concat())).or_insert_with(identity::random)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::Demo;
    use crate::Push;

    /// Answers all alike and notes what it was asked.
    struct Hub(u16, Mutex<Vec<String>>);

    impl Transport for Hub {
        fn request(
            &self,
            _: &str,
            path: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<Response, String> {
            self.1.lock().unwrap().push(path.to_owned());
            Ok(Response { status: self.0, body: Vec::new() })
        }
    }

    fn client(status: u16) -> (Arc<Hub>, Client<Demo>) {
        let hub = Arc::new(Hub(status, Mutex::default()));
        (hub.clone(), Client::registering(hub, "LINE", None, None, None, Push::none(), None).unwrap())
    }

    fn times(hub: &Hub, path: &str) -> usize {
        hub.1.lock().unwrap().iter().filter(|p| *p == path).count()
    }

    /// `step` in rounds, as `shared::rounds`, `meanwhile` whenever the hub was asked.
    fn rounds(
        c: &mut Client<Demo>,
        mut step: impl FnMut(&mut Client<Demo>) -> Result<()>,
        mut meanwhile: impl FnMut(&mut Client<Demo>),
    ) {
        let mut line = Line::default();
        for _ in 0..20 {
            if c.round(&mut line, &mut step).unwrap().is_some() {
                return;
            }
            line.tells = false;
            while line.ask() {}
            line.asked();
            meanwhile(c);
        }
        panic!("no end");
    }

    /// Without a mark (a build of before saved last) no answer about a group not known here is kept; each mark is another.
    #[test]
    fn without_a_mark_no_answer_about_a_group_not_known_is_kept() {
        let (_, mut c) = client(status::OK);
        let id = "5".repeat(64);
        c.state.groups_forgotten = 0;
        assert_eq!(c.answer_about_group(&id), None);
        c.state.groups_forgotten = state::new_mark();
        let one = c.answer_about_group(&id);
        c.state.groups_forgotten = state::new_mark();
        assert!(one.is_some() && c.answer_about_group(&id) != one);
    }

    /// Of many questions at once some are refused for a time: the others of their kind are not asked any more.
    #[test]
    fn what_is_refused_for_a_time_holds_the_questions_not_asked_yet() {
        let (hub, mut c) = client(status::RATE_LIMITED);
        let mut line = Line::default();
        let step = |c: &mut Client<Demo>| {
            for n in 0..3 * TOGETHER as u8 {
                _ = c.on_line(true, "POST", api::LOOKUP, &[], &[n]);
            }
            Ok(())
        };
        assert!(c.round(&mut line, step).unwrap().is_none());
        while line.ask() {}
        assert_eq!(times(&hub, api::LOOKUP), TOGETHER);
        assert!(line.questions.len() == 3 * TOGETHER && line.questions.iter().all(pauses));
    }

    /// Two questions about one account are never under way at once: the later answer could be the older one, and what it
    /// says of the devices would be refused. Those about others go together.
    #[test]
    fn one_account_is_asked_about_one_by_one() {
        let (hub, mut c) = client(status::NOT_FOUND);
        let mut asked = Vec::new();
        let mut line = Line::default();
        for _ in 0..4 {
            let step = |c: &mut Client<Demo>| {
                for (user, flags) in [(1, 0), (2, 0), (1, api::LOOKUP_PREKEYS), (3, 0)] {
                    _ = c.lookup(&Handle::user(&[user; 16]), flags, Vec::new());
                }
                Ok(())
            };
            if c.round(&mut line, step).unwrap().is_some() {
                break;
            }
            while line.ask() {}
            line.asked();
            asked.push(times(&hub, api::LOOKUP));
        }
        assert_eq!(asked, [2, 4], "each once, the last two together");
    }

    /// Too many inbox requests of this device at once: the inbox waits a moment, nobody else does. A limit the hub names
    /// holds as ever.
    #[test]
    fn a_busy_inbox_holds_only_itself() {
        struct Says(&'static [u8], AtomicUsize);
        impl Transport for Says {
            fn request(
                &self,
                _: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                self.1.fetch_add(1, SeqCst);
                Ok(Response { status: status::RATE_LIMITED, body: self.0.to_vec() })
            }
        }
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        for (body, busy) in [(&b""[..], true), (b"device 30", false), (b"ip 30", false)] {
            let hub = Arc::new(Says(body, AtomicUsize::new(0)));
            let mut c = Client::<Demo>::registering(hub.clone(), "BUSY", None, None, None, Push::none(), None).unwrap();
            c.state.storage_fetched = true;
            let error = c.asking(|c| c.receive_all(0)).unwrap_err();
            assert!(outbox::is_limit(&error), "a group's Yo is taken and waits");
            assert!(retryable(&error) && (error == Error::InboxBusy) == busy, "{body:?}: {error:?}");
            assert_eq!(c.lookups_held().is_ok(), busy, "{body:?}");
            if busy {
                assert!(!c.asks_held() && c.held_until.deliveries == 0);
                assert_eq!(c.receive_all(0), Err(Error::InboxBusy));
                assert_eq!(hub.1.load(SeqCst), 1, "not asked again at once");
                c.pass_time_for_tests(receive::INBOX_BUSY_MS);
                assert_eq!(c.receive_all(0), Err(Error::InboxBusy));
                assert_eq!(hub.1.load(SeqCst), 2, "then it is");
                let empty = encode(&api::Inbox { prekeys_left: 100, items: Vec::new() });
                c.inbox(Response { status: status::OK, body: empty }, 1, true).unwrap();
                assert_eq!(c.receive_all(0), Err(Error::InboxBusy));
                assert_eq!(hub.1.load(SeqCst), 3, "at once when another request was answered");
            }
        }
    }

    /// A refusal is of the write it was given to: once a write there was taken, or somebody else saved, the next is asked.
    #[test]
    fn a_refusal_is_not_for_another_write() {
        struct First(Mutex<Vec<String>>);
        impl Transport for First {
            fn request(
                &self,
                method: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                let mut asked = self.0.lock().unwrap();
                let first = method == "PUT" && !asked.iter().any(|a| a == "PUT /x");
                asked.push(format!("{method} {path}"));
                Ok(Response { status: if first { 500 } else { status::NO_CONTENT }, body: Vec::new() })
            }
        }
        for others in [false, true] {
            let hub = Arc::new(First(Mutex::default()));
            let mut c =
                Client::<Demo>::registering(hub.clone(), "OTHER", None, None, None, Push::none(), None).unwrap();
            c.state.storage_dirty = true;
            let mut last = 0;
            let step = |c: &mut Client<Demo>| {
                for _ in 0..if others { 0 } else { 2 } {
                    if c.state.storage_dirty && c.on_line(false, "PUT", "/x", &[], b"one")?.status == status::NO_CONTENT
                    {
                        c.state.storage_dirty = false;
                    }
                }
                if others {
                    last = c.on_line(false, "PUT", "/x", &[], b"one")?.status;
                }
                c.on_line(true, "GET", "/y", &[], &[])?;
                if !others {
                    last = c.on_line(false, "PUT", "/x", &[], b"another")?.status;
                }
                Ok(())
            };
            rounds(&mut c, step, |c| c.saves += u64::from(others));
            assert_eq!(last, status::NO_CONTENT, "others {others}: {:?}", hub.0.lock().unwrap());
        }
    }

    /// A pause the hub asks for holds every write there for the step: a second one too, and though somebody else saves.
    #[test]
    fn a_pause_holds_each_write_there() {
        struct Paused(Mutex<Vec<u16>>, u16);
        impl Transport for Paused {
            fn request(
                &self,
                method: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                if method != "PUT" {
                    return Ok(Response { status: status::OK, body: Vec::new() });
                }
                let mut puts = self.0.lock().unwrap();
                let status = if puts.is_empty() { self.1 } else { status::RATE_LIMITED };
                puts.push(status);
                Ok(Response { status, body: Vec::new() })
            }
        }
        // The first is refused for a while, or fails and the second is.
        for (first, puts) in [(status::RATE_LIMITED, 1), (500, 2)] {
            for others in [false, true] {
                let hub = Arc::new(Paused(Mutex::default(), first));
                let mut c =
                    Client::<Demo>::registering(hub.clone(), "PAUSE", None, None, None, Push::none(), None).unwrap();
                let step = |c: &mut Client<Demo>| {
                    for body in [b"one", b"two"] {
                        c.on_line(false, "PUT", "/x", &[], body)?;
                    }
                    for path in ["/y", "/z"] {
                        c.on_line(true, "GET", path, &[], &[])?;
                    }
                    Ok(())
                };
                // Once, as soon as the pause is known.
                let mut saved = !others;
                rounds(&mut c, step, |c| {
                    if !saved && hub.0.lock().unwrap().contains(&status::RATE_LIMITED) {
                        (saved, c.saves) = (true, c.saves + 1);
                    }
                });
                assert!(saved);
                let asked = hub.0.lock().unwrap();
                assert_eq!(
                    asked.iter().filter(|s| **s == status::RATE_LIMITED).count(),
                    1,
                    "{first} {others}: {asked:?}"
                );
                assert!(asked.len() >= puts, "{first} {others}: {asked:?}");
            }
        }
    }

    /// With no network nobody asks on, group after group, each as long as a request may take: a whole group without an
    /// answer is enough, in a hold a single one. One lost among others stops nobody.
    #[test]
    fn no_network_is_found_out_once() {
        struct Lost(usize, AtomicUsize);
        impl Transport for Lost {
            fn request(
                &self,
                _: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                match self.1.fetch_add(1, SeqCst) < self.0 {
                    true => Err("lost".into()),
                    false => Ok(Response { status: status::OK, body: Vec::new() }),
                }
            }
        }
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let many = 3 * TOGETHER;
        for (lost, held, asked) in [(many, false, TOGETHER), (many, true, 1), (1, false, many)] {
            let hub = Arc::new(Lost(lost, AtomicUsize::new(0)));
            let mut c = Client::<Demo>::registering(hub.clone(), "LOST", None, None, None, Push::none(), None).unwrap();
            let step = |c: &mut Client<Demo>| {
                let answers = (0..many as u8).map(|n| c.on_line(true, "POST", api::LOOKUP, &[], &[n]));
                Ok(answers.filter(|answer| answer.is_ok()).count())
            };
            let mut line = Line::default();
            assert!(c.round(&mut line, step).unwrap().is_none());
            match held {
                true => assert!(line.ask_here(|| true)),
                false => {
                    while line.ask() {}
                    line.asked();
                }
            }
            assert_eq!(hub.1.load(SeqCst), asked, "{lost} lost, held {held}");
            let had = c.round(&mut line, step).unwrap().expect("each has an answer").unwrap();
            assert_eq!(had, many - lost, "{lost} lost, held {held}");
        }
    }

    /// Answers slowly and notes how many ask it at the same time.
    #[derive(Default)]
    struct Busy(Mutex<(usize, usize)>);

    impl Transport for Busy {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            let mut now = self.0.lock().unwrap();
            now.0 += 1;
            now.1 = now.1.max(now.0);
            drop(now);
            std::thread::sleep(std::time::Duration::from_millis(50));
            self.0.lock().unwrap().0 -= 1;
            Ok(Response { status: status::OK, body: Vec::new() })
        }
    }

    /// The hub answers so many inbox requests of a device at once and refuses the next: steps beside each other ask it
    /// one after the other. Other questions wait for nobody.
    #[test]
    fn steps_beside_each_other_ask_the_inbox_one_by_one() {
        for (path, alone) in [("/v1/inbox?wait=0", true), (api::GROUP_AUTH, false)] {
            let hub = Arc::new(Busy::default());
            let mut c = Client::<Demo>::registering(hub.clone(), "BUSY", None, None, None, Push::none(), None).unwrap();
            let mut lines: Vec<Line> = (0..6).map(|_| Line::default()).collect();
            for line in &mut lines {
                let step = |c: &mut Client<Demo>| c.on_line(true, "GET", path, &[], &[]).map(drop);
                assert!(c.round(line, step).unwrap().is_none());
            }
            std::thread::scope(|s| {
                for line in &mut lines {
                    s.spawn(|| line.ask());
                }
            });
            assert_eq!(hub.0.lock().unwrap().1 == 1, alone, "{path}");
            assert!(lines.iter().all(|line| line.questions.iter().all(|q| q.answer.is_some())));
        }
    }

    /// What a round took and stands is taken by no later round again: not the inbox's answer after a write, nor
    /// another one after the hub was told.
    #[test]
    fn an_answer_in_what_stands_is_not_taken_again() {
        for (first, tells) in [(api::INBOX, false), (api::GROUP_CREDENTIAL, true)] {
            let (hub, mut c) = client(status::OK);
            let (mut wrote, mut took) = (false, 0);
            let step = |c: &mut Client<Demo>| {
                c.on_line(true, "GET", first, &[], &[])?;
                took += 1;
                if !wrote {
                    wrote = true;
                    if tells {
                        c.unacked.push(1);
                        return c.tell_first();
                    }
                    c.on_line(false, "POST", "/v1/any", &[], &[])?;
                }
                c.on_line(true, "GET", "/v1/other", &[], &[]).map(drop)
            };
            rounds(&mut c, step, |c| c.unacked.clear());
            assert!(times(&hub, first) > 1, "{first} taken {took} times of one answer");
        }
    }

    /// What the hub said in a round taken back is said to the next one again: that messages are missing, of a device
    /// asked after, of a key of before.
    #[test]
    fn what_the_hub_said_goes_back_with_the_round() {
        let (_, mut c) = client(status::OK);
        let mut runs = 0;
        let step = |c: &mut Client<Demo>| {
            runs += 1;
            assert!(!c.missed && c.missed_told.is_none() && c.word_tried.is_empty() && c.late_told.is_empty());
            (c.missed, c.missed_told) = (true, Some(1));
            c.word_tried.insert("friend".into(), Default::default());
            c.late_told.push(late::Told::for_tests());
            c.on_line(true, "GET", "/v1/any", &[], &[]).map(drop)
        };
        rounds(&mut c, step, |_| ());
        assert!(runs == 2 && c.missed && c.word_tried.len() == 1 && c.late_told.len() == 1);
    }

    /// A step that changed something and saved nothing changed it all the same for whoever asks meanwhile.
    #[test]
    fn what_another_step_changed_unsaved_makes_an_answer_old() {
        for changes in [false, true] {
            let (hub, mut c) = client(status::OK);
            let ask = |c: &mut Client<Demo>| c.on_line(true, "GET", api::GROUP_AUTH, &[], &[]).map(drop);
            let mut left = 1;
            rounds(&mut c, ask, |c| {
                if left > 0 {
                    left -= 1;
                    let other = |c: &mut Client<Demo>| {
                        if changes {
                            c.state.profile_key_gen += 1;
                        }
                        Ok(())
                    };
                    assert!(c.round(&mut Line::default(), other).unwrap().is_some());
                }
            });
            assert_eq!(times(&hub, api::GROUP_AUTH), 1 + usize::from(changes));
        }
    }
}
