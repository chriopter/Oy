//! The executor: takes what comes for one account, starts the script for each, asks the gatekeeper what of its answer
//! goes, does it, and keeps the book. The script decides nothing but the answer, and never learns whom it is for.

use crate::book::{Book, Changes, Reminder};
use crate::gatekeeper::{action, Action, Asked, Header, Limits, Trigger, Verdict};
use crate::partner::{Call, Partner};
use crate::script::Script;
use crate::yo::{Failure, Yo, UNKNOWN};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A reminder whose Yo could not go is tried again after this long.
const AGAIN: Duration = Duration::from_secs(600);
/// What a user decided is tried so often to be kept, at once: what comes after it waits.
const TRIES: usize = 3;
const PAUSE: Duration = Duration::from_millis(200);
/// An answer that could not go, the listener being busy, is tried again after each of these.
const ANSWER_WAITS: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];
/// Answers that wait.
pub const ANSWERS: usize = 256;
/// What a call still needs to be answered in time.
const MARGIN_MS: i64 = 5_000;
/// Local first: what an answer at once needs before Oy's time for it (`by`) for its waits and to start.
const LOCAL_MARGIN_MS: i64 = 300;
/// The Yos answered here at once whose done may not be written yet: a file each in the state directory, so a start
/// writes what one before left (it answered, so no other may).
const ANSWERED: &str = "answered-";

pub struct Executor {
    pub header: Header,
    /// The one of its names whose account this is.
    pub name: String,
    pub yo: Yo,
    pub script: Script,
    pub book: Book,
    pub limits: Mutex<Limits>,
    /// Answers to decisions that changed nothing: apart from Yos.
    pub connects: Mutex<Limits>,
    pub answers: SyncSender<Answer>,
    /// The bot's own pictures.
    pub pictures: PathBuf,
    /// Where a picture lies while it is sent.
    pub spool: PathBuf,
    /// Other bots, by user id: never answered.
    pub bots: Mutex<HashSet<String>>,
    /// The only user served, if set.
    pub only: Option<String>,
    /// Reminders being sent (None), or not to be tried again before a time.
    pub under_way: Mutex<HashMap<i64, Option<Instant>>>,
    pub counts: Counts,
    /// The other side of its connections, for a service that has one.
    pub partner: Option<Partner>,
    /// What a user who is not connected gets back.
    pub help: Option<Vec<u8>>,
    /// The picture for a sender over a limit: "Wait a moment" (drawn once at the start).
    pub wait: Option<Vec<u8>>,
}

/// An answer to a decision.
pub struct Answer {
    user: String,
    kind: &'static str,
    code: String,
    /// Of a connection made or ended.
    matters: bool,
}

#[derive(Default)]
pub struct Counts {
    /// Each Yo's steps since the last time (the log's, every minute): never who.
    pub times: Mutex<Vec<Times>>,
    /// Yos answered here at once whose claim another node took meanwhile: answered twice.
    pub twice: AtomicU64,
    pub taken: AtomicU64,
    pub sent: AtomicU64,
    pub limited: AtomicU64,
    pub refused: AtomicU64,
    pub failed: AtomicU64,
    pub uncalled: AtomicU64,
}

/// A Yo's steps, each in ms after it came in at its node (its inbox id's time, that node's clock): taken from the
/// listener, claimed, its script's answer, its send, its done. Local: answered before any claim.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Times {
    pub local: bool,
    pub taken: Option<i64>,
    pub claimed: Option<i64>,
    pub script: Option<i64>,
    pub sent: Option<i64>,
    pub done: Option<i64>,
}

/// One start of the script.
#[derive(Debug, Clone, PartialEq)]
pub struct Job {
    trigger: Trigger,
    kind: String,
    /// The user it is about, and where the answer goes (a group, or the same user).
    user: String,
    to: String,
    media: Option<String>,
    at: i64,
    reminder: Option<i64>,
    /// The other side called.
    call: Option<Call>,
    /// On an Oy mesh (`mesh`): the claim id (a Yo's from `yo listen`, a reminder's from Oy), and what Oy needs to
    /// know of it: the Yo's inbox id, or the reminder's timer occurrence.
    claim: Option<String>,
    inbox: Option<u64>,
    timer: Option<(String, i64)>,
    /// When it was taken from the listener (ms).
    taken_ms: i64,
}

impl Job {
    /// ms after the Yo came in at its node, now (none without its inbox id).
    fn since(&self) -> Option<i64> {
        self.inbox.map(|inbox| now_ms() - crate::mesh::inbox_ms(inbox))
    }

    fn group(&self) -> bool {
        self.to != self.user
    }

    /// A rate-limited Yo whose claim is only marked done on the mesh so other nodes do not take over later.
    pub fn is_drop(&self) -> bool {
        self.kind == "drop"
    }

    fn reminder(reminder: Reminder, now: i64) -> Job {
        let occurrence = reminder.occurrence.clone();
        Job {
            claim: occurrence.as_ref().map(|o| o.claim.clone()),
            inbox: None,
            timer: occurrence.map(|o| (o.timer, o.generation)),
            trigger: Trigger::Cron,
            kind: "cron".into(),
            to: reminder.user.clone(),
            user: reminder.user,
            media: None,
            at: now,
            reminder: Some(reminder.id),
            call: None,
            taken_ms: now_ms(),
        }
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// All of an answer's waits (at most 5 s, `action::parse`), at once.
fn wait_out(actions: &[Action]) {
    std::thread::sleep(Duration::from_millis(waits(actions)));
}

fn waits(actions: &[Action]) -> u64 {
    actions.iter().map(|a| if let Action::Wait(ms) = a { *ms } else { 0 }).sum()
}

/// What an answer changes of the book, in its order, as the SQLite book does it: a forget after a reminder leaves
/// none, one before it keeps it.
fn changed(changes: &mut Changes, actions: &[Action], came: Option<i64>) {
    for action in actions {
        match action {
            Action::Forget => (changes.forget, changes.remind) = (true, None),
            Action::Remind(due) if came.is_some() => changes.remind = Some(*due),
            _ => {}
        }
    }
}

/// As often as it takes, a few times, before anything else.
fn kept<T>(mut keep: impl FnMut() -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    for _ in 1..TRIES {
        if let Ok(done) = keep() {
            return Ok(done);
        }
        std::thread::sleep(PAUSE);
    }
    keep()
}

/// As often as it may help. An answer counts only for the code it has, so a late one does no harm.
fn answered(waits: &[Duration], mut answer: impl FnMut() -> Result<(), Failure>) -> Result<(), Failure> {
    for wait in waits {
        match answer() {
            Err(failure) if failure.retryable => std::thread::sleep(*wait),
            done => return done,
        }
    }
    answer()
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn user_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Executor {
    /// A Yo, picture, video or probe that came, as a job; None for anything else, and for what the limits stop.
    pub fn take(&self, event: &Value) -> Option<Job> {
        let text = |key: &str| event[key].as_str();
        let probe = text("type") == Some("probe");
        let kind = match (text("type")?, text("content")) {
            ("probe", _) => "probe",
            ("message", Some("yo")) => "yo",
            ("message", Some("photo")) => "picture",
            ("message", Some("video")) => "video",
            _ => return None,
        };
        let user = text("from").filter(|u| user_id(u))?;
        if !self.header.has(Trigger::Yo) || !self.serves(user) || (probe && !self.header.probed()) {
            return None;
        }
        let group = text("group").filter(|_| !probe);
        let to = if group.is_some() { text("reply_to")? } else { user };
        // Over a limit: dropped; the first time while it holds, the sender is told to wait (a picture, not the script's
        // answer), once.
        let claim = text("claim").filter(|_| crate::mesh::socket().is_some()).map(str::to_owned);
        let may_tell = !probe && self.wait.is_some();
        let kind = match locked(&self.limits).verdict(user, group, may_tell, Instant::now()) {
            Verdict::Taken => kind,
            Verdict::Tell => {
                count(&self.counts.limited);
                "wait"
            }
            Verdict::Refused => {
                count(&self.counts.limited);
                // On a mesh, still mark the claim done so other nodes do not fall back 15 s later. A probe has no
                // claim row to mark (`probe`).
                claim.as_ref().filter(|_| !probe)?;
                "drop"
            }
        };
        if !matches!(kind, "wait" | "drop") {
            count(&self.counts.taken);
        }
        let at = now();
        let media = if probe { text("token") } else { event["media"]["ref"].as_str() };
        Some(Job {
            trigger: Trigger::Yo,
            kind: kind.into(),
            user: user.into(),
            to: to.into(),
            media: media.map(str::to_owned),
            at,
            reminder: None,
            call: None,
            claim,
            inbox: event["inbox"].as_u64(),
            timer: None,
            taken_ms: now_ms(),
        })
    }

    /// A user allowed a request to connect, or they are told it is refused. In order with what they decide next: what
    /// failed is not done later.
    pub fn connect(&self, event: &Value) {
        let Some((user, code)) = self.connecting(event) else { return };
        let taken = self.partner.is_some() && self.keep(|| self.book.allow(user, code, now())).unwrap_or(false);
        if !taken {
            self.tell_nothing(user, "refused", code);
        }
    }

    /// A user declined a request to connect: whoever waits is told. Of any other code nothing comes.
    pub fn decline(&self, event: &Value) {
        let Some((_, code)) = self.connecting(event) else { return };
        if self.partner.is_some() {
            let _ = self.keep(|| self.book.decline(code, now()));
        }
    }

    /// A user ends their connection: forgotten, with what they allowed before, whatever the limits say, and told so.
    pub fn disconnect(&self, event: &Value) {
        let Some((user, code)) = self.connecting(event) else { return };
        match self.keep(|| self.book.disconnect(user)) {
            Ok(true) => self.tell(user, "ended", code),
            Ok(false) => self.tell_nothing(user, "ended", code),
            Err(_) => {}
        }
    }

    fn keep<T>(&self, keep: impl FnMut() -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        kept(keep).inspect_err(|e| {
            count(&self.counts.failed);
            eprintln!("a decision is not kept: {e}");
        })
    }

    fn connecting<'a>(&self, event: &'a Value) -> Option<(&'a str, &'a str)> {
        let user = event["from"].as_str().filter(|u| user_id(u) && self.serves(u))?;
        Some((user, event["code"].as_str()?))
    }

    /// Answers what changed nothing: a flood of that is answered a little, or not.
    fn tell_nothing(&self, user: &str, kind: &'static str, code: &str) {
        let now = Instant::now();
        let may = locked(&self.connects).take(user, None, now) && locked(&self.limits).send(now);
        let answer = Answer { user: user.into(), kind, code: code.into(), matters: false };
        if !may || self.answers.try_send(answer).is_err() {
            count(&self.counts.limited);
        }
    }

    /// Answers a connection made or ended, whatever the limits say. Beside the events, never waited for: with very
    /// many waiting it is dropped, and the app asks again.
    pub fn tell(&self, user: &str, kind: &'static str, code: &str) {
        if self.answers.try_send(Answer { user: user.into(), kind, code: code.into(), matters: true }).is_err() {
            count(&self.counts.failed);
        }
    }

    /// Sends the answers, one after the other, until the process ends.
    pub fn answer_all(&self, answers: Receiver<Answer>) {
        for Answer { user, kind, code, matters } in answers {
            let waits = if matters { ANSWER_WAITS } else { &[] };
            if answered(waits, || self.yo.answer(&user, kind, &code)).is_err() {
                count(&self.counts.failed);
            }
        }
    }

    /// The other side called, for `user` or for nobody: what it gets back.
    /// On the mesh (`claim`): what it changes of the book goes with the claim's done, before anything is sent.
    pub fn called(
        &self,
        call: Call,
        user: Option<String>,
        claim: Option<&crate::mesh::Claim>,
    ) -> Result<(u16, Value), u16> {
        let user = user.unwrap_or_default();
        if !user.is_empty() && !self.serves(&user) {
            return Err(401);
        }
        let job = Job {
            trigger: Trigger::Webhook,
            kind: "webhook".into(),
            to: user.clone(),
            user,
            media: None,
            at: now(),
            reminder: None,
            call: Some(call),
            claim: None,
            inbox: None,
            timer: None,
            taken_ms: now_ms(),
        };
        let done = self.answer(&job).and_then(|actions| {
            match claim {
                Some(claim) => {
                    wait_out(&actions);
                    // Who called gives up soon: not done, nothing sent; it asks again, the claim runs out.
                    if Executor::late(&job) && actions.iter().any(Action::sends) {
                        return Err(Failure { code: 1, retryable: true });
                    }
                    let forget = !job.user.is_empty() && actions.contains(&Action::Forget);
                    let changes = Changes { user: job.user.clone(), forget, now: now(), ..Changes::default() };
                    if !claim.done_with(|| self.commit(&claim.socket, &claim.id, claim.round, &changes)) {
                        // Another round's (it answers), or over the limits: nothing goes from here.
                        return Err(Failure { code: 1, retryable: true });
                    }
                    self.act(&job, None, &actions, true)?;
                }
                None => self.act(&job, None, &actions, false)?,
            }
            Ok(actions.into_iter().find_map(|a| {
                if let Action::Reply(status, json) = a {
                    Some((status, json))
                } else {
                    None
                }
            }))
        });
        match done {
            Ok(reply) => reply.ok_or(500),
            Err(failure) => {
                count(&self.counts.failed);
                Err(if failure.retryable { 503 } else { 400 })
            }
        }
    }

    /// The reminders whose time has come, each as a job once.
    pub fn due(&self) -> Vec<Job> {
        let at = now();
        if !self.header.has(Trigger::Cron) {
            return Vec::new();
        }
        let mut under_way = locked(&self.under_way);
        under_way.retain(|_, again| again.is_none_or(|again| Instant::now() < again));
        let mut jobs = Vec::new();
        for reminder in self.book.due(at).unwrap_or_default() {
            if self.serves(&reminder.user) && !under_way.contains_key(&reminder.id) {
                under_way.insert(reminder.id, None);
                jobs.push(Job::reminder(reminder, at));
            }
        }
        jobs
    }

    fn serves(&self, user: &str) -> bool {
        self.only.as_ref().is_none_or(|only| only == user) && !locked(&self.bots).contains(user)
    }

    /// A job for which there was no room: a reminder is tried again later.
    pub fn put_off(&self, job: &Job) {
        if let Some(id) = job.reminder {
            locked(&self.under_way).insert(id, Some(Instant::now() + AGAIN));
        }
    }

    /// The script started for a job, and what the gatekeeper lets through of its answer done.
    pub fn run(&self, job: &Job) {
        // Forgotten while it waited, or resolved as another bot since it was queued.
        if self.forgotten(job) || (!job.user.is_empty() && !self.serves(&job.user)) {
            return self.put_off(job);
        }
        // A rate-limited Yo on the mesh: claim once without polling followers on 202 and mark done right away.
        if job.is_drop() {
            if let (Some(id), Some(socket)) = (&job.claim, crate::mesh::socket()) {
                match crate::mesh::try_claim(&socket, id, job.inbox) {
                    crate::mesh::First::Local(_) => {
                        let _ =
                            crate::mesh::done_local(&socket, id, job.inbox.unwrap_or_default(), Vec::new(), Vec::new());
                    }
                    crate::mesh::First::Round(round) => {
                        let _ = crate::mesh::done(&socket, id, round);
                    }
                    crate::mesh::First::Not => {}
                }
            }
            return;
        }
        if job.kind == "probe" && job.inbox.is_some() {
            if let (Some(id), Some(socket)) = (&job.claim, crate::mesh::socket()) {
                return self.probe(job, &socket, id);
            }
        }
        // On an Oy mesh: claimed first; one another instance answers is left to it (no put_off, no answer). A Yo that
        // came in at this node is answered at once, its claim written with its done after (Oy spec 4.5, local first).
        let mut times = Times { taken: job.since().map(|since| since - (now_ms() - job.taken_ms)), ..Times::default() };
        let claimed = match (&job.claim, crate::mesh::socket()) {
            (Some(id), Some(socket)) => {
                use crate::mesh::First;
                let first = match (job.trigger, job.inbox) {
                    (Trigger::Yo, Some(inbox)) => crate::mesh::claim_first(&socket, id, inbox),
                    _ => crate::mesh::claim_with(&socket, id, self.trigger(job)).map_or(First::Not, First::Round),
                };
                match first {
                    First::Round(round) => Some((socket, id, round)),
                    First::Local(by) => return self.local(job, &socket, id, by, times),
                    First::Not => return,
                }
            }
            _ => None,
        };
        times.claimed = job.since().filter(|_| claimed.is_some());
        let came = match job.trigger {
            // A probe is no Yo: nothing is kept of it, not even that it was.
            Trigger::Yo if !matches!(job.kind.as_str(), "probe" | "wait") => self.book.received(job.at).ok(),
            _ => None,
        };
        // A Yo of a connected user is kept with them: in the SQLite book now, on the mesh with the job's done.
        let keep = came.filter(|_| !job.group() && self.out(job).is_some()).map(|_| job.kind.clone());
        if let (Some(row), Some(kind), None) = (came, &keep, &claimed) {
            let _ = self.book.keep(row, &job.user, kind);
        }
        // The claim is renewed while the script thinks (it may take up to its 45 s), its answer waits and its done is
        // written, so no other instance takes it over meanwhile; a node that stops in that time leaves it to another.
        let done = match &claimed {
            Some((socket, id, round)) => crate::mesh::renewing(socket, id, *round, || {
                let answered = self.answer(job);
                times.script = job.since();
                self.finish(job, (socket.as_path(), id.as_str(), *round), came, keep, answered, &mut times)
            }),
            None => self.answer(job).and_then(|actions| self.act(job, came, &actions, false)),
        };
        if job.trigger == Trigger::Yo && claimed.is_some() {
            self.noted(times);
        }
        match (&done, job.reminder) {
            // On the mesh a reminder's occurrence went with its claim's done, or moved on with it (`finish`).
            (_, Some(id)) if claimed.is_some() => {
                self.book.finished(id);
                locked(&self.under_way).remove(&id);
            }
            (Ok(()) | Err(Failure { code: UNKNOWN, .. }), Some(id)) if self.book.done(id, now()).is_ok() => {
                locked(&self.under_way).remove(&id);
            }
            _ => self.put_off(job),
        }
        if let Err(failure) = done {
            count(&self.counts.failed);
            eprintln!("failed: {}", failure.code);
        }
    }

    /// A probe on the mesh: answered by the instance at the node it came in at, at once and with nothing written; by
    /// none of the others, which would only leave the prober answers to fetch and acknowledge after the first. One is
    /// claimed, done and answered elsewhere only while the instance there is gone. Lost, it is not tried again.
    fn probe(&self, job: &Job, socket: &std::path::Path, id: &str) {
        let mine = match crate::mesh::try_claim(socket, id, job.inbox) {
            crate::mesh::First::Local(_) => true,
            crate::mesh::First::Round(round) => crate::mesh::done(socket, id, round),
            crate::mesh::First::Not => false,
        };
        if !mine {
            return;
        }
        if let Err(failure) = self.answer(job).and_then(|actions| self.act(job, None, &actions, true)) {
            count(&self.counts.failed);
            eprintln!("failed: {}", failure.code);
        }
    }

    /// A claimed job on the mesh: what it changes of the book (kept, reminded, forgotten, its own reminder ended) goes
    /// with its claim's done, in one write (Oy spec 4.5); only then is anything sent. A round taken over meanwhile
    /// changes and sends nothing. A reminder whose script failed moves on 10 minutes, in that same one write.
    fn finish(
        &self,
        job: &Job,
        (socket, id, round): (&std::path::Path, &str, i64),
        came: Option<i64>,
        keep: Option<String>,
        answered: Result<Vec<Action>, Failure>,
        times: &mut Times,
    ) -> Result<(), Failure> {
        let occurrence = job.reminder.and_then(|r| self.book.occurrence(r));
        let mut changes =
            Changes { user: job.user.clone(), keep, occurrence: occurrence.clone(), now: now(), ..Changes::default() };
        let actions = match answered {
            Ok(actions) if !self.forgotten(job) => actions,
            Ok(_) => return Err(Failure { code: 1, retryable: false }),
            Err(failure) => {
                if occurrence.is_some() {
                    changes.keep = None;
                    changes.again = Some(changes.now + AGAIN.as_secs() as i64);
                    self.commit(socket, id, round, &changes);
                }
                return Err(failure);
            }
        };
        changed(&mut changes, &actions, came);
        // Its waits before the done, while the claim is still this round's: a node that stops meanwhile leaves the
        // Yo to another (the claim runs out, spec 4.5), not done with nothing sent. After the done only the send is
        // left, what at most once means (a crash in it loses that one answer).
        wait_out(&actions);
        match self.commit(socket, id, round, &changes) {
            crate::mesh::Done::Committed => {}
            // Over the service's limits: not done, nothing sent; the claim runs out and it is tried again.
            crate::mesh::Done::Full => return Err(Failure { code: 1, retryable: true }),
            _ => return Ok(()),
        }
        times.done = job.since();
        let acted = self.act(job, came, &actions, true);
        times.sent = job.since();
        // Sent after the done: its marker goes now; one that failed is set again (its occurrence ended with the done).
        if let Some(id) = job.reminder {
            match &acted {
                // What may have gone is not sent again.
                Ok(()) | Err(Failure { code: UNKNOWN, .. }) => drop(self.book.done(id, now())),
                Err(_) => self.book.again(id, now()),
            }
        }
        acted
    }

    /// The done write of a claim with the job's changes, read anew while a row moves meanwhile.
    fn commit(&self, socket: &std::path::Path, id: &str, round: i64, changes: &Changes) -> crate::mesh::Done {
        use crate::mesh::Done;
        for _ in 0..8 {
            let Some((state, timers)) = self.book.job_writes(changes) else { return Done::Lost };
            match crate::mesh::done_job(socket, id, round, state, timers) {
                Done::Moved => continue,
                Done::Full => {
                    eprintln!("the shared state is full: a job is not done");
                    return Done::Full;
                }
                done => return done,
            }
        }
        Done::Lost
    }

    /// A Yo that came in at this node, answered at once (Oy spec 4.5, local first): no claim before it, the other nodes
    /// wait for its done. Its script answers, its waits go and its send starts before Oy's time for that (`by`);
    /// then its claim and done, with the job's changes, are one write, beside the send. One whose script or waits take
    /// longer is claimed as any other once that time comes, and done before it is sent. A note of it is kept until
    /// its done is written: a start after a crash writes it (it may have gone), never answers it again.
    fn local(&self, job: &Job, socket: &std::path::Path, id: &str, by: i64, mut times: Times) {
        times.local = true;
        let inbox = job.inbox.unwrap_or_default();
        let came = match job.kind.as_str() {
            "probe" | "wait" => None,
            _ => self.book.received(job.at).ok(),
        };
        let keep = came.filter(|_| !job.group() && self.out(job).is_some()).map(|_| job.kind.clone());
        let (answer, answered) = std::sync::mpsc::channel();
        // Whether it was answered here (not left to another node): only those are noted.
        let mine = std::cell::Cell::new(true);
        let done = std::thread::scope(|scope| {
            // Its own thread, so its claim comes in time while a slow script thinks; without one (the process at its
            // task limit) here, all the same.
            let thread = std::thread::Builder::new();
            let in_time = match thread.spawn_scoped(scope, move || drop(answer.send(self.answer(job)))) {
                Ok(_) => {
                    let left = (by - LOCAL_MARGIN_MS - now_ms()).max(0) as u64;
                    answered.recv_timeout(Duration::from_millis(left))
                }
                Err(_) => Ok(self.answer(job)),
            };
            times.script = job.since().filter(|_| in_time.is_ok());
            let actions = match in_time {
                // A picture fetched from elsewhere may take long: never answered first.
                Ok(Ok(actions))
                    if now_ms() + waits(&actions) as i64 + LOCAL_MARGIN_MS < by
                        && !actions.iter().any(|a| matches!(a, Action::Fetched(_))) =>
                {
                    actions
                }
                // Failed: nothing claimed, nothing sent; another node tries once its time came.
                Ok(Err(failure)) => return Err(failure),
                // Too slow to answer first: claimed as any other trigger (here, at once: the others wait).
                late => {
                    times.local = false;
                    let Some(round) = crate::mesh::claim_with(socket, id, json!({ "inbox": inbox })) else {
                        mine.set(false);
                        return Ok(());
                    };
                    times.claimed = job.since();
                    return crate::mesh::renewing(socket, id, round, || {
                        let answered = match late {
                            Ok(answered) => answered,
                            Err(_) => answered.recv().unwrap_or(Err(Failure { code: 1, retryable: true })),
                        };
                        times.script = times.script.or_else(|| job.since());
                        self.finish(job, (socket, id, round), came, keep, answered, &mut times)
                    });
                }
            };
            let mut changes = Changes { user: job.user.clone(), keep, now: now(), ..Changes::default() };
            changed(&mut changes, &actions, came);
            wait_out(&actions);
            let note = self.note_answered(id, inbox, &changes);
            let write = || {
                self.commit_local(socket, id, inbox, &changes);
                if let Some(note) = &note {
                    let _ = std::fs::remove_file(note);
                }
                job.since()
            };
            // Calls out go once the done is written, as on any claim: what the other side then asks for is there.
            let (calls, sends): (Vec<Action>, Vec<Action>) =
                actions.into_iter().partition(|a| matches!(a, Action::Call(..)));
            // The done beside the send: the answer waits for no write through the mesh's leader. Without a thread
            // for it (the process at its task limit), the done first.
            let acted = std::thread::scope(|scope| match std::thread::Builder::new().spawn_scoped(scope, write) {
                Ok(writing) => {
                    let acted = self.act(job, came, &sends, true);
                    times.sent = job.since();
                    times.done = writing.join().ok().flatten();
                    acted
                }
                Err(_) => {
                    times.done = job.since();
                    self.commit_local(socket, id, inbox, &changes);
                    if let Some(note) = &note {
                        let _ = std::fs::remove_file(note);
                    }
                    let acted = self.act(job, came, &sends, true);
                    times.sent = job.since();
                    acted
                }
            });
            self.call_out(&calls);
            acted
        });
        if mine.get() {
            self.noted(times);
        }
        if let Err(failure) = done {
            count(&self.counts.failed);
            eprintln!("failed: {}", failure.code);
        }
    }

    /// The claim and done of a Yo answered at once, with its changes, read anew while a row moves meanwhile. One that
    /// cannot go with them (over the service's limits) goes without: it was answered, so no other may answer it.
    fn commit_local(&self, socket: &std::path::Path, id: &str, inbox: u64, changes: &Changes) -> crate::mesh::Done {
        use crate::mesh::Done;
        for _ in 0..8 {
            let Some((state, timers)) = self.book.job_writes(changes) else { break };
            match crate::mesh::done_local(socket, id, inbox, state, timers) {
                Done::Moved => continue,
                Done::Full => {
                    eprintln!("the shared state is full: a Yo answered is done without its changes");
                    break;
                }
                Done::Lost => {
                    count(&self.counts.twice);
                    eprintln!("a Yo answered here at once was claimed by another node meanwhile: answered twice");
                    return Done::Lost;
                }
                done => return done,
            }
        }
        let done = crate::mesh::done_local(socket, id, inbox, Vec::new(), Vec::new());
        if done == Done::Lost {
            count(&self.counts.twice);
            eprintln!("a Yo answered here at once was claimed by another node meanwhile: answered twice");
        }
        done
    }

    /// The note of a Yo about to be answered at once, until its done is written (`ANSWERED`): its claim id, its inbox
    /// id and its changes. None if it cannot be written: then it is answered all the same.
    fn note_answered(&self, id: &str, inbox: u64, c: &Changes) -> Option<PathBuf> {
        let path = self.spool.join(format!("{ANSWERED}{id}.json"));
        let tmp = self.spool.join(format!(".{ANSWERED}{id}.tmp"));
        let note = json!({ "id": id, "inbox": inbox, "user": c.user, "keep": c.keep, "remind": c.remind,
                           "forget": c.forget, "now": c.now });
        let file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp);
        // Synced to a temp file and renamed in place before the answer goes (atomic on process crash without a
        // directory fsync on the hot path; a hard power loss in the ms window before done_local falls into spec 4.5's
        // existing local-first fallback).
        let written = file
            .and_then(|mut f| f.write_all(note.to_string().as_bytes()).and_then(|()| f.sync_all()))
            .and_then(|()| std::fs::rename(&tmp, &path));
        match written {
            Ok(()) => Some(path),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                eprintln!("a Yo answered at once is not noted: {e}");
                None
            }
        }
    }

    /// At the start, on a mesh: the done of every Yo a run before answered at once and did not write (it may have
    /// gone): written now, with its changes; nothing is answered again.
    pub fn done_left(&self, socket: &std::path::Path) {
        for entry in std::fs::read_dir(&self.spool).into_iter().flatten().flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with(ANSWERED) {
                continue;
            }
            let note: Value = std::fs::read(entry.path())
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or(Value::Null);
            if let (Some(id), Some(inbox), Some(user)) =
                (note["id"].as_str(), note["inbox"].as_u64(), note["user"].as_str())
            {
                let changes = Changes {
                    user: user.into(),
                    keep: note["keep"].as_str().map(str::to_owned),
                    remind: note["remind"].as_i64(),
                    forget: note["forget"] == true,
                    now: note["now"].as_i64().unwrap_or_else(now),
                    ..Changes::default()
                };
                if self.commit_local(socket, id, inbox, &changes) == crate::mesh::Done::Committed {
                    eprintln!("a Yo answered at once before this start is done now");
                }
            }
            let _ = std::fs::remove_file(entry.path());
        }
    }

    /// A Yo's steps, for the log.
    fn noted(&self, times: Times) {
        let mut all = locked(&self.counts.times);
        if all.len() < 10_000 {
            all.push(times);
        }
    }

    /// The Yos' steps since the last time, for the log: medians and the most, in ms after each came in at its node.
    pub fn times(&self) -> Option<String> {
        let all = std::mem::take(&mut *locked(&self.counts.times));
        if all.is_empty() && self.counts.twice.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let twice = self.counts.twice.swap(0, Ordering::Relaxed);
        let local = all.iter().filter(|t| t.local).count();
        let step = |word: &str, of: fn(&Times) -> Option<i64>| {
            let mut ms: Vec<i64> = all.iter().filter_map(of).collect();
            ms.sort_unstable();
            ms.last().map(|most| format!("{word} {}/{most}", ms[ms.len() / 2]))
        };
        let steps: Vec<String> = [
            step("taken", |t| t.taken),
            step("claimed", |t| t.claimed),
            step("script", |t| t.script),
            step("sent", |t| t.sent),
            step("done", |t| t.done),
        ]
        .into_iter()
        .flatten()
        .collect();
        let twice = if twice > 0 { format!(", {twice} answered twice") } else { String::new() };
        Some(format!(
            "yo steps, ms after it came (median/most of {}, {local} answered at once{twice}): {}",
            all.len(),
            steps.join(", ")
        ))
    }

    /// What Oy needs to know of a job's trigger to claim it: the Yo's inbox id, or the reminder's occurrence.
    fn trigger(&self, job: &Job) -> serde_json::Value {
        match &job.timer {
            Some((id, generation)) => json!({ "timer": { "id": id, "generation": generation } }),
            None => json!({ "inbox": job.inbox }),
        }
    }

    /// What the other side knows the user by, if they are connected.
    fn out(&self, job: &Job) -> Option<String> {
        let partner = self.partner.as_ref().filter(|_| !job.user.is_empty() && job.kind != "probe")?;
        partner.test_out(&job.user).or_else(|| self.book.out(&job.user).ok().flatten())
    }

    /// A message of one user alone, not connected; not when the book cannot tell.
    fn unconnected(&self, job: &Job) -> bool {
        let written = matches!(job.kind.as_str(), "yo" | "picture" | "video");
        let partner = self.partner.as_ref().filter(|_| written && !job.group());
        partner.is_some_and(|p| p.test_out(&job.user).is_none() && matches!(self.book.out(&job.user), Ok(None)))
    }

    fn answer(&self, job: &Job) -> Result<Vec<Action>, Failure> {
        // Told to wait: the note, nothing of the script.
        if job.kind == "wait" {
            return Ok(self.wait.iter().map(|jpeg| Action::Drawn(jpeg.clone())).collect());
        }
        let private = !job.group() && job.kind != "probe";
        let remembered = private && self.header.remembers() && self.book.remembers(&job.user, job.at).unwrap_or(false);
        if let Some(jpeg) = self.help.as_ref().filter(|_| self.unconnected(job)) {
            return Ok(vec![Action::Drawn(jpeg.clone())]);
        }
        // The reference itself holds the blob's key: the script gets a word for it.
        let media = job.media.as_ref().filter(|_| job.kind != "probe").map(|_| "it");
        let out = self.out(job);
        let mut event = json!({
            "name": self.name, "trigger": job.trigger.word(), "kind": job.kind, "media": media, "group": job.group(),
            "remembered": remembered, "now": job.at,
            "out": out, "id": null, "method": null, "path": null, "body": null, "yos": null, "test": null,
            "keyed": false,
        });
        if let (Some(call), None) = (&job.call, &self.partner) {
            // A service's own web call (`external`, no bridge): for nobody, without a key.
            event["id"] = json!(call.id);
            event["method"] = json!(call.method);
            event["path"] = json!(call.path);
            event["body"] = json!(call.body);
        }
        if let (Some(call), Some(partner)) = (&job.call, &self.partner) {
            // As IFTTT calls it, below its API URL prefix (`…/v1/svc/NAME/hook`): `/ifttt/v1/test/setup`.
            // Only a call for nobody: one with a user's key never gets the test account's, whatever its connection.
            let setup = call.keyed
                && job.user.is_empty()
                && out.is_none()
                && (call.method.as_str(), call.path.as_str()) == ("POST", "ifttt/v1/test/setup");
            let connected = out.is_some() && partner.test_out(&job.user).is_none();
            let yos = if connected { self.book.kept(&job.user, job.at).unwrap_or_default() } else { Vec::new() };
            event["id"] = json!(call.id);
            event["method"] = json!(call.method);
            event["path"] = json!(call.path);
            event["body"] = json!(call.body);
            event["yos"] = json!(yos);
            event["test"] = json!(setup.then(|| partner.test_key()).flatten());
            event["keyed"] = json!(call.keyed);
        }
        let answer = self.script.call(format!("{event}\n").as_bytes());
        let answer = answer.map_err(|_| Failure { code: 1, retryable: true })?;
        let asked = Asked {
            kind: &job.kind,
            media,
            group: job.group(),
            remember_user: self.header.remembers(),
            now: job.at,
            connected: out.is_some(),
            header: &self.header,
        };
        action::parse(&answer, &asked).map_err(|why| {
            count(&self.counts.refused);
            eprintln!("refused: {why}");
            Failure { code: 1, retryable: false }
        })
    }

    /// Sends first, then writes the book: what fails and is tried again leaves no reminder behind. `written`: the
    /// book's part went with the claim's done already (on the mesh).
    fn act(&self, job: &Job, came: Option<i64>, actions: &[Action], written: bool) -> Result<(), Failure> {
        // Forgotten while the script was asked.
        if self.forgotten(job) {
            return Err(Failure { code: 1, retryable: false });
        }
        for action in actions {
            match action {
                // On the mesh waited before the done (`wait_out`).
                Action::Wait(_) if written => {}
                Action::Wait(ms) => std::thread::sleep(Duration::from_millis(*ms)),
                Action::Forget | Action::Remind(_) | Action::Reply(..) | Action::Call(..) => {}
                send => self.send(job, send)?,
            }
        }
        for action in actions.iter().filter(|_| !written) {
            let written = match action {
                Action::Forget => self.book.forget(&job.user),
                Action::Remind(due) => came.map_or(Ok(()), |row| self.book.remind(row, &job.user, *due)),
                _ => Ok(()),
            };
            written.map_err(|_| Failure { code: 1, retryable: true })?;
        }
        // Last: what the other side then asks for is in the book. One that fails is only late: it asks by itself too.
        self.call_out(actions);
        Ok(())
    }

    /// The calls out of an answer (`Action::Call`) to the other side.
    fn call_out(&self, actions: &[Action]) {
        for action in actions {
            if let (Action::Call(url, body), Some(partner)) = (action, &self.partner) {
                if !partner.call(url, body) {
                    count(&self.counts.uncalled);
                }
            }
        }
    }

    /// A reminder that waits no more.
    fn forgotten(&self, job: &Job) -> bool {
        job.reminder.is_some_and(|id| !self.book.waits(id).unwrap_or(false))
    }

    /// Whether who called has given up, or is about to: it will try again, and one Yo is enough.
    fn late(job: &Job) -> bool {
        job.call.as_ref().is_some_and(|call| now_ms() + MARGIN_MS > call.until_ms)
    }

    fn send(&self, job: &Job, action: &Action) -> Result<(), Failure> {
        let limited = || {
            count(&self.counts.limited);
            Err(Failure { code: 1, retryable: true })
        };
        // A note to wait counts against its own hour (`Limits::verdict`), not the service's.
        let note = job.kind == "wait";
        // Nothing is fetched that could not go.
        if !note && !locked(&self.limits).room(Instant::now()) {
            return limited();
        }
        let fetched = match action {
            Action::Fetched(url) => crate::picture::fetch(url).map_err(|retryable| Failure { code: 1, retryable })?,
            _ => Vec::new(),
        };
        if Executor::late(job) {
            return Err(Failure { code: 1, retryable: true });
        }
        if !note && !locked(&self.limits).send(Instant::now()) {
            return limited();
        }
        let media = || job.media.as_deref().ok_or(Failure { code: 1, retryable: false });
        match action {
            Action::Back => self.yo.send_media(&job.to, media()?)?,
            Action::Drawn(jpeg) => self.send_picture(&job.to, jpeg)?,
            Action::File(name) => self.send_picture(&job.to, &self.own_picture(name)?)?,
            Action::Fetched(_) => self.send_picture(&job.to, &fetched)?,
            Action::Probe => return self.yo.echo_probe(&job.to, media()?),
            _ => self.yo.send(&job.to)?,
        }
        count(&self.counts.sent);
        // A note to wait is not in the service's hour, not after a restart either.
        if !note {
            let _ = self.book.sent(now());
        }
        Ok(())
    }

    fn own_picture(&self, name: &str) -> Result<Vec<u8>, Failure> {
        let mut bytes = Vec::new();
        let path = self.pictures.join(name);
        // No link out of the folder.
        if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err(Failure { code: 1, retryable: false });
        }
        let read =
            std::fs::File::open(path).and_then(|f| f.take(action::MAX_PICTURE as u64 + 1).read_to_end(&mut bytes));
        match read {
            Ok(n) if (1..=action::MAX_PICTURE).contains(&n) => Ok(bytes),
            _ => Err(Failure { code: 1, retryable: false }),
        }
    }

    /// From a file of its own in the state directory, gone afterwards.
    fn send_picture(&self, to: &str, jpeg: &[u8]) -> Result<(), Failure> {
        let mut random = [0; 8];
        let failed = Failure { code: 1, retryable: true };
        getrandom::fill(&mut random).map_err(|_| failed.clone())?;
        let path = self.spool.join(format!("picture-{:016x}.jpg", u64::from_le_bytes(random)));
        let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path);
        let sent = match file.and_then(|mut f| f.write_all(jpeg)) {
            Ok(()) => self.yo.send_picture(to, &path),
            Err(_) => Err(failed),
        };
        let _ = std::fs::remove_file(&path);
        sent
    }

    /// The counts since the last time, for the log: never who.
    pub fn tally(&self) -> Option<String> {
        let c = &self.counts;
        let all = [
            ("taken", &c.taken),
            ("sent", &c.sent),
            ("limited", &c.limited),
            ("refused", &c.refused),
            ("failed", &c.failed),
            ("calls failed", &c.uncalled),
        ];
        let words: Vec<String> = all
            .iter()
            .map(|(word, n)| (word, n.swap(0, Ordering::Relaxed)))
            .filter(|(_, n)| *n > 0)
            .map(|(word, n)| format!("{n} {word}"))
            .collect();
        (!words.is_empty()).then(|| words.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decision_is_kept_at_once_or_not_at_all() {
        let mut failures = 1;
        let tried = kept(|| {
            failures -= 1;
            if failures < 0 {
                Ok(1)
            } else {
                Err(rusqlite::Error::InvalidQuery)
            }
        });
        assert_eq!(tried, Ok(1));
        let mut tries = 0;
        let failed: rusqlite::Result<()> = kept(|| {
            tries += 1;
            Err(rusqlite::Error::InvalidQuery)
        });
        assert!(failed.is_err() && tries == TRIES);
    }

    #[test]
    fn an_answer_waits_for_a_busy_listener() {
        let failing = |retryable| Err(Failure { code: 1, retryable });
        let (mut tries, waits) = (0, &[Duration::ZERO; 3]);
        let done = answered(waits, || {
            tries += 1;
            if tries < 4 {
                failing(true)
            } else {
                Ok(())
            }
        });
        assert_eq!((done, tries), (Ok(()), 4));
        tries = 0;
        let done = answered(waits, || {
            tries += 1;
            failing(false)
        });
        assert!(done.is_err() && tries == 1);
    }

    /// A socket that answers each connection by `answer` (what was asked, as text), and notes when each came.
    fn serve(
        path: &std::path::Path,
        answer: impl Fn(&str) -> String + Send + 'static,
    ) -> std::sync::Arc<Mutex<Vec<(String, Instant)>>> {
        use std::io::{BufRead, BufReader};
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        let asked = std::sync::Arc::new(Mutex::new(Vec::new()));
        let noted = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut text = String::new();
                // An HTTP request (its head, then as long a body as it says), or one line (`yo`'s control socket).
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    text.push_str(&line);
                    if !text.starts_with("GET ") && !text.starts_with("POST ") && !text.starts_with("PUT ") {
                        break;
                    }
                    if line == "\r\n" {
                        let length = text
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: ")?.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        let mut body = vec![0; length];
                        reader.read_exact(&mut body).unwrap();
                        text.push_str(&String::from_utf8_lossy(&body));
                        break;
                    }
                    line.clear();
                }
                noted.lock().unwrap().push((text.clone(), Instant::now()));
                let mut stream = stream;
                let _ = stream.write_all(answer(&text).as_bytes());
            }
        });
        asked
    }

    fn http(status: u16, body: &str) -> String {
        format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n{body}", body.len())
    }

    /// Oy's socket of one test at a time (`OY_SVC_SOCKET`, one for the process), gone again however it ends. Taken
    /// before anything whose time counts (`far_from_the_leader`): others hold it meanwhile.
    struct Socket(#[allow(dead_code)] MutexGuard<'static, ()>);
    static SOCKET: Mutex<()> = Mutex::new(());
    impl Socket {
        fn set(path: &std::path::Path) -> Socket {
            let held = SOCKET.lock().unwrap_or_else(PoisonError::into_inner);
            std::env::set_var("OY_SVC_SOCKET", path);
            Socket(held)
        }

        /// No socket, and no other test's either.
        fn none() -> Socket {
            Socket(SOCKET.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }
    impl Drop for Socket {
        fn drop(&mut self) {
            std::env::remove_var("OY_SVC_SOCKET");
        }
    }

    type Asked = std::sync::Arc<Mutex<Vec<(String, Instant)>>>;

    /// An executor of YoGPT on a mesh whose Oy answers by `oy` and whose script by `script`, in `dir`; what Oy and
    /// the account's listener were asked.
    fn on_mesh(
        dir: &std::path::Path,
        oy: impl Fn(&str) -> String + Send + 'static,
        script: impl Fn(&str) -> String + Send + 'static,
    ) -> (Executor, Asked, Asked) {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir.join("account")).unwrap();
        let oy = serve(&dir.join("oy.sock"), oy);
        serve(&dir.join("script.sock"), script);
        let yo = serve(&dir.join("account/control.sock"), |_| "{\"code\":0,\"out\":{}}\n".into());
        let header = Header::parse("names = [\"YoGPT\"]\nabout = \"a\"\ntriggers = [\"yo\"]\n", "yogpt").unwrap();
        let mut book = Book::open(&dir.join("book.sqlite"), "YoGPT").unwrap();
        book.on_mesh(dir.join("oy.sock"));
        let (answers, _) = std::sync::mpsc::sync_channel(1);
        let executor = Executor {
            header,
            name: "YoGPT".into(),
            yo: Yo::new(&dir.join("account")),
            script: Script::new(dir.join("script.sock")),
            book,
            limits: Mutex::new(Limits::new(100, 0, Instant::now())),
            connects: Mutex::new(Limits::new(0, 0, Instant::now())),
            answers,
            pictures: dir.to_owned(),
            spool: dir.to_owned(),
            bots: Mutex::default(),
            only: None,
            under_way: Mutex::default(),
            counts: Counts::default(),
            partner: None,
            help: None,
            wait: None,
        };
        (executor, oy, yo)
    }

    /// Oy's answers to state and timers on a fake mesh.
    fn state_answer(asked: &str) -> Option<String> {
        match asked.split(' ').nth(1).unwrap_or("") {
            path if path.starts_with("/state") && asked.starts_with("GET") => Some(http(404, r#"{"version":0}"#)),
            path if path.starts_with("/state") => Some(http(200, r#"{"version":1}"#)),
            _ => None,
        }
    }

    fn when(list: &Asked, what: &str) -> Option<Instant> {
        list.lock().unwrap().iter().find(|(asked, _)| asked.contains(what)).map(|(_, at)| *at)
    }

    fn asked(list: &Asked, what: &str) -> Vec<String> {
        list.lock().unwrap().iter().filter(|(asked, _)| asked.contains(what)).map(|(asked, _)| asked.clone()).collect()
    }

    fn a_yo() -> Value {
        json!({ "type": "message", "content": "yo", "from": "ab".repeat(16), "claim": "cd".repeat(16), "inbox": 7 })
    }

    /// A Yo whose answer waits (YoGPT thinks a moment): its claim is done only after the wait, and the answer goes right
    /// after the done. A node that stops during the wait leaves the Yo to another, not done with nothing sent.
    #[test]
    fn a_wait_comes_before_the_claim_is_done() {
        let dir = std::env::temp_dir().join(format!("svc-wait-{}", std::process::id()));
        let (executor, oy, yo) = on_mesh(
            &dir,
            |asked| match asked.split(' ').nth(1).unwrap_or("") {
                "/claim" => http(200, r#"{"round":1,"until":1}"#),
                "/claim/done" => http(204, ""),
                _ => state_answer(asked).unwrap_or_else(|| http(200, "{}")),
            },
            |_| r#"[{"wait_ms": 600}, {"send": "yo"}]"#.into(),
        );
        let _socket = Socket::set(&dir.join("oy.sock"));
        let job = executor.take(&a_yo()).expect("a job");
        executor.run(&job);
        let claimed = when(&oy, "POST /claim HTTP").expect("claimed");
        let done = when(&oy, "POST /claim/done").expect("done");
        let sent = when(&yo, "\"send\"").expect("sent");
        assert!(done.duration_since(claimed) >= Duration::from_millis(550), "done before the wait");
        assert!(sent >= done, "sent before the done");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Oy as a node far from the mesh's leader: each write through it (a claim, a done) takes 400 ms; asking whether
    /// it may answer first is local. `by`: the time Oy gives it to start its answer, from now.
    fn far_from_the_leader(by: i64) -> impl Fn(&str) -> String + Send + 'static {
        let by = now_ms() + by;
        move |asked| match asked.split(' ').nth(1).unwrap_or("") {
            "/claim" if asked.contains("\"local\":true") => http(200, &format!(r#"{{"local":true,"by":{by}}}"#)),
            "/claim" => {
                std::thread::sleep(Duration::from_millis(400));
                http(200, r#"{"round":1,"until":1}"#)
            }
            "/claim/done" => {
                std::thread::sleep(Duration::from_millis(400));
                http(204, "")
            }
            _ => state_answer(asked).unwrap_or_else(|| http(200, "{}")),
        }
    }

    /// Local first (Oy spec 4.5): a Yo that came in at this node is answered at once, no write through the mesh's
    /// leader before it; its claim and done follow in one write, marked local, with its inbox id. Before, the claim
    /// (400 ms) and the done (400 ms) went first, and the answer 800 ms late.
    #[test]
    fn a_yo_that_came_in_here_is_answered_before_any_write() {
        let dir = std::env::temp_dir().join(format!("svc-local-{}", std::process::id()));
        let _socket = Socket::set(&dir.join("oy.sock"));
        let (executor, oy, yo) = on_mesh(&dir, far_from_the_leader(5_000), |_| r#"[{"send": "yo"}]"#.into());
        let job = executor.take(&a_yo()).expect("a job");
        let started = Instant::now();
        executor.run(&job);
        let sent = when(&yo, "\"send\"").expect("sent");
        assert!(sent.duration_since(started) < Duration::from_millis(350), "waited {:?}", sent - started);
        let claims = asked(&oy, "POST /claim HTTP");
        assert_eq!(claims.len(), 1, "one ask, to answer first: {claims:?}");
        let done = asked(&oy, "POST /claim/done");
        assert_eq!(done.len(), 1, "one write: {done:?}");
        assert!(done[0].contains("\"local\":true") && done[0].contains("\"inbox\":7"), "{}", done[0]);
        assert!(std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with(ANSWERED)));
        let times = executor.times().expect("its steps");
        assert!(times.contains("1 answered at once"), "{times}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The listener ends with the bot's answer to a Yo unanswered: asked again under the same id, which `yo` carries out
    /// once, and counted as one sent.
    #[test]
    fn a_bots_answer_goes_under_one_id_though_its_listener_ends() {
        let dir = std::env::temp_dir().join(format!("svc-lost-answer-{}", std::process::id()));
        let _socket = Socket::set(&dir.join("oy.sock"));
        let (mut executor, _oy, _) = on_mesh(&dir, far_from_the_leader(5_000), |_| r#"[{"send": "yo"}]"#.into());
        std::fs::create_dir_all(dir.join("killed")).unwrap();
        let sends = AtomicU64::new(0);
        let yo = serve(&dir.join("killed/control.sock"), move |_| match sends.fetch_add(1, Ordering::SeqCst) {
            0 => String::new(),
            _ => "{\"code\":0,\"out\":{\"sent\":true}}\n".into(),
        });
        executor.yo = Yo::new(&dir.join("killed"));
        let job = executor.take(&a_yo()).expect("a job");
        executor.run(&job);
        let asked: Vec<Value> =
            yo.lock().unwrap().iter().map(|(text, _)| serde_json::from_str(text).unwrap()).collect();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(asked[0]["id"].is_string() && asked[0]["command"][0] == "send", "{asked:?}");
        assert_eq!(asked[0], asked[1], "the same Yo under the same id");
        assert_eq!(
            (executor.counts.sent.load(Ordering::SeqCst), executor.counts.failed.load(Ordering::SeqCst)),
            (1, 0)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An answer whose waits would take it past Oy's time for answering first: claimed as any other (here, at once),
    /// then done, then sent.
    #[test]
    fn a_yo_that_waits_long_is_claimed_before_it_is_answered() {
        let dir = std::env::temp_dir().join(format!("svc-local-wait-{}", std::process::id()));
        let (executor, oy, yo) =
            on_mesh(&dir, far_from_the_leader(1_000), |_| r#"[{"wait_ms": 1000}, {"send": "yo"}]"#.into());
        let _socket = Socket::set(&dir.join("oy.sock"));
        let job = executor.take(&a_yo()).expect("a job");
        executor.run(&job);
        let claims = asked(&oy, "POST /claim HTTP");
        assert_eq!(claims.len(), 2, "asked to answer first, then claimed: {claims:?}");
        assert!(!claims[1].contains("local"), "{}", claims[1]);
        let done = when(&oy, "POST /claim/done").expect("done");
        assert!(asked(&oy, "POST /claim/done")[0].contains("\"round\":1"));
        assert!(when(&yo, "\"send\"").expect("sent") >= done, "sent before the done");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A script slower than Oy's time for answering first: the Yo is claimed when that time comes, while the script
    /// still thinks (the other nodes wait only so long), then done and sent.
    #[test]
    fn a_slow_script_s_yo_is_claimed_in_time() {
        let dir = std::env::temp_dir().join(format!("svc-local-slow-{}", std::process::id()));
        let _socket = Socket::set(&dir.join("oy.sock"));
        let (executor, oy, yo) = on_mesh(&dir, far_from_the_leader(800), |_| {
            std::thread::sleep(Duration::from_millis(1500));
            r#"[{"send": "yo"}]"#.into()
        });
        let job = executor.take(&a_yo()).expect("a job");
        let started = Instant::now();
        executor.run(&job);
        let claims = oy
            .lock()
            .unwrap()
            .iter()
            .filter(|(a, _)| a.contains("POST /claim HTTP"))
            .map(|(_, at)| *at)
            .collect::<Vec<_>>();
        assert_eq!(claims.len(), 2);
        assert!(
            claims[1].duration_since(started) < Duration::from_millis(1000),
            "claimed late: {:?}",
            claims[1] - started
        );
        let done = when(&oy, "POST /claim/done").expect("done");
        assert!(done.duration_since(started) >= Duration::from_millis(1500), "done before the script answered");
        assert!(when(&yo, "\"send\"").expect("sent") >= done);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A run that answered a Yo at once and stopped before its done was written: the next start writes it, with the
    /// Yo's changes, and answers nothing again.
    #[test]
    fn a_yo_answered_before_a_crash_is_done_at_the_start() {
        let dir = std::env::temp_dir().join(format!("svc-local-left-{}", std::process::id()));
        let (executor, oy, yo) = on_mesh(&dir, far_from_the_leader(5_000), |_| r#"[{"send": "yo"}]"#.into());
        let note = dir.join(format!("{ANSWERED}{}.json", "cd".repeat(16)));
        let user = "ab".repeat(16);
        std::fs::write(
            &note,
            json!({ "id": "cd".repeat(16), "inbox": 7, "user": user, "keep": null,
                                      "remind": 1_900_000_000, "forget": false, "now": now() })
            .to_string(),
        )
        .unwrap();
        executor.done_left(&dir.join("oy.sock"));
        let done = asked(&oy, "POST /claim/done");
        assert_eq!(done.len(), 1, "{done:?}");
        assert!(done[0].contains("\"local\":true") && done[0].contains(&format!("remind:{user}")), "{}", done[0]);
        assert!(!note.exists(), "its note stays");
        assert!(when(&yo, "\"send\"").is_none(), "answered again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_is_sent_for_who_gave_up() {
        let job = |until_ms| {
            let call = Call {
                id: "i".into(),
                method: "POST".into(),
                path: "p".into(),
                body: json!({}),
                keyed: false,
                until_ms,
            };
            let mut job = Job::reminder(Reminder { id: 1, user: "u".into(), occurrence: None }, 1);
            job.call = Some(call);
            job
        };
        assert!(Executor::late(&job(now_ms())) && !Executor::late(&job(now_ms() + 2 * MARGIN_MS)));
        assert!(!Executor::late(&Job::reminder(Reminder { id: 1, user: "u".into(), occurrence: None }, 1)));
    }

    /// Yos refused by the per-sender rate limit still mark their claim done on the mesh (without running the script or
    /// sending anything), so other nodes do not take over 15 s later and send ghost replies or wait pictures.
    #[test]
    fn rate_limited_yos_mark_claim_done_without_answering() {
        let dir = std::env::temp_dir().join(format!("svc-limit-done-{}", std::process::id()));
        let _socket = Socket::set(&dir.join("oy.sock"));
        let by = now_ms() + 5_000;
        let (mut executor, oy, yo) = on_mesh(
            &dir,
            move |asked| match asked.split(' ').nth(1).unwrap_or("") {
                "/claim" if asked.contains("\"local\":true") => http(200, &format!(r#"{{"local":true,"by":{by}}}"#)),
                "/claim/done" => http(204, ""),
                _ => state_answer(asked).unwrap_or_else(|| http(200, "{}")),
            },
            |_| r#"[{"send": "yo"}]"#.into(),
        );
        executor.wait = Some(vec![0xff, 0xd8, 0xff, 0xd9]);
        let sender = "ab".repeat(16);
        let jobs: Vec<Job> = (1..=6u8)
            .filter_map(|i| {
                let ev = json!({
                    "type": "message",
                    "content": "yo",
                    "from": sender,
                    "claim": format!("{i:02x}").repeat(16),
                    "inbox": 7 + u64::from(i),
                });
                executor.take(&ev)
            })
            .collect();
        for job in &jobs {
            executor.run(job);
        }
        // 3 normal Yos + 1 wait picture sent, 2 silently dropped — all 6 claims marked done_local.
        let sends = asked(&yo, "\"send\"");
        assert_eq!(sends.len(), 4, "3 yo + 1 wait picture: {sends:?}");
        let dones = asked(&oy, "POST /claim/done");
        assert_eq!(dones.len(), 6, "all 6 claims marked done (including 2 silent drops): {dones:?}");
        assert!(dones.iter().all(|d| d.contains("\"local\":true")), "{dones:?}");
        assert_eq!(executor.counts.taken.load(Ordering::Relaxed), 3);
        assert_eq!(executor.counts.limited.load(Ordering::Relaxed), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A probe is answered by one instance: the one where it came in, with no claim written, or another once that one
    /// is gone. Every other leaves it at its first ask, whatever Oy says of waiting.
    #[test]
    fn a_probe_is_answered_only_where_it_came_in() {
        for (case, claim, echoes, dones) in [
            ("here", http(200, r#"{"local":true,"by":9999999999999}"#), 1, 0),
            ("elsewhere", http(202, r#"{"retry_ms":1000}"#), 0, 0),
            ("instead", http(200, r#"{"round":1,"until":1}"#), 1, 1),
            ("done", http(409, r#"{"done":true}"#), 0, 0),
        ] {
            let dir = std::env::temp_dir().join(format!("svc-probe-{case}-{}", std::process::id()));
            let (mut executor, oy, yo) = on_mesh(
                &dir,
                move |asked| match asked.split(' ').nth(1).unwrap_or("") {
                    "/claim" => claim.clone(),
                    "/claim/done" => http(204, ""),
                    _ => state_answer(asked).unwrap_or_else(|| http(200, "{}")),
                },
                |_| r#"[{"send": "probe"}]"#.into(),
            );
            executor.header =
                Header::parse("names = [\"PING\"]\nabout = \"a\"\ntriggers = [\"yo\"]\n", "ping").unwrap();
            assert!(executor.header.probed());
            let _socket = Socket::set(&dir.join("oy.sock"));
            let probe = json!({
                "type": "probe",
                "from": "ab".repeat(16),
                "token": "AA",
                "claim": "cd".repeat(16),
                "inbox": 7,
            });
            let job = executor.take(&probe).expect("a job");
            let began = Instant::now();
            executor.run(&job);
            assert!(began.elapsed() < Duration::from_millis(900), "{case}: waited for another");
            assert_eq!(asked(&yo, "\"echo-probe\"").len(), echoes, "{case}");
            assert_eq!(asked(&oy, "POST /claim HTTP").len(), 1, "{case}");
            assert_eq!(asked(&oy, "POST /claim/done").len(), dones, "{case}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Non-local claim fallback for a rate-limited Yo also marks the claim done without running the script or sending.
    #[test]
    fn rate_limited_yo_non_local_claim_marks_done_and_standalone_returns_none() {
        let dir = std::env::temp_dir().join(format!("svc-limit-round-{}", std::process::id()));
        let (executor, oy, yo) = on_mesh(
            &dir,
            |asked| match asked.split(' ').nth(1).unwrap_or("") {
                "/claim" => http(200, r#"{"round":1,"until":1}"#),
                "/claim/done" => http(204, ""),
                _ => state_answer(asked).unwrap_or_else(|| http(200, "{}")),
            },
            |_| r#"[{"send": "yo"}]"#.into(),
        );
        let sender = "ab".repeat(16);
        let make_ev = |i: u8| {
            json!({
                "type": "message",
                "content": "yo",
                "from": sender,
                "claim": format!("{i:02x}").repeat(16),
                "inbox": 7 + u64::from(i),
            })
        };
        {
            let _socket = Socket::set(&dir.join("oy.sock"));
            let jobs: Vec<Job> = (1..=5u8).filter_map(|i| executor.take(&make_ev(i))).collect();
            assert_eq!(jobs.len(), 5);
            assert!(jobs[3].is_drop() && jobs[4].is_drop());
            for job in &jobs {
                executor.run(job);
            }
            assert_eq!(asked(&yo, "\"send\"").len(), 3);
            let dones = asked(&oy, "POST /claim/done");
            assert_eq!(dones.len(), 5, "{dones:?}");
            assert!(dones.iter().all(|d| d.contains("\"round\":1")), "{dones:?}");
        }
        // Without a mesh socket, a rate-limited Yo returns None.
        let _none = Socket::none();
        assert!(executor.take(&make_ev(6)).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A follower getting 202 (origin alive) for a rate-limited drop returns immediately without sleeping, and `run`
    /// skips any queued job whose sender was resolved as another bot before execution.
    #[test]
    fn follower_drop_returns_immediately_on_202_and_run_rechecks_bots() {
        let dir = std::env::temp_dir().join(format!("svc-drop-202-{}", std::process::id()));
        let _socket = Socket::set(&dir.join("oy.sock"));
        let (executor, oy, yo) = on_mesh(
            &dir,
            |asked| match asked.split(' ').nth(1).unwrap_or("") {
                "/claim" => http(202, r#"{"retry_ms":15000}"#),
                _ => state_answer(asked).unwrap_or_else(|| http(200, "{}")),
            },
            |_| r#"[{"send": "yo"}]"#.into(),
        );
        let sender = "ab".repeat(16);
        let jobs: Vec<Job> = (1..=4u8)
            .filter_map(|i| {
                executor.take(&json!({
                    "type": "message", "content": "yo", "from": sender,
                    "claim": format!("{i:02x}").repeat(16), "inbox": 7 + u64::from(i),
                }))
            })
            .collect();
        assert!(jobs[3].is_drop());
        let started = Instant::now();
        executor.run(&jobs[3]);
        assert!(started.elapsed() < Duration::from_millis(200), "follower blocked on 202: {:?}", started.elapsed());
        assert!(asked(&oy, "POST /claim/done").is_empty());

        // If sender is resolved as another bot after take(), run() skips the queued job without claiming or sending.
        executor.bots.lock().unwrap().insert(sender);
        let before = oy.lock().unwrap().len();
        executor.run(&jobs[0]);
        assert_eq!(oy.lock().unwrap().len(), before, "claimed for resolved bot");
        assert!(asked(&yo, "\"send\"").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `note_answered` writes atomically via a temp file (0600, no temp left behind) and `done_left` replays it.
    #[test]
    fn note_answered_writes_atomically_and_replays_cleanly() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("svc-note-atomic-{}", std::process::id()));
        let (executor, oy, _) = on_mesh(&dir, far_from_the_leader(5_000), |_| r#"[{"send": "yo"}]"#.into());
        let id = "ef".repeat(16);
        let changes = Changes { user: "ab".repeat(16), now: now(), ..Changes::default() };
        let path = executor.note_answered(&id, 42, &changes).expect("note written");
        assert!(path.exists());
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let entries: Vec<String> =
            std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert!(!entries.iter().any(|n| n.ends_with(".tmp")), "leftover temp: {entries:?}");
        executor.done_left(&dir.join("oy.sock"));
        assert!(!path.exists());
        assert_eq!(asked(&oy, "POST /claim/done").len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
