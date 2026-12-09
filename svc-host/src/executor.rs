//! The executor: takes what comes for one account, starts the script for each, asks the gatekeeper what of its answer
//! goes, does it, and keeps the book. The script decides nothing but the answer, and never learns whom it is for.

use crate::book::{Book, Changes, Reminder};
use crate::gatekeeper::{action, Action, Asked, Header, Limits, Trigger, Verdict};
use crate::partner::{Call, Partner};
use crate::script::Script;
use crate::yo::{Failure, Yo};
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
    pub taken: AtomicU64,
    pub sent: AtomicU64,
    pub limited: AtomicU64,
    pub refused: AtomicU64,
    pub failed: AtomicU64,
    pub uncalled: AtomicU64,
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
}

impl Job {
    fn group(&self) -> bool {
        self.to != self.user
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
    let ms: u64 = actions.iter().map(|a| if let Action::Wait(ms) = a { *ms } else { 0 }).sum();
    std::thread::sleep(Duration::from_millis(ms));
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
        let may_tell = !probe && self.wait.is_some();
        let kind = match locked(&self.limits).verdict(user, group, may_tell, Instant::now()) {
            Verdict::Taken => kind,
            Verdict::Tell => {
                count(&self.counts.limited);
                "wait"
            }
            Verdict::Refused => {
                count(&self.counts.limited);
                return None;
            }
        };
        if kind != "wait" {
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
            claim: text("claim").filter(|_| crate::mesh::socket().is_some()).map(str::to_owned),
            inbox: event["inbox"].as_u64(),
            timer: None,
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
        // Forgotten while it waited.
        if self.forgotten(job) {
            return self.put_off(job);
        }
        // On an Oy mesh: claimed first; one another instance answers is left to it (no put_off, no answer).
        let claimed = match (&job.claim, crate::mesh::socket()) {
            (Some(id), Some(socket)) => match crate::mesh::claim_with(&socket, id, self.trigger(job)) {
                Some(round) => Some((socket, id, round)),
                None => return,
            },
            _ => None,
        };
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
                self.finish(job, (socket.as_path(), id.as_str(), *round), came, keep, answered)
            }),
            None => self.answer(job).and_then(|actions| self.act(job, came, &actions, false)),
        };
        match (&done, job.reminder) {
            // On the mesh a reminder's occurrence went with its claim's done, or moved on with it (`finish`).
            (_, Some(id)) if claimed.is_some() => {
                self.book.finished(id);
                locked(&self.under_way).remove(&id);
            }
            (Ok(()), Some(id)) if self.book.done(id, now()).is_ok() => drop(locked(&self.under_way).remove(&id)),
            _ => self.put_off(job),
        }
        if let Err(failure) = done {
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
        // In their order, as the SQLite book does them: a forget after a reminder leaves none, one before it keeps it.
        for action in &actions {
            match action {
                Action::Forget => (changes.forget, changes.remind) = (true, None),
                Action::Remind(due) if came.is_some() => changes.remind = Some(*due),
                _ => {}
            }
        }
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
        let acted = self.act(job, came, &actions, true);
        // Sent after the done: its marker goes now; one that failed is set again (its occurrence ended with the done).
        if let Some(id) = job.reminder {
            match &acted {
                Ok(()) => drop(self.book.done(id, now())),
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
        for action in actions {
            if let (Action::Call(url, body), Some(partner)) = (action, &self.partner) {
                if !partner.call(url, body) {
                    count(&self.counts.uncalled);
                }
            }
        }
        Ok(())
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

    /// A Yo whose answer waits (YoGPT thinks a moment): its claim is done only after the wait, and the answer goes right
    /// after the done. A node that stops during the wait leaves the Yo to another, not done with nothing sent.
    #[test]
    fn a_wait_comes_before_the_claim_is_done() {
        let dir = std::env::temp_dir().join(format!("svc-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("account")).unwrap();
        let oy = serve(&dir.join("oy.sock"), |asked| match asked.split(' ').nth(1).unwrap_or("") {
            "/claim" => http(200, r#"{"round":1,"until":1}"#),
            "/claim/done" => http(204, ""),
            path if path.starts_with("/state") && asked.starts_with("GET") => http(404, r#"{"version":0}"#),
            _ => http(200, r#"{"version":1}"#),
        });
        serve(&dir.join("script.sock"), |_| r#"[{"wait_ms": 600}, {"send": "yo"}]"#.into());
        let yo = serve(&dir.join("account/control.sock"), |_| "{\"code\":0,\"out\":{}}\n".into());
        /// Oy's socket for this test alone, gone again however it ends.
        struct Socket;
        impl Drop for Socket {
            fn drop(&mut self) {
                std::env::remove_var("OY_SVC_SOCKET");
            }
        }
        std::env::set_var("OY_SVC_SOCKET", dir.join("oy.sock"));
        let _socket = Socket;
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
            pictures: dir.clone(),
            spool: dir.clone(),
            bots: Mutex::default(),
            only: None,
            under_way: Mutex::default(),
            counts: Counts::default(),
            partner: None,
            help: None,
            wait: None,
        };
        let event = json!({ "type": "message", "content": "yo", "from": "ab".repeat(16), "claim": "cd".repeat(16),
                            "inbox": 7 });
        let job = executor.take(&event).expect("a job");
        executor.run(&job);
        let when = |list: &Mutex<Vec<(String, Instant)>>, what: &str| {
            list.lock().unwrap().iter().find(|(asked, _)| asked.contains(what)).map(|(_, at)| *at)
        };
        let claimed = when(&oy, "POST /claim HTTP").expect("claimed");
        let done = when(&oy, "POST /claim/done").expect("done");
        let sent = when(&yo, "\"send\"").expect("sent");
        assert!(done.duration_since(claimed) >= Duration::from_millis(550), "done before the wait");
        assert!(sent >= done, "sent before the done");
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
}
