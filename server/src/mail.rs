//! Mail (spec 3.2, 4.1, 4.2): sealed deliveries stored in batches, long polls, pushes.

use crate::db::shared::{self, Reads};
use crate::db::{self, Db, Delivered, Incoming};
use crate::error::{self, failed, refuse, Refusal, Res};
use crate::limiter::{self, Place};
use crate::request::{b64_array, bad, header, held, path_id, query, Auth, Hubs, Peer};
use crate::{now_ms, push, Hub};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use bytes::Bytes;
use oyip::net::api::{self, HEADER_DEVICES};
use oyip::net::limits::{self, MAX_INBOX_FETCH};
use oyip::net::request::HEADER_DEVICE;
use oyip::{decode, encode, DeviceId, UserId};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Inbox requests of one device at once (app, extension, share): more is `429`, not the hub's memory and connections.
pub const INBOX_AT_ONCE: u32 = 4;

/// How old the read point a delivery reads the directory at may be (`post_envelope`): a device replaced or an
/// account made within it may still be read as it was, as by a request that reached the hub that much sooner. Kept
/// fresher than that, every READ_POINT_EVERY, while the leader answers; once it is older (the leader out of reach),
/// a delivery waits for a read barrier as before, "later" without one.
pub(crate) const READ_POINT_AGE: Duration = Duration::from_secs(2);

/// What the other members hold of a device's envelopes, as their last ask found it (`Hub::ask_others`); kept for
/// `OTHERS_KEEP`, each handed out once. The device may have acknowledged them at another node since, and nothing tells
/// this one: a fetch that came after that ask began (`stale`) asks anew first, or leaves them to the next one if this
/// node has some of its own to hand out, which never wait. All of it is of one coming of the device to this node
/// (`db::Arrivals`): what was asked before the device came may predate what it did elsewhere, and is no later fetch's.
#[derive(Default)]
pub(crate) struct Others {
    /// The number of the coming all of this is of.
    arrival: u64,
    /// What the device read as it was asked for (`shared::Reads`).
    reads: Reads,
    items: std::collections::BTreeMap<u64, (Vec<u8>, u64)>,
    at: Option<Instant>,
    /// When the ask that found `items` began.
    asked: Option<Instant>,
    /// The oldest this node itself held at the device's last fetch (`again`).
    oldest: Option<u64>,
    asking: bool,
    /// When the last ask answered with nothing from every member, whole (`OthersCache::clean`).
    clean: Option<Instant>,
    /// Acknowledged here while an ask was under way, and when: its answer may still have them (read before the
    /// delete). Kept no longer than such an ask can take.
    acked: HashMap<u64, Instant>,
}

impl Others {
    fn bytes(&self) -> usize {
        self.items.values().map(|(e, _)| kept(e)).sum()
    }
}

/// What an envelope kept takes: its bytes, and beside them its place in the maps, the allocations' own and its device's
/// entry (measured: about 300 bytes with four a device, 800 with one).
fn kept(envelope: &[u8]) -> usize {
    envelope.len() + 1024
}

/// The others' answers of every device, and what they take (`kept`, at most `OTHERS_BYTES`: beyond, the oldest give
/// way). A device has an entry while an ask is under way and at most `CLEAN_KEEP` after.
#[derive(Default)]
pub(crate) struct OthersCache {
    devices: HashMap<DeviceId, Others>,
    bytes: usize,
}

/// The body of a message to several accounts, and by device number the first build that reads it.
type SharedBody = (Arc<shared::Body>, Vec<(u8, i64)>);
/// Envelopes of a device: id, envelope, when it came (ms).
type Envelopes = Vec<(u64, Vec<u8>, u64)>;
/// What this node holds of them, and the rows whose body it lacks.
type Held = (Envelopes, Vec<shared::Lacking>);

/// How often the others are asked for the devices that wait here while their Yos go to another node
/// (`Hub::ask_for_waiting`), in ms: each round anew somewhere between, so the nodes' rounds do not fall together.
const ASK_FOR_WAITING_MS: std::ops::Range<u64> = 400..600;
/// The most waiting devices one round looks at (one read), and the most it asks for: the next goes on from there.
const WAITING_LOOKED_AT: usize = 2048;
const WAITING_ASKED_FOR: usize = 512;
/// A node that did not answer such a question in time is left out so long.
const ASK_REST: Duration = Duration::from_secs(15);
const OTHERS_KEEP: Duration = Duration::from_secs(5);
/// How long a fetch with nothing else to hand out waits for the others to be asked anew for what they were found to
/// hold (`Others`): over, it hands that out as it is. Twice is better than late: the app drops one it has.
const ASKED_ANEW: Duration = Duration::from_millis(300);
const OTHERS_BYTES: usize = 64 << 20;
/// How long an ask takes at most (`Store::fetch_elsewhere`, 3 s a member), and some.
const ASK_MOST: Duration = Duration::from_secs(5);
/// How long a clean answer of the others (`OthersCache::clean`) lets `split=1` answer whole: a Yo kept only elsewhere
/// since comes with the next fetch, as it would after `split=2` (which waits for no ask).
const CLEAN_KEEP: Duration = Duration::from_secs(60);

impl OthersCache {
    /// Drops what is past use: answers older than `OTHERS_KEEP`, acknowledgements older than any ask under then.
    fn expire(&mut self) {
        let mut freed = 0;
        self.devices.retain(|_, o| {
            if o.at.is_some_and(|at| at.elapsed() >= OTHERS_KEEP) {
                freed += o.bytes();
                o.items.clear();
            }
            o.acked.retain(|_, at| at.elapsed() < ASK_MOST);
            o.asking
                || !o.items.is_empty()
                || !o.acked.is_empty()
                || o.clean.is_some_and(|at| at.elapsed() < CLEAN_KEEP)
        });
        self.bytes -= freed;
    }

    /// Room for `bytes` more within `OTHERS_BYTES`, the oldest answers of other devices dropped for it; false when
    /// even that is not enough (one answer beyond the whole budget).
    fn room(&mut self, bytes: usize, device: &DeviceId) -> bool {
        if self.bytes + bytes <= OTHERS_BYTES {
            return true;
        }
        self.expire();
        let mut oldest: Vec<(Instant, DeviceId)> = self
            .devices
            .iter()
            .filter(|(d, o)| *d != device && !o.items.is_empty())
            .filter_map(|(d, o)| Some((o.at?, *d)))
            .collect();
        oldest.sort();
        for (_, d) in oldest {
            if self.bytes + bytes <= OTHERS_BYTES {
                break;
            }
            if let Some(o) = self.devices.get_mut(&d) {
                self.bytes -= o.bytes();
                o.items.clear();
            }
        }
        self.bytes + bytes <= OTHERS_BYTES
    }

    /// Whether to ask the others for `device` now, come here as `arrival` says: one ask at a time. One from before it
    /// came is not this one's: another beside it, and what that kept goes.
    fn ask(&mut self, device: DeviceId, arrival: u64, reads: Reads) -> bool {
        self.expire();
        self.begin(device, arrival, reads)
    }

    /// `ask` for one of many, `expire` done.
    fn begin(&mut self, device: DeviceId, arrival: u64, reads: Reads) -> bool {
        let entry = self.devices.entry(device).or_default();
        if entry.arrival != arrival {
            self.bytes -= entry.bytes();
            *entry = Others { arrival, ..Others::default() };
        }
        let begins = !std::mem::replace(&mut entry.asking, true);
        if begins {
            entry.reads = reads;
        }
        begins
    }

    /// The ask that began at `started` ended: what the others hold and whether that is all, none if it failed. Kept
    /// but for what is acknowledged meanwhile or was `here` (this node hands that out itself), if the device did not
    /// come anew since. Whether there is anything to hand out.
    fn answered(
        &mut self,
        device: DeviceId,
        arrival: u64,
        started: Instant,
        here: &HashSet<u64>,
        found: Option<(Envelopes, bool)>,
    ) -> bool {
        let Some(entry) = self.devices.get_mut(&device).filter(|o| o.arrival == arrival) else { return false };
        let Some((found, whole)) = found else {
            (entry.asking, entry.clean) = (false, None);
            return false;
        };
        entry.clean = (whole && found.is_empty()).then_some(started);
        let items: std::collections::BTreeMap<u64, (Vec<u8>, u64)> = found
            .into_iter()
            .filter(|(id, _, _)| !entry.acked.contains_key(id) && !here.contains(id))
            .map(|(id, e, at)| (id, (e, at)))
            .collect();
        let new = items.values().map(|(e, _)| kept(e)).sum::<usize>();
        self.bytes -= entry.bytes();
        entry.items.clear();
        // Still `asking`: the entry stays while room is made.
        let fits = self.room(new, &device);
        let Some(entry) = self.devices.get_mut(&device) else { return false };
        entry.asking = false;
        (entry.at, entry.asked) = (Some(Instant::now()), Some(started));
        let any = !items.is_empty();
        if fits {
            entry.items = items;
            self.bytes += new;
        }
        any
    }

    /// What the last ask found that `here` lacks (none once older than `OTHERS_KEEP`), handed out once: taken from
    /// what is kept. One handed out and not acknowledged comes again with a later ask. What a newer build of the device
    /// had asked for and this one (`reads`) may not read is not for it.
    fn found(&mut self, device: &DeviceId, arrival: u64, reads: Reads, here: &HashSet<u64>) -> Envelopes {
        let Some(found) = self.devices.get_mut(device).filter(|o| o.arrival == arrival) else { return Vec::new() };
        self.bytes -= found.bytes();
        let items = std::mem::take(&mut found.items);
        if found.at.is_none_or(|at| at.elapsed() >= OTHERS_KEEP) {
            return Vec::new();
        }
        let known = reads.covers(&found.reads);
        let new =
            |id: &u64, e: &[u8]| !here.contains(id) && (known || e.first() != Some(&oyip::seal::envelope::KEPT_ONCE));
        items.into_iter().filter(|(id, (e, _))| new(id, e)).map(|(id, (e, at))| (id, e, at)).collect()
    }

    /// Whether `found` has some that a fetch which came at `since` had better ask for anew: their ask began before it.
    fn stale(&self, device: &DeviceId, arrival: u64, here: &HashSet<u64>, since: Instant) -> bool {
        self.devices.get(device).is_some_and(|o| {
            o.arrival == arrival
                && o.asked.is_none_or(|asked| asked < since)
                && o.at.is_some_and(|at| at.elapsed() < OTHERS_KEEP)
                && o.items.keys().any(|id| !here.contains(id))
        })
    }

    /// Whether this node's oldest is the one it handed out at the device's last fetch: not acknowledged, and it would
    /// keep back what the others hold, fetch after fetch.
    fn again(&self, device: &DeviceId, oldest: Option<u64>) -> bool {
        oldest.is_some() && self.devices.get(device).is_some_and(|o| o.oldest == oldest)
    }

    /// Whether the last ask, at most `CLEAN_KEEP` ago, found nothing at any member, every one answering: then this
    /// node's own envelopes are all of them (as `split=2` would add only that ask's answer).
    fn clean(&self, device: &DeviceId, arrival: u64) -> bool {
        self.devices
            .get(device)
            .filter(|o| o.arrival == arrival)
            .and_then(|o| o.clean)
            .is_some_and(|at| at.elapsed() < CLEAN_KEEP)
    }

    /// Envelopes acknowledged here: not handed out again from what is kept, nor from the ask under way.
    fn acked(&mut self, device: &DeviceId, ids: &[u64]) {
        let Some(found) = self.devices.get_mut(device) else { return };
        let now = Instant::now();
        found.acked.retain(|_, at| at.elapsed() < ASK_MOST);
        for id in ids {
            if let Some((e, _)) = found.items.remove(id) {
                self.bytes -= kept(&e);
            }
            if found.asking {
                found.acked.insert(*id, now);
            }
        }
    }
}
pub(crate) const READ_POINT_EVERY: Duration = Duration::from_secs(1);

/// How long a `split=1` fetch's part is remembered for the `split=2` that follows it at once.
const HANDED_FOR: Duration = Duration::from_secs(60);

/// The most deliveries a writer takes at once.
const BATCH: usize = 512;

/// The most deliveries waiting for the writer (each up to 64 KiB): beyond, `503` rather than the memory growing.
pub(crate) const QUEUED: usize = 2048;
/// The most bytes waiting for the writer (a delivery of copies per device up to 257 KiB): beyond, `503` too.
pub(crate) const QUEUED_BYTES: usize = 128 << 20;

/// What may come with a key of before (spec 3.3), for each such key by itself, so that none takes the room of another:
/// so many a day to an account, on each node, and none larger. With all of them together more than with one, so that one
/// used up leaves room for the others. What waits is not limited beside that: an answer that depends on it would tell who
/// shows such a key when the device fetched.
pub(crate) const EARLIER_A_DAY: u64 = 32;
pub(crate) const EARLIER_OF_ALL_A_DAY: u64 = 128;
/// So many a day of those not taken (the sender's list of the devices is old) are not counted, for each such key.
pub(crate) const EARLIER_BACK_A_DAY: u64 = 32;
pub(crate) const EARLIER_BYTES: usize = 4096;

/// The day's room of an account for what comes with one of its keys of before.
struct Words {
    all: String,
    of: String,
}

impl Words {
    fn key(&self) -> String {
        format!("{}:{}", self.all, self.of)
    }

    /// Takes one, or the ms until there is one.
    fn take(&self, limiter: &crate::Limiter) -> Result<(), u64> {
        let day = 24 * crate::request::HOUR;
        limiter.take_shaped(self.key(), 1, EARLIER_A_DAY, EARLIER_A_DAY, day)?;
        limiter
            .take_shaped(self.all.clone(), 1, EARLIER_OF_ALL_A_DAY, EARLIER_OF_ALL_A_DAY, day)
            .inspect_err(|_| limiter.give_back(&self.key(), EARLIER_A_DAY))
    }

    /// It was not taken: not counted, so many times a day. The answer names the devices, so more than that count.
    fn give_back(&self, limiter: &crate::Limiter) {
        let back = format!("{}:back", self.key());
        if limiter.take_shaped(back, 1, EARLIER_BACK_A_DAY, EARLIER_BACK_A_DAY, 24 * crate::request::HOUR).is_ok() {
            limiter.give_back(&self.key(), EARLIER_A_DAY);
            limiter.give_back(&self.all, EARLIER_OF_ALL_A_DAY);
        }
    }
}

/// A delivery on its way to the writer.
pub(crate) struct Delivery {
    pub user: UserId,
    pub devices_hash: [u8; 32],
    /// The sending device, writing to its own user (`Incoming::from`).
    pub from: Option<DeviceId>,
    /// One envelope per device by number (`api::Copies`).
    pub copies: Vec<(u8, Vec<u8>)>,
    /// Its bytes in `Hub::queued_bytes`, given back once stored.
    pub size: usize,
    /// Envelopes its devices may hold (`max_pending_per_device` of its recipient's app).
    pub most: u32,
    pub urgent: bool,
    /// Its receiver is shown it, for certain (`Incoming::shown`).
    pub shown: Option<u64>,
    /// Of a message to several accounts: its body, there while this is on its way, and the first build that reads it for
    /// each device by number (`Incoming::shared`).
    pub shared: Option<SharedBody>,
    /// Never a push: it showed a key of before (spec 3.3).
    pub quiet: bool,
    /// From the operator's bots (the server's own services, or a bot account's request): `bot-yo`, not `yo-in`.
    pub from_bot: bool,
    /// A request (signed, 3.3): its pushes are paced by the requests' window, a contact's by the contacts'.
    pub request: Option<limiter::RequestReservation>,
    /// The outcome, or the status of a batch that failed as a whole (`503` for the mesh's "later").
    pub stored: tokio::sync::oneshot::Sender<Result<Delivered, Refusal>>,
    /// Where its pushes are sent from.
    pub runtime: tokio::runtime::Handle,
}

/// A device's pushes (spec 4.2): when it was pushed last, and the one held for the end of its window: the device to
/// push (its latest token), whether any delivery it stands for was urgent, and when it is due.
pub(crate) struct Pushed {
    at: Instant,
    held: Option<(db::Wake, bool, Instant)>,
    /// The number of its last push, and of its last urgent one (0: none).
    last: u64,
    last_urgent: u64,
    /// The one APNs refused for now that waits to go again, at most one.
    again: Option<Again>,
}

/// A refused push that waits; dropped, it goes no more and its place (`Hub::pushes_again`) is free.
pub(crate) struct Again {
    urgent: bool,
    _place: tokio::sync::OwnedSemaphorePermit,
    _end: tokio::sync::oneshot::Sender<()>,
}

impl Pushed {
    pub(crate) fn new(at: Instant) -> Pushed {
        Pushed { at, held: None, last: 0, last_urgent: 0, again: None }
    }

    /// Numbers a push that goes now. One that waits to go again is not needed beside it, unless it is urgent and this
    /// one is not: that one shows nothing.
    pub(crate) fn next(&mut self, urgent: bool) -> u64 {
        // Of all devices' pushes together: one forgotten meanwhile (`forget_pushes`) does not begin again below one
        // still under way.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        self.last = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if urgent {
            self.last_urgent = self.last;
        }
        if self.again.as_ref().is_some_and(|again| urgent || !again.urgent) {
            self.again = None;
        }
        self.last
    }

    /// Whether one that says as much went after push `n`.
    pub(crate) fn went_after(&self, n: u64, urgent: bool) -> bool {
        (if urgent { self.last_urgent } else { self.last }) > n
    }
}

pub(crate) type Pushes = HashMap<DeviceId, Pushed>;

/// A stored Yo for a device without a push token in this node's copy: one set at another node a moment before may not
/// be here yet (`Hub::push_late`).
pub(crate) struct Late {
    wake: db::Wake,
    urgent: bool,
    request: bool,
    /// When it was stored, and the device's last push then (`Pushed::last`).
    at: Instant,
    pushed: u64,
}

impl Late {
    /// The newer of two that wait together: one push says "there is mail" for both.
    fn with(mut self, before: &Late) -> Late {
        self.urgent |= before.urgent;
        self.request &= before.request;
        self
    }
}

/// The devices with a look for their token under way, and what came for them since it began.
pub(crate) type LateTokens = HashMap<DeviceId, Option<Late>>;

/// How long a device has to fetch a Yo before its token is looked for (one waiting in a long poll does at once), and the
/// pause before the next look for the same device: most without a token have none (the CLI, bots).
const LATE_AFTER: Duration = Duration::from_millis(250);
const LATE_PAUSE: Duration = Duration::from_secs(2);
/// When no leader gave a read point for that look (an election, a node overloaded): asked again after each of these, then
/// given up. Not while more than `LATE_MOST` devices are looked for.
const LATE_AGAIN: [Duration; 3] = [Duration::from_secs(1), Duration::from_secs(5), Duration::from_secs(20)];
const LATE_MOST: usize = 1024;

/// Store queued deliveries in FIFO batches, then wake the devices and answer each.
pub(crate) fn writer(
    db: Arc<Db>,
    queue: std::sync::mpsc::Receiver<Delivery>,
    hub: Weak<Hub>,
    queued: Arc<std::sync::atomic::AtomicUsize>,
) {
    while let Ok(first) = queue.recv() {
        let mut rest = vec![first];
        rest.extend(queue.try_iter().take(BATCH - 1));
        // In order, each run of deliveries with one inbox limit (one app's, mostly the whole batch) written together.
        while !rest.is_empty() {
            let most = rest[0].most;
            let n = rest.iter().take_while(|d| d.most == most).count();
            let batch: Vec<Delivery> = rest.drain(..n).collect();
            write(&db, batch, most, &hub, &queued);
        }
    }
}

/// How the devices of a delivery are told of it (`Delivery`).
#[derive(Clone, Copy)]
struct Told {
    urgent: bool,
    quiet: bool,
    request: bool,
}

/// Beside the deliveries, which wait for none of it.
async fn note_left_out(db: Arc<Db>) {
    if let Err(error) = db.note_left_out().await {
        eprintln!("oy: noting devices messages are missing at: {error}");
    }
}

/// One run of deliveries with one inbox limit: stored together, then each answered and its devices woken.
fn write(db: &Arc<Db>, batch: Vec<Delivery>, most: u32, hub: &Weak<Hub>, queued: &Arc<std::sync::atomic::AtomicUsize>) {
    {
        // Given back once written: what is being written still counts.
        let bytes: usize = batch.iter().map(|d| d.size).sum();
        let items: Vec<Incoming<'_>> = batch
            .iter()
            .map(|d| Incoming {
                user: d.user,
                devices_hash: d.devices_hash,
                from: d.from,
                copies: d.copies.iter().map(|(n, e)| (*n, e.as_slice())).collect(),
                shown: d.shown,
                shared: d.shared.as_ref().map(|(body, least)| db::SharedWith { body, least }),
            })
            .collect();
        let hub = hub.upgrade();
        let now = hub.as_ref().map_or_else(now_ms, |hub| hub.clock_ms());
        let delivered = batch[0].runtime.block_on(db.deliver(&items, now, most));
        drop(items);
        queued.fetch_sub(bytes, std::sync::atomic::Ordering::Relaxed);
        if db.to_note_left_out() {
            batch[0].runtime.spawn(note_left_out(db.clone()));
        }
        match delivered {
            Ok(outcomes) => {
                for (delivery, mut outcome) in batch.into_iter().zip(outcomes) {
                    let request = delivery.request.is_some();
                    if let Some(reservation) = delivery.request {
                        if matches!(outcome, Delivered::Stored(_)) {
                            reservation.stored();
                        }
                    }
                    // Here, not in the request: one cut off after its envelope was stored still wakes and pushes.
                    if let (Delivered::Stored(devices), Some(hub)) = (&mut outcome, &hub) {
                        let (asleep, awake): (Vec<_>, Vec<_>) =
                            std::mem::take(devices).into_iter().partition(|wake| wake.asleep.is_some());
                        *devices = awake;
                        if !asleep.is_empty() {
                            let told = Told { urgent: delivery.urgent, quiet: delivery.quiet, request };
                            let (shown, shared) = (delivery.shown.is_some(), delivery.shared.is_some());
                            hub.settle(delivery.user, asleep, now, (shown, shared), told, &delivery.runtime);
                        }
                        // Counted here too: a bot's inbox apart (every device a bot's), nothing of whose.
                        let bot = !devices.is_empty() && devices.iter().all(|w| w.bot);
                        hub.count(
                            match (delivery.from_bot, bot) {
                                (true, _) => crate::Event::BotYo,
                                (false, true) => crate::Event::YoInBot,
                                (false, false) => crate::Event::YoIn,
                            },
                            1,
                        );
                        let devices = std::mem::take(devices);
                        let told = Told { urgent: delivery.urgent, quiet: delivery.quiet, request };
                        hub.tell(devices, told, &delivery.runtime);
                    }
                    let _ = delivery.stored.send(Ok(outcome));
                }
            }
            Err(error) => {
                // As any request's database error answers (`Refusal::from`, which logs it): the mesh's "later" is
                // `503`, not `500`.
                let Refusal(status, reason) = Refusal::from(error);
                for delivery in batch {
                    drop(delivery.request);
                    let _ = delivery.stored.send(Err(Refusal(status, reason.clone())));
                }
            }
        }
    }
}

/// A long poll waiting for mail (`Hub::waiter`).
pub(crate) struct Waiter<'a> {
    hub: &'a Hub,
    device: DeviceId,
    pub notify: Arc<Poll>,
}

/// What wakes a device's long polls, and what the device reads: what it is not handed does not wake it.
#[derive(Default)]
pub(crate) struct Poll {
    notify: Notify,
    reads: std::sync::Mutex<Reads>,
}

impl std::ops::Deref for Poll {
    type Target = Notify;

    fn deref(&self) -> &Notify {
        &self.notify
    }
}

impl Poll {
    pub(crate) fn reads(&self) -> Reads {
        *self.reads.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        let mut waiting = self.hub.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        // Two references: the map's and ours. Nobody else waits.
        if Arc::strong_count(&self.notify) == 2 {
            waiting.remove(&self.device);
        }
    }
}

impl Hub {
    pub(crate) fn delivery_queue(&self, user: &UserId) -> &std::sync::mpsc::SyncSender<Delivery> {
        &self.deliveries[usize::from(user[0]) % self.deliveries.len()]
    }

    /// A place for one more inbox request of a device, if it has fewer than `INBOX_AT_ONCE` under way.
    pub(crate) fn fetching(&self, device: DeviceId) -> Option<Place> {
        limiter::take_place(&self.fetching, device, INBOX_AT_ONCE, None)
    }

    /// Notes what a `split=1` fetch handed out to `device` (`handed`).
    fn hand(&self, device: DeviceId, ids: HashSet<u64>) {
        let now = Instant::now();
        let mut handed = self.handed.lock().unwrap_or_else(PoisonError::into_inner);
        if handed.len() >= 4096 {
            handed.retain(|_, (at, _)| now.duration_since(*at) < HANDED_FOR);
        }
        handed.insert(device, (now, ids));
    }

    /// What the device's `split=1` fetch handed out, if within `HANDED_FOR`: its `split=2` leaves those out. A
    /// `split=2` at another node (the device's route changed in between) knows none, and hands out all.
    fn handed(&self, device: &DeviceId) -> HashSet<u64> {
        let mut handed = self.handed.lock().unwrap_or_else(PoisonError::into_inner);
        match handed.remove(device) {
            Some((at, ids)) if at.elapsed() < HANDED_FOR => ids,
            _ => HashSet::new(),
        }
    }

    /// A long poll's wait for mail to `device`; the entry goes with its last waiter, also when cut off.
    pub(crate) fn waiter(&self, device: DeviceId, reads: Reads) -> Waiter<'_> {
        let notify = self.waiting.lock().unwrap_or_else(PoisonError::into_inner).entry(device).or_default().clone();
        *notify.reads.lock().unwrap_or_else(PoisonError::into_inner) = reads;
        Waiter { hub: self, device, notify }
    }

    /// Something came for a device: its fetch that waits answers.
    fn end_poll(&self, device: &DeviceId) {
        if let Some(notify) = self.waiting.lock().unwrap_or_else(PoisonError::into_inner).get(device) {
            notify.notify_waiters();
        }
    }

    fn tell(self: &Arc<Self>, devices: Vec<db::Wake>, told: Told, runtime: &tokio::runtime::Handle) {
        match told.quiet {
            // Only a fetch that waits is told, no push now or later.
            true => devices.iter().for_each(|wake| self.end_poll(&wake.device_id)),
            false => self.woken(devices, told.urgent, told.request, runtime),
        }
    }

    /// The copies of devices dormant as this hub knows it, beside the delivery, which is answered already
    /// (`Db::settle_asleep`). Those of devices that woke at another hub are told at once; the others' are taken back a
    /// little later (`KEPT_FOR_WAKING`): a device may be waking just now, its fetch on the way to the mesh, and would miss
    /// what came in that moment. Too many of them at once: kept, their devices told as any.
    fn settle(
        self: &Arc<Self>,
        user: UserId,
        asleep: Vec<db::Wake>,
        at: u64,
        (shown, shared): (bool, bool),
        told: Told,
        runtime: &tokio::runtime::Handle,
    ) {
        let Ok(place) = self.settling.clone().try_acquire_owned() else { return self.tell(asleep, told, runtime) };
        let (db, hub, here) = (self.db.clone(), Arc::downgrade(self), runtime.clone());
        runtime.spawn(async move {
            let (asleep, woke) = db.woken_since(&user, asleep, at).await;
            drop(place);
            if let Some(hub) = hub.upgrade().filter(|_| !woke.is_empty()) {
                hub.tell(woke, told, &here);
            }
            if asleep.is_empty() {
                return;
            }
            tokio::time::sleep(crate::KEPT_FOR_WAKING).await;
            let settled = {
                let settling = hub.upgrade().map(|hub| hub.settling.clone());
                match settling.and_then(|settling| settling.try_acquire_owned().ok()) {
                    Some(_place) => db.settle_asleep(&user, asleep, at, shown, shared).await,
                    None => Ok(asleep),
                }
            };
            match (settled, hub.upgrade()) {
                (Ok(woke), Some(hub)) => hub.tell(woke, told, &here),
                (Err(error), _) => eprintln!("oy: a dormant device's copy: {error}"),
                _ => {}
            }
        });
    }

    /// What follows a stored delivery: its devices' long polls answer, and each is pushed (spec 4.2), paced.
    fn woken(self: &Arc<Self>, devices: Vec<db::Wake>, urgent: bool, request: bool, runtime: &tokio::runtime::Handle) {
        for wake in devices {
            self.end_poll(&wake.device_id);
            if !wake.push_token.is_empty() {
                self.push_stored(wake, urgent, request, runtime);
            } else if self.config.push_enabled && self.db.may_lag() {
                self.push_late(wake, urgent, request, runtime);
            }
        }
    }

    /// The push for a stored Yo, paced and counted.
    fn push_stored(self: &Arc<Self>, wake: db::Wake, urgent: bool, request: bool, runtime: &tokio::runtime::Handle) {
        let window = self.push_window(&wake.app, request, wake.waiting);
        let backlog = self.apps().get(&wake.app).is_some_and(|app| wake.waiting > app.config.limits.push_backlog);
        if self.push_paced(wake, urgent, window, runtime) {
            self.count(if backlog { crate::Event::PushPaced } else { crate::Event::PushFolded }, 1);
        }
    }

    /// A Yo for a device without a token here: after a read barrier the token set at another node before the Yo came is
    /// in this copy, and its push goes then, unless the device has the Yo already or was pushed since. Beside the
    /// delivery, which waits for none of it. One look at a time per device: what comes meanwhile gets one more after it
    /// (one push says "there is mail" for all). No barrier to be had (no leader answers, the node cut off): this copy may
    /// have the token by now, else it is looked for a few times more (`LATE_AGAIN`), while the Yo waits.
    fn push_late(self: &Arc<Self>, wake: db::Wake, urgent: bool, request: bool, runtime: &tokio::runtime::Handle) {
        let device = wake.device_id;
        let pushed = self.pushes.lock().unwrap_or_else(PoisonError::into_inner).get(&device).map_or(0, |p| p.last);
        let late = Late { wake, urgent, request, at: Instant::now(), pushed };
        {
            let mut looks = self.late_tokens.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(next) = looks.get_mut(&device) {
                // One look for those waiting together, by the newest of them.
                *next = Some(match next.take() {
                    Some(before) => late.with(&before),
                    None => late,
                });
                return;
            }
            looks.insert(device, None);
        }
        let (hub, here) = (self.clone(), runtime.clone());
        runtime.spawn(async move {
            let mut late = late;
            loop {
                tokio::time::sleep(LATE_AFTER).await;
                for wait in LATE_AGAIN.iter().map(Some).chain([None]) {
                    let done = hub.look_late(&late, &here).await;
                    let few = hub.late_tokens.lock().unwrap_or_else(PoisonError::into_inner).len() <= LATE_MOST;
                    let Some(wait) = wait.filter(|_| !done && few) else { break };
                    tokio::time::sleep(*wait).await;
                    let mut looks = hub.late_tokens.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(newer) = looks.get_mut(&device).and_then(Option::take) {
                        late = newer.with(&late);
                    }
                }
                tokio::time::sleep(LATE_PAUSE).await;
                let mut looks = hub.late_tokens.lock().unwrap_or_else(PoisonError::into_inner);
                match looks.get_mut(&device).and_then(Option::take) {
                    Some(next) => late = next,
                    None => {
                        looks.remove(&device);
                        return;
                    }
                }
            }
        });
    }

    /// Whether that settles it: pushed, or nothing to push for. Else no leader answered and this copy has no token.
    async fn look_late(self: &Arc<Self>, late: &Late, runtime: &tokio::runtime::Handle) -> bool {
        db::note_late_look();
        let device = late.wake.device_id;
        let waits = self.blocking(move |hub| hub.db.still_waits(&device)).await;
        if !matches!(waits, Ok(Ok(true))) {
            return true;
        }
        if db::late_look_fails() {
            return false;
        }
        // `fresh_within`: a barrier asked for after the Yo was stored, this look's own or another's.
        let fresh = self.db.fresh_within(late.at.elapsed()).await.is_ok();
        let found = self
            .blocking(move |hub| Ok::<_, rusqlite::Error>((hub.db.push_token(&device)?, hub.db.still_waits(&device)?)));
        let (platform, token) = match found.await {
            Ok(Ok((Some(token), true))) => token,
            Ok(Ok((None, true))) => return fresh,
            _ => return true,
        };
        let went = {
            let pushes = self.pushes.lock().unwrap_or_else(PoisonError::into_inner);
            pushes.get(&device).is_some_and(|p| p.went_after(late.pushed, late.urgent))
        };
        if !went {
            let wake = db::Wake { push_platform: platform, push_token: token, ..late.wake.clone() };
            self.push_stored(wake, late.urgent, late.request, runtime);
        }
        true
    }

    /// The device's token if it is another than `refused`, which its push service just did: replaced at another node a
    /// moment before, the push went to the old one and nobody heard it. None once the device has its Yos.
    async fn replaced_token(self: &Arc<Self>, device: DeviceId, refused: &[u8]) -> Option<(u8, Vec<u8>)> {
        if !self.db.may_lag() || self.db.fresh().await.is_err() {
            return None;
        }
        let found = self
            .blocking(move |hub| Ok::<_, rusqlite::Error>((hub.db.push_token(&device)?, hub.db.still_waits(&device)?)));
        match found.await {
            Ok(Ok((Some(current), true))) if current.1 != refused => Some(current),
            _ => None,
        }
    }

    /// The window between a device's pushes, by its app's limits: a contact's or a request's; past `push_backlog`
    /// waiting envelopes the device is evidently offline or flooded, and it gets one push per
    /// `push_backlog_interval_s` instead.
    pub(crate) fn push_window(&self, app: &str, request: bool, waiting: u32) -> Duration {
        let apps = self.apps();
        let Some(app) = apps.get(app) else { return Duration::ZERO };
        let limits = &app.config.limits;
        if waiting > limits.push_backlog {
            return Duration::from_secs(limits.push_backlog_interval_s);
        }
        Duration::from_millis(if request { limits.push_window_request_ms } else { limits.push_window_contact_ms })
    }

    /// One push per device per `window` at most (spec 4.2): a quiet device's goes at once; what comes within the
    /// window after it goes as one push at its end. The push says only "there is mail": the device fetches all.
    pub(crate) fn push_paced(
        self: &Arc<Self>,
        wake: db::Wake,
        urgent: bool,
        window: Duration,
        runtime: &tokio::runtime::Handle,
    ) -> bool {
        let now = Instant::now();
        let device = wake.device_id;
        let mut folded = false;
        let mut pushes = self.pushes.lock().unwrap_or_else(PoisonError::into_inner);
        let due = match pushes.get_mut(&device) {
            Some(pushed) => {
                let due = pushed.at + window;
                match &mut pushed.held {
                    // Joins the push held; due sooner if its own window ends sooner (a contact's after a request's).
                    Some((held, was_urgent, held_due)) => {
                        *held = wake;
                        *was_urgent |= urgent;
                        if due >= *held_due {
                            return true;
                        }
                        *held_due = due.max(now);
                        folded = true;
                        Some(*held_due)
                    }
                    None if now < due => {
                        pushed.held = Some((wake, urgent, due));
                        Some(due)
                    }
                    None => {
                        pushed.at = now;
                        let n = pushed.next(urgent);
                        drop(pushes);
                        runtime.spawn(self.clone().send_push(wake, urgent, n));
                        return false;
                    }
                }
            }
            None => {
                let n = pushes.entry(device).or_insert(Pushed::new(now)).next(urgent);
                drop(pushes);
                runtime.spawn(self.clone().send_push(wake, urgent, n));
                return false;
            }
        };
        drop(pushes);
        let (hub, due) = (self.clone(), due.unwrap_or(now));
        runtime.spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;
            let held = {
                let mut pushes = hub.pushes.lock().unwrap_or_else(PoisonError::into_inner);
                pushes.get_mut(&device).and_then(|pushed| match &pushed.held {
                    // Only the timer of the push held now: one made due sooner has sent it already.
                    Some((_, _, held_due)) if *held_due == due => {
                        pushed.at = Instant::now();
                        pushed.held.take().map(|(wake, urgent, _)| (wake, urgent, pushed.next(urgent)))
                    }
                    _ => None,
                })
            };
            if let Some((wake, urgent, n)) = held {
                hub.send_push(wake, urgent, n).await;
            }
        });
        folded
    }

    /// Devices pushed longer ago than the longest window (`push_window`) with nothing held or to go again: a push to them
    /// goes at once anyway. One forgotten sooner would lose a backlog device's pacing.
    pub(crate) fn forget_pushes(&self, now: Instant) {
        let longest = self
            .apps()
            .iter()
            .map(|app| {
                let limits = &app.config.limits;
                Duration::from_secs(limits.push_backlog_interval_s)
                    .max(Duration::from_millis(limits.push_window_request_ms.max(limits.push_window_contact_ms)))
            })
            .max()
            .unwrap_or_default()
            .max(Duration::from_secs(60));
        self.pushes.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, pushed| {
            pushed.held.is_some() || pushed.again.is_some() || now.saturating_duration_since(pushed.at) < longest
        });
    }

    #[cfg(test)]
    pub(crate) async fn push(self: Arc<Self>, wake: db::Wake, urgent: bool) {
        let n = {
            let mut pushes = self.pushes.lock().unwrap();
            pushes.entry(wake.device_id).or_insert(Pushed::new(Instant::now())).next(urgent)
        };
        self.send_push(wake, urgent, n).await;
    }

    /// `send_push`, from within it (its type boxed).
    fn send_to_new_token(self: Arc<Self>, wake: db::Wake, urgent: bool, n: u64) -> push::Fut<()> {
        Box::pin(self.send_push(wake, urgent, n))
    }

    /// Sends the device's push `n` (`Pushed::next`), again if APNs refuses it as too many.
    async fn send_push(self: Arc<Self>, wake: db::Wake, urgent: bool, n: u64) {
        if !self.config.push_enabled {
            return;
        }
        let (device, started) = (wake.device_id, Instant::now());
        let (id, mut again) = (push::push_id(), push::AGAIN_AFTER.iter());
        let outcome = loop {
            // By its app's credentials and text; an app gone since (a reload) gets none.
            let Some(app) = self.apps().get(&wake.app).cloned() else { return };
            let outcome = app.pusher.wake(wake.push_platform, &wake.push_token, urgent, &id).await;
            let refused = matches!(&outcome, push::Outcome::Failed(f) if f.service == "APNs" && f.status == 429);
            let Some(after) = again.next().filter(|_| refused) else { break outcome };
            // Not taken, for now: the same push later, unless one that says as much went or waits.
            let mut ended = {
                let mut pushes = self.pushes.lock().unwrap_or_else(PoisonError::into_inner);
                let pushed = pushes.entry(device).or_insert(Pushed::new(started));
                if pushed.went_after(n, urgent) || pushed.again.as_ref().is_some_and(|a| a.urgent && !urgent) {
                    return;
                }
                pushed.again = None;
                let Ok(_place) = self.pushes_again.clone().try_acquire_owned() else { break outcome };
                let (_end, ended) = tokio::sync::oneshot::channel();
                pushed.again = Some(Again { urgent, _place, _end });
                ended
            };
            if let push::Outcome::Failed(failure) = &outcome {
                eprintln!("oy: push: {}: again in {} s", failure.detail, after.as_secs());
            }
            tokio::select! {
                _ = tokio::time::sleep(*after) => {}
                _ = &mut ended => return,
            }
            // It waits no more: one refused from now on waits itself.
            {
                let mut pushes = self.pushes.lock().unwrap_or_else(PoisonError::into_inner);
                if !matches!(ended.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)) {
                    return;
                }
                if let Some(pushed) = pushes.get_mut(&device) {
                    pushed.again = None;
                }
            }
            // Not once the device has its Yos, nor beside one that went meanwhile.
            let waits = self.blocking(move |hub| hub.db.still_waits(&device)).await;
            let pushes = self.pushes.lock().unwrap_or_else(PoisonError::into_inner);
            let went = pushes.get(&device).is_some_and(|pushed| pushed.went_after(n, urgent));
            drop(pushes);
            if matches!(waits, Ok(Ok(false))) || went {
                return;
            }
        };
        match outcome {
            push::Outcome::TokenInvalid | push::Outcome::TokenRejected(_) => {
                // The service says the app was deleted (410 Unregistered, UNREGISTERED, UnifiedPush 404/410): beside a
                // device in use this one is dormant at once (db/dormant.rs); a malformed token only goes.
                let deleted = matches!(&outcome, push::Outcome::TokenRejected(f) if push::app_deleted(f));
                if let Err(error) =
                    self.db.clear_push(&wake.device_id, &wake.push_token, deleted, crate::now_ms()).await
                {
                    eprintln!("oy: clear push: {error}");
                }
                // Counted, and each service and reason in the diagnostics as expected (a count, not an open
                // problem): an app that uninstalled is normal, a wave of them is not.
                self.count(crate::Event::PushTokenRejected, 1);
                let (service, reason, detail) = match outcome {
                    push::Outcome::TokenRejected(failure) => (failure.service, failure.reason, failure.detail),
                    _ => (push::service_name(wake.push_platform), "invalid".to_owned(), "token malformed".to_owned()),
                };
                eprintln!("oy: push token rejected, forgotten: {detail}");
                self.push_diagnostic(serde_json::json!({
                    "domain": "push", "code": format!("token {reason}"), "place": service, "app": "hub",
                    "details": detail, "severity": "expected",
                }))
                .await;
                // Another token by now: the same push to that one, unless one went meanwhile.
                if let Some((push_platform, push_token)) = self.replaced_token(device, &wake.push_token).await {
                    let n = {
                        let mut pushes = self.pushes.lock().unwrap_or_else(PoisonError::into_inner);
                        let pushed = pushes.entry(device).or_insert(Pushed::new(started));
                        if pushed.went_after(n, urgent) {
                            return;
                        }
                        pushed.next(urgent)
                    };
                    let again = db::Wake { push_platform, push_token, ..wake };
                    self.clone().send_to_new_token(again, urgent, n).await;
                }
            }
            push::Outcome::Failed(failure) => {
                eprintln!("oy: push: {}", failure.detail);
                self.count(crate::Event::PushFail, 1);
                // An error as the apps report theirs (domain "push", the reason as its code, the service as its
                // place, app "hub"): grouped by those, nothing of the device; the operator's Errors.
                self.push_diagnostic(serde_json::json!({
                    "domain": "push", "code": failure.reason, "place": failure.service, "app": "hub",
                    "details": failure.detail,
                }))
                .await;
            }
            push::Outcome::Sent => self.count(crate::Event::PushOk, 1),
            push::Outcome::Skipped => {}
        }
    }

    /// A push's diagnostic of the hub's own (an error, grouped by its domain, code and place), when diagnostics are on.
    async fn push_diagnostic(self: &Arc<Self>, payload: serde_json::Value) {
        if !self.config.diag_enabled {
            return;
        }
        let now = self.clock_ms();
        let noted = self.blocking(move |hub| hub.db.diagnostic("error", &payload, None, now));
        if let Ok(Err(error)) = noted.await {
            eprintln!("oy: push diagnostic: {error}");
        }
    }
}

fn inbox_items(rows: Vec<(u64, Vec<u8>, u64)>) -> Vec<api::InboxItem> {
    rows.into_iter()
        .map(|(id, envelope, received_ms)| api::InboxItem { id, received_ms, envelope: envelope.into() })
        .collect()
}

/// `GET /v1/inbox?wait=s`: the device's envelopes, oldest first, waiting up to `wait` seconds for one.
///
/// Fetched at the node the device reaches (spec 4.2): what this node holds itself at once, then what its home adds.
/// A device's envelopes get a copy where it last fetched (`Store::inbox_node`), so this node's part is all of them
/// but for one taken elsewhere a moment ago or before the device fetched here; its home holds every one. At its home
/// one answer. Elsewhere a short fetch with `split=1` is answered `206` with this node's part at once, `split=2` with
/// what the home adds; without it, with both. A long poll answers with this node's part; with none, it asks the home
/// once, then waits: an envelope for the device comes here and wakes it, or is asked for (`Hub::ask_for_waiting`).
impl Hub {
    /// What this node holds, with the bodies it lacks from the others; and whether that is all of it. One found nowhere
    /// stays where it is: not handed out, not counted, asked for again with a later fetch.
    async fn with_bodies(&self, (mut items, lacking): Held) -> rusqlite::Result<(Envelopes, bool)> {
        let Some(store) = self.db.murm.as_ref().filter(|_| !lacking.is_empty()) else { return Ok((items, true)) };
        let (found, whole) = store.with_bodies(lacking).await?;
        items.extend(found);
        items.sort_by_key(|(id, _, _)| *id);
        items.truncate(MAX_INBOX_FETCH);
        Ok((items, whole))
    }

    fn others(&self) -> std::sync::MutexGuard<'_, OthersCache> {
        self.others.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks every other member for `device`'s envelopes, in the background (one ask at a time per device): what they
    /// hold is ready for the next fetch here, and wakes a long poll waiting for it. One that does not answer is left
    /// out (`Store::fetch_elsewhere`) and asked again with the next fetch. `here`: the envelopes this node holds. Not
    /// for a fetch the device came here anew after (`arrival`): that later one asks.
    fn ask_others(self: &Arc<Self>, device: DeviceId, arrival: u64, reads: Reads, here: HashSet<u64>) {
        if self.db.holds_all() {
            return;
        }
        {
            let mut others = self.others();
            if self.db.arrival(&device) != arrival {
                return;
            }
            let begins = others.ask(device, arrival, reads);
            if let Some(entry) = others.devices.get_mut(&device) {
                entry.oldest = here.iter().min().copied();
            }
            if !begins {
                return;
            }
        }
        let hub = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let found = hub.db.fetch_elsewhere(&device, reads, MAX_INBOX_FETCH, &HashSet::new()).await;
            let found =
                found.inspect_err(|error| eprintln!("oy: asking the others for a device's envelopes: {error}")).ok();
            if hub.others().answered(device, arrival, started, &here, found) {
                if let Some(notify) = hub.waiting.lock().unwrap_or_else(PoisonError::into_inner).get(&device) {
                    notify.notify_waiters();
                }
            }
        });
    }

    /// While serving in a mesh: a device whose requests reach one node and another may wait here while its Yos go
    /// there (`Store::note_inbox` writes seldom), and nothing would wake it before its poll ends. So every half second
    /// or so the others are asked for all such devices at once: one question to each, whatever the number of devices,
    /// never another before the last is answered or given up, none if there is no such device, and none for a while to
    /// a node that did not answer in time. The oldest envelope found is kept as an ask of the device's own is
    /// (`ask_others`) and wakes its poll; the rest comes with its next fetch.
    pub(crate) async fn ask_for_waiting(self: Arc<Self>) {
        let Some(store) = &self.db.murm else { return };
        let mut after: Option<DeviceId> = None;
        let mut own: Option<rusqlite::Connection> = None;
        let mut resting: HashMap<String, Instant> = HashMap::new();
        loop {
            tokio::time::sleep(Duration::from_millis(rand::random_range(ASK_FOR_WAITING_MS))).await;
            if self.halted() || store.handle.leaving() {
                continue;
            }
            let waiting = self.waiting_after(&mut after);
            if waiting.is_empty() {
                continue;
            }
            // On a connection of its own: the hub's shared one is the requests'.
            let conn = own.take();
            let looked = self.blocking(move |hub| -> rusqlite::Result<_> {
                let Some(store) = &hub.db.murm else { return Ok(None) };
                let conn = conn.map_or_else(|| store.read(), Ok)?;
                Ok(Some((store.away(&waiting, &conn)?, conn)))
            });
            let away = match looked.await {
                Ok(Ok(Some((away, conn)))) => {
                    own = Some(conn);
                    away
                }
                Ok(Err(error)) => {
                    eprintln!("oy: which waiting devices' Yos go elsewhere: {error}");
                    continue;
                }
                _ => continue,
            };
            let started = Instant::now();
            resting.retain(|_, until| *until > started);
            let mut nodes = store.others();
            let all = nodes.len();
            nodes.retain(|node| !resting.contains_key(node));
            if away.is_empty() || nodes.is_empty() {
                continue;
            }
            // Asked as by the device itself: one with an ask under way is left out, and an acknowledgement meanwhile counts.
            let mut open = self.to_ask(away, &mut after);
            if open.is_empty() {
                continue;
            }
            let devices: Vec<(DeviceId, Reads)> = {
                let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
                open.keys()
                    .map(|device| (*device, waiting.get(device).map_or(shared::NONE, |poll| poll.reads())))
                    .collect()
            };
            let asks = nodes.into_iter().map(|node| {
                let devices = &devices;
                async move {
                    let held = store.held_at(&node, devices).await;
                    (node, held)
                }
            });
            let (mut answers, mut whole) = (asks.collect::<futures_util::stream::FuturesUnordered<_>>(), 0);
            while let Some((node, held)) = futures_util::StreamExt::next(&mut answers).await {
                let Some((mut held, all_of_it)) = held else {
                    resting.insert(node, Instant::now() + ASK_REST);
                    continue;
                };
                // Its copy of one deleted here meanwhile (it was down) wakes nobody; another may lie behind it.
                let gone = self.db.deleted_here(held.iter().map(|(_, (id, _, _))| *id)).unwrap_or_default();
                held.retain(|(_, (id, _, _))| !gone.contains(id));
                whole += usize::from(all_of_it && gone.is_empty());
                if !gone.is_empty() {
                    store.delete_again("message", gone);
                }
                // The first to have one wakes the device: not held up by a slower node.
                for (device, envelope) in held {
                    if let Some(arrival) = open.remove(&device) {
                        self.found_elsewhere(device, arrival, started, Some((vec![envelope], false)));
                    }
                }
            }
            // The others hold nothing for these: sure only if every one said so.
            for (device, arrival) in open {
                self.found_elsewhere(device, arrival, started, (whole == all).then(|| (Vec::new(), true)));
            }
        }
    }

    /// The next waiting devices after `after`, at most `WAITING_LOOKED_AT`, from the start again past the last one.
    fn waiting_after(&self, after: &mut Option<DeviceId>) -> Vec<DeviceId> {
        use std::ops::Bound::{Excluded, Unbounded};
        let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let from = after.map_or(Unbounded, Excluded);
        let mut next: Vec<DeviceId> =
            waiting.range((from, Unbounded)).take(WAITING_LOOKED_AT).map(|(device, _)| *device).collect();
        if let (Some(last), true) = (*after, next.len() < WAITING_LOOKED_AT) {
            let room = WAITING_LOOKED_AT - next.len();
            next.extend(waiting.range(..=last).take(room).map(|(device, _)| *device));
        }
        *after = next.last().copied();
        next
    }

    /// Those of `away` to ask for now, each with its arrival and its ask begun: at most `WAITING_ASKED_FOR`. With more
    /// than that the next round goes on after the last one asked for here (`after`), not after the last one looked at.
    fn to_ask(&self, away: Vec<DeviceId>, after: &mut Option<DeviceId>) -> HashMap<DeviceId, u64> {
        let away: Vec<(DeviceId, Reads)> = {
            let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            away.into_iter().map(|d| (d, waiting.get(&d).map_or(shared::NONE, |poll| poll.reads()))).collect()
        };
        let mut others = self.others();
        others.expire();
        let mut open = HashMap::new();
        for (device, reads) in away {
            let arrival = self.db.arrival(&device);
            if others.begin(device, arrival, reads) {
                open.insert(device, arrival);
                if open.len() == WAITING_ASKED_FOR {
                    *after = Some(device);
                    break;
                }
            }
        }
        open
    }

    /// An ask for `device` ended: what it found is kept for its next answer and wakes its long poll.
    fn found_elsewhere(&self, device: DeviceId, arrival: u64, started: Instant, found: Option<(Envelopes, bool)>) {
        if self.others().answered(device, arrival, started, &HashSet::new(), found) {
            if let Some(notify) = self.waiting.lock().unwrap_or_else(PoisonError::into_inner).get(&device) {
                notify.notify_waiters();
            }
        }
    }
}

/// The platform and build this request names.
fn named_build(headers: &HeaderMap) -> Option<(String, u64)> {
    crate::request::named_app(headers).and_then(|(_, named, _)| crate::config::app(named))
}

/// What the device of this request reads of messages to several accounts (`Reads::of`), by the build it names.
fn reads(db: &Db, app: &crate::apps::App, headers: &HeaderMap) -> Reads {
    let named = named_build(headers);
    let named = named.as_ref().map(|(platform, build)| (platform.as_str(), *build));
    let known = named.and_then(|(platform, _)| db.first_build(app.name(), platform));
    Reads::of(app.config.group_send.as_deref(), named, known)
}

pub(crate) async fn get_inbox(State(hub): Hubs, method: Method, uri: Uri, headers: HeaderMap) -> Res<Response> {
    let since = Instant::now();
    let wait_s = query::<u64>(&uri, "wait").unwrap_or(0).min(limits::MAX_WAIT_S);
    let split = query::<u8>(&uri, "split");
    let asks_missed = query::<u8>(&uri, "missed") == Some(1);
    // What comes with a key of before goes only to a device that says it knows it (spec 3.3); one that says so no more
    // (an app put back to a version of before) never sees it, and what waits of it is dropped.
    let takes = headers.get(api::HEADER_TAKES).is_some_and(|v| v == api::TAKES_EARLIER);
    let unseen = std::sync::Mutex::new(HashSet::new());
    let seen = |mut items: Vec<(u64, Vec<u8>, u64)>| {
        if !takes {
            items.retain(|(id, envelope, _)| {
                let shown = envelope.first() != Some(&oyip::seal::envelope::EARLIER);
                if !shown {
                    unseen.lock().unwrap_or_else(PoisonError::into_inner).insert(*id);
                }
                shown
            });
        }
        items
    };
    // What a fetch reads first, in one trip to a blocking thread (a trip each was most of a fetch's cost on a busy
    // hub): the signature, whether this node holds all of the device's envelopes (at its home, or a standalone hub:
    // one answer, as before release-4), this node's part, and the prekeys left.
    let read = hub
        .blocking(move |hub| -> Res<_> {
            let signed = match hub.signed_here(&method, &uri, &headers, &oyip::sha256(&[]))? {
                Ok(signed) => signed,
                Err(device) => return Ok(Err(device)),
            };
            let (id, reads) = (signed.device_id, reads(&hub.db, &signed.app, &headers));
            let fetching = hub.fetching(id).ok_or_else(|| refuse(StatusCode::TOO_MANY_REQUESTS))?;
            let waking = hub.db.waking(&id, crate::now_ms())?;
            hub.db.note_takes(&id, takes)?;
            let (platform, build) = named_build(&headers).unwrap_or_default();
            let first = signed.app.config.group_send.iter().flatten().find(|(p, _)| *p == platform);
            hub.db.note_build(&id, build, first.map(|(_, first)| *first));
            // With whether its Yos were going elsewhere until now (its fetch node another, or this one only just noted
            // and no ask of the others since).
            let (items, came) = hub.db.fetch_noted(&id, reads, MAX_INBOX_FETCH, since)?;
            let (left_out, now) = (hub.db.left_out(&id)?, hub.clock_ms());
            // Fetched while all that waited is still here: nothing is missing. Beside the answer, which waits for no
            // write; failed, the next fetch says it again.
            if left_out.is_some_and(|at| at > now) {
                let db = hub.db.clone();
                tokio::runtime::Handle::current().spawn(async move {
                    if let Err(error) = db.not_left_out(&id, now).await {
                        eprintln!("oy: a device back in time: {error}");
                    }
                });
            }
            // Only for a client that asks: another would not know the answer's status.
            let missed = asks_missed && left_out.is_some_and(|at| at <= now);
            Ok(Ok((fetching, (id, reads), items, hub.db.prekeys_left(&id)?, came, waking, missed)))
        })
        .await??;
    let (fetching, (id, reads), first, mut prekeys_left, mut came, waking, missed) = hub.known(read).await?;
    // The mesh has not heard of the device for two days (db/dormant.rs): it does before this is answered, or it is
    // "later". No Yo sent after this fetch misses it, it is not removed, and no hub cut off from the others answers a
    // device for days that they take for dormant.
    if waking {
        hub.db.wake(&id, crate::now_ms()).await?;
    }
    // A removed or stopping node answers "later", never from a copy that no longer follows.
    if hub.halted() || hub.db.murm.as_ref().is_some_and(|store| store.handle.leaving()) {
        return Err(failed(StatusCode::SERVICE_UNAVAILABLE, "leaving"));
    }
    // In a mesh no node holds all of a device's envelopes (`Store::store_envelope`): this node's own at once; what
    // the others hold is asked for in the background (`Hub::ask_others`), or anew where some was found (`Others`).
    let mesh = !hub.db.holds_all();
    let moved_here = came.moved;
    let here = async || -> Res<_> {
        let (held, came) = hub.blocking(move |hub| hub.db.fetch_noted(&id, reads, MAX_INBOX_FETCH, since)).await??;
        Ok((seen(hub.with_bodies(held).await?.0), came))
    };
    // The others' part asked and waited for, but for `known` (`split=2`: the client asks for the rest); and whether
    // that was all of it (every member answered, not a full page).
    let with_elsewhere = async |mut items: Vec<(u64, Vec<u8>, u64)>, known: HashSet<u64>| -> Res<_> {
        let mut whole = true;
        if mesh {
            let (others, all) = hub.db.fetch_elsewhere(&id, reads, MAX_INBOX_FETCH, &known).await?;
            items.extend(seen(others));
            items.sort_by_key(|(id, _, _)| *id);
            whole = all && items.len() < MAX_INBOX_FETCH;
            items.truncate(MAX_INBOX_FETCH);
        }
        Ok((items, whole))
    };
    // With what the others were found to hold; `known`: what this node holds, or handed out before.
    let with_found = async |mut items: Vec<(u64, Vec<u8>, u64)>, known: HashSet<u64>, arrival: u64| {
        let stale = hub.others().stale(&id, arrival, &known, since);
        if stale && items.is_empty() {
            let anew = tokio::time::timeout(ASKED_ANEW, with_elsewhere(Vec::new(), known.clone())).await;
            if let Ok(Ok((all, whole))) = anew {
                if whole {
                    return all;
                }
                items = all;
            }
        } else if stale && wait_s > 0 && !hub.others().again(&id, items.iter().map(|(id, _, _)| *id).min()) {
            // The next fetch follows at once. A short one may be the only one: it has them now.
            return items;
        }
        let mut known = known;
        known.extend(items.iter().map(|(id, _, _)| *id));
        items.extend(seen(hub.others().found(&id, arrival, reads, &known)));
        items.sort_by_key(|(id, _, _)| *id);
        items.truncate(MAX_INBOX_FETCH);
        items
    };
    let (first, all_here) = hub.with_bodies(first).await?;
    let mut items = seen(first);
    let held_here = |items: &[(u64, Vec<u8>, u64)]| items.iter().map(|(id, _, _)| *id).collect::<HashSet<u64>>();
    let mut own = held_here(&items);
    let mut status = StatusCode::OK;
    if wait_s == 0 {
        match split {
            Some(1) if mesh => {
                // Clean: the others' last ask found nothing anywhere, so this answer is whole (`200`): the client
                // sends no `split=2`. Read before the next ask starts, which may change it.
                let clean =
                    all_here && !moved_here && items.len() < MAX_INBOX_FETCH && hub.others().clean(&id, came.arrival);
                // Just moved here: `split=2` asks the others and waits; a second ask now would only queue before it.
                if !moved_here {
                    hub.ask_others(id, came.arrival, reads, own);
                }
                if !clean {
                    hub.hand(id, items.iter().map(|(id, _, _)| *id).collect());
                    status = StatusCode::PARTIAL_CONTENT;
                }
            }
            // The rest (`split=2`, or a fetch without split): the device's Yos come here now, so what the others
            // hold is a few at most: theirs from the last ask, the next one in the background. A device that only
            // now fetches here had its Yos go elsewhere: the others asked and waited for (each within its timeout).
            _ => {
                let handed = if split == Some(2) { hub.handed(&id) } else { HashSet::new() };
                items.retain(|(id, _, _)| !handed.contains(id));
                if moved_here {
                    let mut known = handed;
                    known.extend(items.iter().map(|(id, _, _)| *id));
                    let whole;
                    (items, whole) = with_elsewhere(items, known.clone()).await?;
                    if !whole {
                        // Kept from a long poll's ask since it moved: one that holds it may not have answered now.
                        known.extend(items.iter().map(|(id, _, _)| *id));
                        items.extend(seen(hub.others().found(&id, came.arrival, reads, &known)));
                        items.sort_by_key(|(id, _, _)| *id);
                        items.truncate(MAX_INBOX_FETCH);
                    }
                    // Caught up only with all of it: every member answered, and not a full page (more to come).
                    if whole && all_here {
                        hub.db.caught_up(&id, came);
                    }
                } else {
                    let mut known = handed;
                    known.extend(items.iter().map(|(id, _, _)| *id));
                    items = with_found(items, known, came.arrival).await;
                    hub.ask_others(id, came.arrival, reads, own);
                }
            }
        }
    } else {
        let waiter = hub.waiter(id, reads);
        let notified = waiter.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Mail that came between the first fetch and `enable` is found here; the others are asked now, and a long
        // poll with nothing waits for whichever comes first: a Yo here, or what the others hold.
        if items.is_empty() {
            (items, came) = here().await?;
            own = held_here(&items);
        }
        items = with_found(items, own.clone(), came.arrival).await;
        hub.ask_others(id, came.arrival, reads, own);
        // That messages are missing is told at once: a person may look for a moment only.
        if items.is_empty() && !missed {
            // A stopping hub answers at once: the client asks again and reaches the next process. So does one that
            // leaves the mesh or whose node stopped (`Hub::halt`): "later", its copy no longer follows the others.
            let mut closing = hub.closing.subscribe();
            let gone = || hub.halted() || hub.db.murm.as_ref().is_some_and(|store| store.handle.leaving());
            let leaving = async {
                while !gone() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            };
            tokio::select! {
                _ = tokio::time::timeout(Duration::from_secs(wait_s), notified) => {}
                _ = closing.wait_for(|closing| *closing) => {}
                _ = leaving => {}
            }
            if gone() {
                return Err(failed(StatusCode::SERVICE_UNAVAILABLE, "leaving"));
            }
            let ((got, came), left) = hub
                .blocking(move |hub| {
                    let held = hub.db.fetch_noted(&id, reads, MAX_INBOX_FETCH, since)?;
                    Ok::<_, rusqlite::Error>((held, hub.db.prekeys_left(&id)?))
                })
                .await??;
            let (got, _) = hub.with_bodies(got).await?;
            let got = seen(got);
            let known = held_here(&got);
            (items, prekeys_left) = (with_found(got, known, came.arrival).await, left);
        }
    }
    let unseen: Vec<u64> = unseen.into_inner().unwrap_or_else(PoisonError::into_inner).into_iter().collect();
    if !unseen.is_empty() {
        let hub = hub.clone();
        tokio::spawn(async move {
            if let Err(error) = hub.db.ack(&id, &unseen).await {
                eprintln!("oy: dropping what a device does not know: {error}");
            }
            hub.others().acked(&id, &unseen);
        });
    }
    let mut response = held(encode(&api::Inbox { prekeys_left, items: inbox_items(items) }), fetching);
    // With `206` the rest is asked for at once, and says it.
    if missed && status == StatusCode::OK {
        status = StatusCode::from_u16(api::status::MISSED).expect("a status");
    }
    *response.status_mut() = status;
    Ok(response)
}

/// `DELETE /v1/inbox/missed`: the device was told that messages are missing.
pub(crate) async fn delete_missed(State(hub): Hubs, Auth(device, _): Auth) -> Res<StatusCode> {
    hub.db.clear_left_out(&device.device_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/inbox/ack`: the envelopes the device has stored.
pub(crate) async fn post_ack(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    let request: api::Ack = decode(&body)?;
    if request.ids.len() > limits::MAX_ACK {
        return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE));
    }
    // An envelope id is a database row id (SQLite's i64): one past it is no envelope, and a malformed request.
    if request.ids.iter().any(|&id| i64::try_from(id).is_err()) {
        return Err(refuse(StatusCode::BAD_REQUEST));
    }
    let device = device.device_id;
    let (acked, bot) = hub.db.ack(&device, &request.ids).await?;
    hub.others().acked(&device, &request.ids);
    hub.count_acked(&acked, hub.clock_ms(), bot);
    Ok(StatusCode::NO_CONTENT)
}

/// Whether a delivery warrants a visible push (`HEADER_URGENT`).
pub(crate) fn urgent(headers: &HeaderMap) -> Res<bool> {
    match headers.get(api::HEADER_URGENT).map(|v| v.as_bytes()) {
        None | Some(b"true") => Ok(true),
        Some(b"false") => Ok(false),
        _ => Err(bad()),
    }
}

/// A recipient's bucket is empty for so many ms: `429` naming the recipient.
pub(crate) fn limited(ms: u64) -> Refusal {
    error::limited("recipient", Some(ms.div_ceil(60_000).clamp(1, 60) * 60_000))
}

/// What the writer made of a delivery.
pub(crate) async fn written(outcome: tokio::sync::oneshot::Receiver<Result<Delivered, Refusal>>) -> Res<Delivered> {
    outcome.await.unwrap_or_else(|_| Err(failed(StatusCode::INTERNAL_SERVER_ERROR, "writer")))
}

impl Hub {
    /// `cost` bytes of a contact's or a group's delivery from the recipient's bucket, or the ms until it has them; a
    /// bot's inbox passes.
    pub(crate) fn inbound(&self, app: &crate::apps::App, user: &UserId, cost: usize) -> Result<(), u64> {
        if self.bot(user).is_some() {
            return Ok(());
        }
        let limits = &app.config.limits;
        let (size, per) = (limits.recipient_bytes_burst, limits.recipient_bytes_per_hour);
        let key = format!("inbound:{}", oyip::b64(user));
        self.limiter.take_shaped(key, cost as u64, size, per, crate::request::HOUR)
    }

    /// To the writer; full (it is behind) or gone: "later", the envelope stays with its sender. Never waits here.
    pub(crate) fn queue(&self, delivery: Delivery) -> Res<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let (size, queued) = (delivery.size, &self.queued_bytes);
        if queued.fetch_add(size, Relaxed) + size > QUEUED_BYTES {
            queued.fetch_sub(size, Relaxed);
            return Err(failed(StatusCode::SERVICE_UNAVAILABLE, "writer"));
        }
        self.delivery_queue(&delivery.user.clone()).try_send(delivery).map_err(|_| {
            queued.fetch_sub(size, Relaxed);
            failed(StatusCode::SERVICE_UNAVAILABLE, "writer")
        })
    }
}

/// The sender of a request; if it shows a key of before, the devices that take it; and whose room to ask about.
type Admitted = (Option<UserId>, Option<Vec<u8>>, Vec<db::RoomToAsk>);

/// `POST /v1/inbox/{user}`: an envelope for every device of a user, if the sender's view of them is the hub's (3.2).
/// Sealed: no identity, but for a request (spec 3.3).
pub(crate) async fn post_envelope(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(user): Path<String>,
    body: Bytes,
) -> Res<(StatusCode, Vec<u8>)> {
    let user: UserId = path_id(&user)?;
    let urgent = urgent(&headers)?;
    // Whether the sender says so itself: without the header it is only taken for shown.
    let named = headers.contains_key(api::HEADER_URGENT);
    let devices_hash: [u8; 32] = header(&headers, HEADER_DEVICES).and_then(b64_array).ok_or_else(bad)?;
    let signed = headers.contains_key(HEADER_DEVICE);
    // One envelope per device (spec 3.2), each a bucket's size.
    if !headers.contains_key(api::HEADER_COPIES) {
        return Err(bad());
    }
    let api::Copies { copies } = decode(&body).map_err(|_| bad())?;
    let mut numbers = std::collections::BTreeSet::new();
    if copies.is_empty() || copies.len() > limits::MAX_DEVICES || !copies.iter().all(|c| numbers.insert(c.device)) {
        return Err(bad());
    }
    for copy in &copies {
        oyip::seal::envelope::check(copy.envelope.as_slice(), signed)?;
    }
    let mut copies: Vec<(u8, Vec<u8>)> =
        copies.into_iter().map(|c| (c.device, c.envelope.as_slice().to_vec())).collect();
    // Limited by its address only (4.1), and by its recipient's inbox below. An `Authorization` header is ignored.
    // The app it names is its recipient's, or there is no such recipient (`404` below).
    let app = hub.limit_anonymous(peer, &headers)?;

    // Whose it is (spec 3.3): a contact's (the profile key shown, or a group send token, 3.4), else a request,
    // which its sending device signs; unsigned it is `403`.
    let signer = if signed {
        let (uri, headers, body) = (uri.clone(), headers.clone(), body.clone());
        Some(hub.signed_by_hash(method, uri, headers, oyip::sha256(&body)).await?)
    } else {
        None
    };
    // A request's sender is an account of the same app: apps never write to each other's.
    if signer.as_ref().is_some_and(|s| s.app.name() != app.name()) {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    let sender = signer.as_ref().map(|s| s.user_id);
    // To its own user (Signal's sync): never a request, never back to the sending device.
    let sending_device = signer.as_ref().map(|s| s.device_id);
    let from = signer.filter(|s| s.user_id == user).map(|s| s.device_id);
    if from.is_some() {
        let sealed = |bytes: &[u8]| bytes.first() == Some(&oyip::seal::envelope::SEALED);
        if copies.iter().any(|(_, bytes)| sealed(bytes)) {
            return Err(bad());
        }
    }
    let shown = header(&headers, api::HEADER_ACCESS).and_then(b64_array).map(|key| api::access_check(&key));
    let endorsed = header(&headers, api::HEADER_GROUP_SEND).is_some_and(|token| hub.endorsed(&app, &user, token));
    // It may show a key of before (spec 3.3).
    let may_be_old = headers.get(api::HEADER_RETIRED).is_some_and(|v| v == api::RETIRED_WORD);
    // What follows reads this hub's copy of the directory: whether the recipient exists, its contact key, the roster
    // its devices hash is checked against (`Db::deliver`). A copy behind the others (a follower lagging, a leader cut
    // off, a hub back from a split) would answer "not on Yo" for a new account, or store an envelope for a device
    // replaced meanwhile, which then never arrives. So the copy is read as of a read point (else "later": the
    // envelope stays with its sender), one at most READ_POINT_AGE old, which this hub keeps without a request waiting
    // for it: the same as if the request had reached the hub that much sooner, no round trip to the leader in a send.
    // A "no" is never said from that: no such recipient, or not its contact key, waits for a read barrier now.
    // One that may show a key of before reads behind a barrier of its own (spec 3.3).
    match may_be_old {
        true => hub.db.fresh().await?,
        false => hub.db.fresh_within(READ_POINT_AGE).await?,
    }
    let small = copies.iter().all(|(_, envelope)| envelope.len() <= EARLIER_BYTES);
    let listed: Vec<u8> = copies.iter().map(|(number, _)| *number).collect();
    let (most, known) = (app.config.limits.max_pending_per_device, endorsed || from.is_some());
    let admit = async || -> Res<Admitted> {
        let (name, numbers) = (app.name().to_owned(), listed.clone());
        // All that is read before the writer, in one trip to a thread that may wait: each costs every Yo.
        let read = hub.blocking(move |hub| -> rusqlite::Result<_> {
            // Another app's account is none to this one: `404`, as for an id nobody has.
            if hub.db.app_of_user(&user)?.is_some_and(|of| of != name) {
                return Ok(None);
            }
            let admission = match known {
                true => db::Admission::Contact,
                false => hub.db.admit(&user, shown, sender.as_ref())?,
            };
            Ok(Some((admission, hub.db.rooms_to_ask(&user, &numbers, most, hub.clock_ms()))))
        });
        let Some((admission, near)) = read.await?? else { return Err(refuse(StatusCode::NOT_FOUND)) };
        match admission {
            db::Admission::Contact => Ok((None, None, near)),
            // Only for devices that know what comes so, and no larger than a key's word is: else as ever.
            db::Admission::Retired if may_be_old && small => {
                let takers = hub.blocking(move |hub| hub.db.takers(&user)).await??;
                match listed.iter().any(|n| takers.contains(n)) {
                    true => Ok((None, Some(takers), near)),
                    false => Err(refuse(StatusCode::FORBIDDEN)),
                }
            }
            db::Admission::Request => Ok((sender, None, near)),
            db::Admission::Retired | db::Admission::Closed => Err(refuse(StatusCode::FORBIDDEN)),
            db::Admission::Unknown => Err(refuse(StatusCode::NOT_FOUND)),
        }
    };
    let (request, takers, mut near) = match admit().await {
        Err(Refusal(StatusCode::NOT_FOUND | StatusCode::FORBIDDEN, _)) => {
            hub.db.fresh().await?;
            admit().await?
        }
        admitted => admitted?,
    };
    // A request past its buckets waits, for this recipient only (`429` with `Retry-After`); a bot account's never.
    let request = request.filter(|sender| hub.bot(sender).is_none());
    let from_bot = hub.own_service(peer, &headers) || sender.is_some_and(|sender| hub.bot(&sender).is_some());
    // A contact's delivery: the envelope bytes into the recipient's inbox from everyone (4.1, Signal's inbound
    // message bytes), not what waits; a bot's inbox and the server's own services pass. `429` naming the recipient,
    // `Retry-After` in whole minutes: the answer of every limit, telling nothing of the inbox.
    // Those with a key of before, from everyone who shows this one: a few a day. First, so what is
    // refused takes none of the bytes its friends have. Marked for the device, which takes nothing of them but a friend's
    // new key.
    let quiet = takers.is_some();
    let mut day = None;
    if let (Some(takers), Some(check)) = (takers, shown) {
        // The same answer whichever is used up.
        let words = Words { all: format!("word:{}", oyip::b64(&user)), of: oyip::b64(&check) };
        words.take(&hub.limiter).map_err(|_| limited(3_600_000))?;
        copies.retain(|(number, _)| takers.contains(number));
        copies.iter_mut().for_each(|(_, envelope)| envelope.insert(0, oyip::seal::envelope::EARLIER));
        day = Some(words);
    }
    // What this node did not take is none of the day's: a sender whose list of devices is old comes again at once. Said
    // only by an answer, never by a request that ends early, which may be stored all the same.
    let not_taken = || day.iter().for_each(|words| words.give_back(&hub.limiter));
    if request.is_none() && !from_bot {
        hub.inbound(&app, &user, body.len()).inspect_err(|_| not_taken()).map_err(limited)?;
    }
    // Taken now, before the writer stores it (requests sent together must not pass one token), given back unless stored.
    let reserved = match request {
        Some(sender) => Some(hub.reserve_request(&app, &sender, &user)?),
        None => None,
    };
    hub.db_room()?;
    near.retain(|ask| copies.iter().any(|(number, _)| *number == ask.number));
    hub.db.ask_rooms(near, most).await;

    // What a device misses is told it only where its receiver surely sees it: said to be shown, from a contact or a
    // group (a stranger's request may be dropped unseen), not the account's own, nor with a key of before.
    let shown = (urgent && named && !signed && !quiet).then(|| app.config.limits.envelope_ttl_days * 24);

    let (stored, outcome) = tokio::sync::oneshot::channel();
    hub.queue(Delivery {
        user,
        devices_hash,
        from: if hub.db.murm.is_some() { sending_device } else { from },
        copies,
        size: body.len(),
        most,
        urgent,
        shown,
        shared: None,
        quiet,
        from_bot,
        request: reserved,
        stored,
        runtime: tokio::runtime::Handle::current(),
    })?;
    let outcome = written(outcome).await?;
    if matches!(outcome, Delivered::Mismatch(_) | Delivered::Unknown) {
        not_taken();
    }
    match outcome {
        Delivered::Failed(error) => Err(error.into()),
        Delivered::Stored(_) => {
            // A bare total (spec 1.1), beside those of `POST /v1/group-send`.
            if endorsed && shown.is_some() {
                hub.count(crate::Event::GroupAlone, 1);
            }
            if let Some(sender) = request {
                let now = hub.clock_ms();
                // Counted by its sender (the operator's "Requests 24h"); a contact's delivery never is.
                if let Ok(Err(error)) = hub.blocking(move |hub| hub.db.count_request(&sender, now)).await {
                    eprintln!("oy: count request: {error}");
                }
            }
            Ok((StatusCode::ACCEPTED, Vec::new()))
        }
        Delivered::Mismatch(roster) => Err(Refusal(StatusCode::CONFLICT, encode(&roster))),
        // This recipient has no room now: `507` holds back its deliveries only (a `429` stops the sender's round).
        Delivered::Full => Err(failed(StatusCode::INSUFFICIENT_STORAGE, "inbox-full")),
        Delivered::Unknown => Err(refuse(StatusCode::NOT_FOUND)),
    }
}

#[cfg(test)]
mod others_tests {
    use super::*;

    const PHONE: DeviceId = [7; 16];
    const HERE: &str = "hub-1";

    /// What hub-1 keeps of one phone, its fetches and asks step by step as `get_inbox` and `ask_others` do them.
    #[derive(Default)]
    struct Node {
        arrivals: db::Arrivals,
        others: OthersCache,
        asks: usize,
    }

    struct Ask(u64, Instant, HashSet<u64>);

    impl Node {
        /// The blocking step of a fetch, the phone's fetch node being `node`.
        fn fetch(&mut self, node: &str) -> u64 {
            self.arrivals.fetched(PHONE, node, HERE, false, Instant::now()).0.arrival
        }

        /// The rest of it, with `own` held here: what it hands out, and the ask it starts.
        fn answer(&mut self, arrival: u64, own: &[u64]) -> (Vec<u64>, Option<Ask>) {
            let own: HashSet<u64> = own.iter().copied().collect();
            let mut ids: Vec<u64> = own.iter().copied().collect();
            ids.extend(self.others.found(&PHONE, arrival, shared::ALL, &own).iter().map(|(id, _, _)| *id));
            ids.sort_unstable();
            let asks = self.arrivals.number(&PHONE) == arrival && self.others.ask(PHONE, arrival, shared::ALL);
            self.asks += usize::from(asks);
            (ids, asks.then(|| Ask(arrival, Instant::now(), own)))
        }

        fn poll(&mut self, node: &str, own: &[u64]) -> (Vec<u64>, Option<Ask>) {
            let arrival = self.fetch(node);
            self.answer(arrival, own)
        }

        /// The others' answer to an ask; whether it wakes a long poll.
        fn others(&mut self, ask: Ask, ids: &[u64], whole: bool) -> bool {
            let found = ids.iter().map(|id| (*id, vec![0; 10], 0)).collect();
            self.others.answered(PHONE, ask.0, ask.1, &ask.2, Some((found, whole)))
        }
    }

    /// The mesh does not have the note that the phone fetches here (no leader, or not written again within 5
    /// minutes): it comes once, not at each fetch, and gets what the others answered; one ask a fetch, as before.
    #[test]
    fn a_phone_whose_note_does_not_arrive_came_once() {
        let mut node = Node::default();
        let (_, ask) = node.poll("hub-2", &[1]);
        // The next fetch while the ask is under way: no second one.
        let (got, none) = node.poll("hub-2", &[1]);
        assert!(got == [1] && none.is_none());
        let mut ask = ask.unwrap();
        for whole in [false, true, false, true] {
            assert!(node.others(ask, &[1, 2], whole));
            let (got, next) = node.poll("hub-2", &[1]);
            assert_eq!(got, [1, 2], "kept for the next fetch");
            ask = next.expect("asked again");
        }
        assert_eq!(node.asks, 5);
        // The note is there: still the same coming.
        node.others(ask, &[1, 2], true);
        assert_eq!(node.poll(HERE, &[1]).0, [1, 2]);
    }

    /// What was found is asked for anew by a fetch that came after its ask, but not where this node has it itself; and one
    /// this node hands out again and again is known.
    #[test]
    fn what_was_found_before_a_fetch_is_stale_for_it() {
        let mut node = Node::default();
        let before = Instant::now();
        let ask = node.poll("hub-0", &[1]).1.unwrap();
        let (arrival, own) = (ask.0, ask.2.clone());
        node.others(ask, &[1, 2], true);
        assert!(!node.others.stale(&PHONE, arrival, &own, before));
        let since = Instant::now();
        assert!(node.others.stale(&PHONE, arrival, &own, since));
        assert!(!node.others.stale(&PHONE, arrival, &HashSet::from([1, 2]), since), "here too");
        assert!(!node.others.stale(&PHONE, arrival + 1, &own, since), "of another coming");
        assert!(!node.others.again(&PHONE, Some(1)));
        node.others.devices.get_mut(&PHONE).unwrap().oldest = Some(1);
        assert!(node.others.again(&PHONE, Some(1)) && !node.others.again(&PHONE, Some(3)));
        node.others.devices.get_mut(&PHONE).unwrap().oldest = None;
        assert!(!node.others.again(&PHONE, None));
    }

    /// An ask from before the phone went away ends after one from since it is back: it puts back nothing the phone
    /// acknowledged elsewhere, takes nothing away, and the ask under way stays the only one.
    #[test]
    fn an_ask_from_before_a_move_changes_nothing_after_it() {
        for (before, back) in [(HERE, "hub-0"), ("hub-2", "hub-0")] {
            let mut node = Node::default();
            let (_, old) = node.poll(before, &[]);
            let (got, new) = node.poll(back, &[]);
            assert!(got.is_empty());
            assert!(node.others(new.expect("beside the old one"), &[3], false));
            assert_eq!(node.poll(back, &[]).0, [3]);
            // A third under way; the first ends now, with what was acknowledged at hub-0.
            assert!(!node.others(old.unwrap(), &[1], true), "wakes nobody");
            let (got, none) = node.poll(back, &[]);
            assert!(got.is_empty() && none.is_none(), "{got:?}: nothing put back, no ask beside the one under way");
            assert_eq!(node.asks, 3);
        }
    }

    /// The same ending right after the newer one, before any fetch: what that one found stays.
    #[test]
    fn an_ask_from_before_a_move_ending_last_puts_nothing_back() {
        let mut node = Node::default();
        let (_, old) = node.poll(HERE, &[]);
        let (_, new) = node.poll("hub-0", &[]);
        assert!(node.others(new.unwrap(), &[3], false));
        assert!(!node.others(old.unwrap(), &[1], true), "what was acknowledged at hub-0 wakes nobody");
        assert_eq!(node.poll("hub-0", &[]).0, [3]);
    }

    /// The first fetch after a move is cut off once it noted the phone here, or another overtakes it: what was kept
    /// from before the move is handed out by neither.
    #[test]
    fn a_fetch_cut_off_or_overtaken_still_counts_as_the_coming() {
        for cut_off in [true, false] {
            let mut node = Node::default();
            let (_, ask) = node.poll(HERE, &[]);
            assert!(node.others(ask.unwrap(), &[1], true));
            // Away: 1 acknowledged at hub-0. Back: the note is written, and there at the second fetch.
            let first = node.fetch("hub-0");
            let second = node.fetch(HERE);
            let (got, ask) = node.answer(second, &[]);
            assert!(got.is_empty(), "acknowledged elsewhere: {got:?}");
            assert!(node.others(ask.unwrap(), &[2], true));
            if !cut_off {
                assert_eq!(node.answer(first, &[]).0, [2], "the same coming");
            }
        }
    }

    /// One fetch here, the note written after it, then away and back before the next: it was away. Not while the note is
    /// on its way.
    #[test]
    fn away_and_back_after_one_fetch_is_a_new_coming() {
        let mut arrivals = db::Arrivals::default();
        let noted = Instant::now();
        let fetch = |arrivals: &mut db::Arrivals, node| arrivals.fetched(PHONE, node, HERE, false, noted).0.arrival;
        let first = fetch(&mut arrivals, "hub-0");
        assert_eq!(fetch(&mut arrivals, "hub-0"), first, "on its way");
        arrivals.written(&PHONE, HERE, noted);
        let back = fetch(&mut arrivals, "hub-0");
        assert_ne!(back, first);
        assert_eq!(fetch(&mut arrivals, "hub-0"), back, "once");
    }

    /// Caught up only by an ask made when its Yos came here already: until then one may still go elsewhere.
    #[test]
    fn a_phone_is_not_caught_up_before_its_yos_come_here() {
        let mut arrivals = db::Arrivals::default();
        for (node, moved_after) in [("hub-0", true), (HERE, false)] {
            let came = arrivals.fetched(PHONE, node, HERE, false, Instant::now()).0;
            assert!(came.moved);
            arrivals.caught_up(&PHONE, came);
            assert_eq!(arrivals.fetched(PHONE, HERE, HERE, false, Instant::now()).0.moved, moved_after);
        }
    }

    /// While there is room nothing is looked through for it: what is past use goes with the next ask or round.
    #[test]
    fn room_looks_through_the_others_only_when_there_is_none() {
        let mut others = OthersCache::default();
        others.devices.insert([8; 16], Others::default());
        assert!(others.room(OTHERS_BYTES, &PHONE));
        assert_eq!(others.devices.len(), 1);
        assert!(!others.room(OTHERS_BYTES + 1, &PHONE));
        assert!(others.devices.is_empty());
    }

    /// Small envelopes take more than their bytes: `OTHERS_BYTES` holds for them too.
    #[test]
    fn small_envelopes_count_with_what_keeping_them_takes() {
        let mut others = OthersCache::default();
        others.ask(PHONE, 1, shared::ALL);
        let found = (0..70_000).map(|id| (id, vec![7; 10], 1)).collect();
        others.answered(PHONE, 1, Instant::now(), &HashSet::new(), Some((found, true)));
        assert!(others.devices[&PHONE].items.len() * 1000 <= OTHERS_BYTES);
    }

    /// Nothing is kept of a phone once its time is over, and the count of bytes ends at none.
    #[test]
    fn what_is_kept_is_counted_and_goes() {
        let mut node = Node::default();
        let (_, ask) = node.poll("hub-0", &[]);
        node.others(ask.unwrap(), &[1, 2], true);
        assert_eq!(node.others.bytes, 2 * kept(&[0; 10]));
        node.others.acked(&PHONE, &[1]);
        assert_eq!(node.others.bytes, kept(&[0; 10]));
        // Moved again: the rest goes with the next ask, whose failure leaves nothing.
        let (got, ask) = node.poll("hub-2", &[]);
        assert!(got.is_empty());
        assert_eq!(node.others.bytes, 0);
        let Ask(arrival, started, own) = ask.unwrap();
        assert!(!node.others.answered(PHONE, arrival, started, &own, None));
        node.others.expire();
        assert!(node.others.devices.is_empty());
    }

    /// A message made an ordinary envelope (`Store::unshare`) that comes while a device waits ends the fetch of an app
    /// that reads it, and not that of one that does not: it would answer with nothing and be asked again at once. A Yo
    /// ends that one as ever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_withheld_envelope_ends_no_long_poll() {
        use axum::{body::Body, http::Request};
        use oyip::seal::envelope::{KEPT_ONCE, SEALED};
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let hub = crate::groups::tests::murmur_hub(dir.path());
        let pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let device = db::NewDevice {
            device_id: PHONE,
            device_key: [1; 32],
            auth_key: pair.public_key.public_key_bytes().try_into().unwrap(),
            registration_id: 1,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db.register("yo", b"ANN", "ANN", &[1; 16], &[1; 32], &device, &prekeys, 10, None, 0).await.unwrap();
        // Known from a section that is gone.
        let first = vec![("yo".to_owned(), vec![("ios".to_owned(), 7)])];
        tokio::task::block_in_place(|| hub.db.note_first_builds(&first)).unwrap();
        // The first bytes and ids of what a fetch of `app` got, and how long it took.
        let fetch = async |app: &str, wait: u64| {
            let (path, time) = (api::inbox_path(wait), now_ms());
            let message = oyip::net::request::to_be_signed("GET", &path, time, b"");
            let signature = pair.private_key.calculate_signature(&message, &mut rand::rng()).unwrap();
            let mut request = Request::get(&path)
                .header(HEADER_DEVICE, oyip::b64(&PHONE))
                .header(oyip::net::request::HEADER_TIME, time.to_string())
                .header(oyip::net::request::HEADER_SIGNATURE, oyip::b64(&signature))
                .header(api::HEADER_APP, app)
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 1], 1))));
            let started = Instant::now();
            let answer = hub.inside().oneshot(request).await.unwrap();
            assert_eq!(answer.status(), 200);
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
            let items = oyip::decode::<api::Inbox>(&body).unwrap().items;
            let got: Vec<(u8, u64)> = items.iter().map(|i| (i.envelope.as_slice()[0], i.id)).collect();
            (got, started.elapsed())
        };
        let store = hub.db.murm.as_ref().unwrap();
        // One comes in the middle of a wait.
        let comes = async |first: u8| {
            tokio::time::sleep(Duration::from_millis(700)).await;
            assert_eq!(hub.waiting.lock().unwrap().len(), 1, "it waits");
            let id = store.next_id(&store.read().unwrap()).unwrap();
            let node = [store.node_id().to_owned()];
            store.store_envelope(id, &PHONE, &node, now_ms(), &[first, 1, 2, 3]).await.unwrap();
            id
        };
        let (old, new) = ("ios/6", "ios/7");
        assert!(fetch(new, 0).await.0.is_empty());
        let ((got, took), id) = tokio::join!(fetch(new, 20), comes(KEPT_ONCE));
        assert_eq!(got, [(KEPT_ONCE, id)]);
        assert!(took < Duration::from_secs(10), "{took:?}");
        hub.db.ack(&PHONE, &[id]).await.unwrap();
        let ((got, took), withheld) = tokio::join!(fetch(old, 4), comes(KEPT_ONCE));
        assert_eq!(got, []);
        assert!(took > Duration::from_millis(3900), "ended by what it is not handed: {took:?}");
        let ((got, took), id) = tokio::join!(fetch(old, 20), comes(SEALED));
        assert_eq!(got, [(SEALED, id)]);
        assert!(took < Duration::from_secs(10), "{took:?}");
        assert_eq!(fetch(new, 20).await.0, [(KEPT_ONCE, withheld), (SEALED, id)]);
    }

    /// What the hub's shared connection runs between `traced(hub, Some(into))` and `traced(hub, None)`.
    fn traced(hub: &Hub, into: Option<&std::sync::Mutex<Vec<String>>>) {
        use rusqlite::ffi;
        unsafe extern "C" fn one(
            _: std::ffi::c_uint,
            into: *mut std::ffi::c_void,
            stmt: *mut std::ffi::c_void,
            _: *mut std::ffi::c_void,
        ) -> std::ffi::c_int {
            // SAFETY: `into` lives until the trace ends, and SQLite gives the running statement, whose text is its own.
            unsafe {
                let sql = std::ffi::CStr::from_ptr(ffi::sqlite3_sql(stmt.cast())).to_string_lossy().into_owned();
                (*into.cast::<std::sync::Mutex<Vec<String>>>()).lock().unwrap().push(sql);
            }
            0
        }
        let conn = hub.db.conn();
        // SAFETY: the connection is open; `into` as above.
        unsafe {
            match into {
                Some(into) => {
                    let at = std::ptr::from_ref(into).cast_mut().cast();
                    ffi::sqlite3_trace_v2(conn.handle(), ffi::SQLITE_TRACE_STMT as _, Some(one), at)
                }
                None => ffi::sqlite3_trace_v2(conn.handle(), 0, None, std::ptr::null_mut()),
            };
        }
    }

    /// In a mesh that never had messages to several accounts, a fetch and an acknowledgement run as many statements as
    /// before there were any (counted there by this same test), whatever app asks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_mesh_that_never_had_them_runs_no_statement_for_them() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let hub = crate::groups::tests::murmur_hub(dir.path());
        let pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let device = db::NewDevice {
            device_id: PHONE,
            device_key: [1; 32],
            auth_key: pair.public_key.public_key_bytes().try_into().unwrap(),
            registration_id: 1,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db.register("yo", b"ANN", "ANN", &[1; 16], &[1; 32], &device, &prekeys, 10, None, 0).await.unwrap();
        // As at a start.
        tokio::task::block_in_place(|| hub.note_apps()).unwrap();
        let ask = async |method: &str, path: String, body: Vec<u8>, app: Option<&str>| {
            let time = now_ms();
            let message = oyip::net::request::to_be_signed(method, &path, time, &body);
            let signature = pair.private_key.calculate_signature(&message, &mut rand::rng()).unwrap();
            let mut request = Request::builder()
                .method(method)
                .uri(&path)
                .header(HEADER_DEVICE, oyip::b64(&PHONE))
                .header(oyip::net::request::HEADER_TIME, time.to_string())
                .header(oyip::net::request::HEADER_SIGNATURE, oyip::b64(&signature));
            if let Some(app) = app {
                request = request.header(api::HEADER_APP, app);
            }
            let mut request = request.body(Body::from(body)).unwrap();
            request.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 1], 1))));
            let answer = hub.inside().oneshot(request).await.unwrap();
            assert!(answer.status().is_success(), "{}", answer.status());
            axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap()
        };
        let mut ran = Vec::new();
        for (app, _) in [(Some("ios/202612010000"), 0), (Some("ios/202612240000"), 1), (None, 2)] {
            // What only a build's first fetch does is done.
            for _ in 0..2 {
                ask("GET", api::inbox_path(0), Vec::new(), app).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let store = hub.db.murm.as_ref().unwrap();
            let id = store.next_id(&store.read().unwrap()).unwrap();
            let node = [store.node_id().to_owned()];
            store.store_envelope(id, &PHONE, &node, now_ms(), b"yo").await.unwrap();
            let sql = std::sync::Mutex::new(Vec::new());
            let mut count = async |method: &str, path: String, body: Vec<u8>| {
                traced(&hub, Some(&sql));
                let answer = ask(method, path, body, app).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                traced(&hub, None);
                let sql = std::mem::take(&mut *sql.lock().unwrap());
                assert!(!sql.iter().any(|sql| sql.contains("group_message")), "{app:?} {method}: {sql:#?}");
                ran.push(sql.len());
                answer
            };
            let got = count("GET", api::inbox_path(0), Vec::new()).await;
            assert_eq!(oyip::decode::<api::Inbox>(&got).unwrap().items.len(), 1);
            count("POST", api::INBOX_ACK.to_owned(), encode(&api::Ack { ids: vec![id] })).await;
        }
        eprintln!("STATEMENTS {ran:?}");
        assert_eq!(ran, [9, 5, 9, 5, 9, 5]);
    }

    /// More waiting phones than one round asks for, or looks at: each is asked for within as many rounds as they need,
    /// also with those between them left out whose Yos come here.
    #[test]
    fn every_waiting_phone_gets_its_turn_however_many_there_are() {
        for (phones, every) in [(600, 1), (2048, 1), (2048, 3), (4096, 1)] {
            let hub = Hub::new(crate::config::Config::for_tests(), Arc::new(crate::push::Recorder::default())).unwrap();
            let id = |n: u32| -> DeviceId { std::array::from_fn(|i| if i < 4 { n.to_be_bytes()[i] } else { 7 }) };
            hub.waiting.lock().unwrap().extend((0..phones).map(|n| (id(n), Arc::default())));
            let away: HashSet<DeviceId> = (0..phones).step_by(every).map(id).collect();
            let (mut after, mut asked) = (None, HashSet::new());
            for _ in 0..away.len().div_ceil(WAITING_ASKED_FOR) + phones as usize / WAITING_LOOKED_AT {
                let looked = hub.waiting_after(&mut after);
                let open = hub.to_ask(looked.into_iter().filter(|d| away.contains(d)).collect(), &mut after);
                assert!(open.len() <= WAITING_ASKED_FOR);
                for (device, arrival) in open {
                    asked.insert(device);
                    hub.found_elsewhere(device, arrival, Instant::now(), Some((Vec::new(), true)));
                }
            }
            assert_eq!(asked.len(), away.len(), "{phones} wait, every {every}. away: all asked for");
        }
    }
}
