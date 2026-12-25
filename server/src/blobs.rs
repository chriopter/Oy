//! Photos and videos (spec 4.3): one file each, streamed in and out, never held whole in memory.

use crate::config::BlobConfig;
use crate::db::{BlobClose, BlobPut, Db};
use crate::error::{failed, refuse, Refusal, Res};
use crate::limiter::{take_place, Place, Places};
use crate::now_ms;
use crate::request::{b64_array, bad, header, octets, path_id, query, Hubs, Peer, DAY_MS};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::CONTENT_LENGTH;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use bytes::Bytes;
use futures_core::Stream;
use oyip::net::api::{HEADER_BLOB_ACK, HEADER_BODY_HASH};
use oyip::seal::control::{BlobId, BLOB_ID_LEN};
use oyip::{net::limits, DeviceId, UserId};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// The stray table `message_blob` (Murmur registers it on every node, `crate::murmur::STRAY_SCHEMAS`): a file's
/// row, and beside it each holder's own counters and the upload quota, kept by triggers in the same transaction as
/// the row: `blob_admit` refuses an upload over the uploader's home node's limits (`blob_limits`, unless the user is
/// in `blob_exempt`), `blob_account` counts it (disk, per user, per day), `blob_release` takes a deleted file off.
pub(crate) const MESSAGE_BLOB_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS message_blob(id TEXT PRIMARY KEY, from_node TEXT, hash_node TEXT, user_id TEXT, recipients INTEGER, size INTEGER, created_at INTEGER);
CREATE INDEX IF NOT EXISTS message_blob_idx0 ON message_blob(user_id,id);
CREATE INDEX IF NOT EXISTS message_blob_idx1 ON message_blob(created_at);
-- Each holder updates these private counters in the same transaction as its file row.
CREATE TABLE IF NOT EXISTS blob_disk(id INTEGER PRIMARY KEY, bytes INTEGER NOT NULL);
INSERT OR IGNORE INTO blob_disk VALUES(1,0);
CREATE TABLE IF NOT EXISTS blob_usage(user_id TEXT PRIMARY KEY, bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS blob_day(user_id TEXT, day INTEGER, count INTEGER, bytes INTEGER, PRIMARY KEY(user_id,day));
CREATE INDEX IF NOT EXISTS blob_day_expiry ON blob_day(day);
CREATE TABLE IF NOT EXISTS blob_limits(id INTEGER PRIMARY KEY, home TEXT, stored INTEGER, daily INTEGER, uploads INTEGER);
CREATE TABLE IF NOT EXISTS blob_exempt(user_id TEXT PRIMARY KEY);
CREATE TRIGGER IF NOT EXISTS blob_admit BEFORE INSERT ON message_blob
WHEN EXISTS(SELECT 1 FROM blob_limits WHERE home=NEW.from_node)
 AND NOT EXISTS(SELECT 1 FROM blob_exempt WHERE user_id=NEW.user_id)
BEGIN
 SELECT RAISE(ABORT,'upload quota exceeded') FROM blob_limits
 LEFT JOIN blob_usage u ON u.user_id=NEW.user_id
 LEFT JOIN blob_day d ON d.user_id=NEW.user_id AND d.day=NEW.created_at/86400000
 WHERE coalesce(u.bytes,0)+NEW.size>stored OR coalesce(d.bytes,0)+NEW.size>daily OR coalesce(d.count,0)>=uploads;
END;
CREATE TRIGGER IF NOT EXISTS blob_account AFTER INSERT ON message_blob BEGIN
 UPDATE blob_disk SET bytes=bytes+NEW.size WHERE id=1;
 INSERT INTO blob_usage VALUES(NEW.user_id,NEW.size) ON CONFLICT(user_id) DO UPDATE SET bytes=bytes+NEW.size;
 INSERT INTO blob_day SELECT NEW.user_id,NEW.created_at/86400000,1,NEW.size
 WHERE EXISTS(SELECT 1 FROM blob_limits WHERE home=NEW.from_node)
 ON CONFLICT(user_id,day) DO UPDATE SET count=count+1,bytes=bytes+NEW.size;
END;
CREATE TRIGGER IF NOT EXISTS blob_release AFTER DELETE ON message_blob BEGIN
 UPDATE blob_disk SET bytes=bytes-OLD.size WHERE id=1;
 UPDATE blob_usage SET bytes=bytes-OLD.size WHERE user_id=OLD.user_id;
 DELETE FROM blob_usage WHERE user_id=OLD.user_id AND bytes=0;
END;
";

/// The stray table `blob_done`: a fetch of a file acknowledged (its markers; `crate::murmur::STRAY_SCHEMAS`).
pub(crate) const BLOB_DONE_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS blob_done(id TEXT PRIMARY KEY, from_node TEXT, hash_node TEXT, blob_id TEXT, created_at INTEGER);
CREATE INDEX IF NOT EXISTS blob_done_by_blob ON blob_done(blob_id);
CREATE INDEX IF NOT EXISTS blob_done_idx1 ON blob_done(created_at);
";

/// The mark in `blob_done` that names an open blob's final number of fetches (`close_blob`): `{blob}/+{n}`, before
/// every acknowledgement's (`{blob}/{hex}`) in their order. A hub from before counts it as one of them, which an open
/// blob never has enough of there.
const FINAL: char = '+';

/// Whether a blob stored for `recipients` fetches had them all, by its marks' ids: an open one once its number is named.
fn all_fetched<'a>(recipients: u32, marks: impl Iterator<Item = &'a str>) -> bool {
    let (mut fetched, mut named) = (0, None);
    for id in marks {
        match id.rsplit('/').next().and_then(|mark| mark.strip_prefix(FINAL)) {
            // Two only if two hubs took the uploader's word at once: the larger.
            Some(n) => named = named.max(n.parse::<u32>().ok()),
            None => fetched += 1,
        }
    }
    let needed = if is_open(recipients) { named } else { Some(recipients.max(1)) };
    needed.is_some_and(|needed| fetched >= needed)
}

/// Whether a blob was stored without its number of fetches (`OPEN_BLOB`).
fn is_open(recipients: u32) -> bool {
    recipients > limits::MAX_BLOB_FETCHES
}

/// As many of a blob's marks as `all_fetched` can need.
fn marks_needed(recipients: u32) -> usize {
    if is_open(recipients) {
        limits::MAX_BLOB_FETCHES as usize + 1
    } else {
        recipients.max(1) as usize
    }
}

/// A file in `tmp/` older than this belongs to no upload under way.
const TMP_KEPT: Duration = Duration::from_secs(3600);
/// Uploads of one user at once.
pub const UPLOADS_PER_USER: u32 = 4;
/// Uploads of all users at once.
pub const UPLOADS: u32 = 256;
/// Refused requests read before their answer that no signature names (`Blobs::after_refusal`): how many at once, and
/// how long each (a client that sends slowly holds a place for no longer).
const UNSIGNED_DRAINS: u32 = 32;
const UNSIGNED_TIME: Duration = Duration::from_secs(60);

pub struct Blobs {
    dir: PathBuf,
    budget: u64,
    min_free: u64,
    /// Bytes of uploads under way; changed only under `admission`, so no upload in between is missed.
    incoming: AtomicU64,
    admission: Mutex<()>,
    /// Uploads under way, by user.
    uploads: Arc<Places>,
    /// The uploads under way of each blob id, from their check until the row is written.
    claimed: Arc<Claims>,
    /// Ids for which one upload more waits for a place (`claim`).
    waiting: Arc<Places>,
    /// The uploads whose body is whole, one at a time for an id (`storing`).
    storing: Arc<Places>,
    /// Refused uploads whose body is read before the answer (`drained`), by user: as many as uploads, no more.
    draining: Arc<Places>,
    /// Refused requests no signature names, read before their answer (`after_refusal`): places of their own.
    unsigned: Arc<Places>,
}

/// Uploads of one blob id at once.
const UPLOADS_PER_ID: usize = 2;
/// An upload whose body brought nothing for this long is taken for one whose connection died (`Blobs::claim`).
const SILENT: Duration = Duration::from_secs(3);
/// How long one more upload of an id waits for a place.
const CLAIM_WAIT: Duration = Duration::from_secs(10);

/// Whose upload it is, and of what: its device and its body's hash.
type By = (DeviceId, [u8; 32]);
type Claims = Mutex<HashMap<BlobId, Vec<UnderWay>>>;

/// No place for an upload now, but perhaps soon (`Blobs::claim_now`).
struct NotYet;

struct UnderWay {
    by: By,
    /// When its body last brought something.
    heard: Instant,
    /// Its body is there: it is stored, and not ended any more.
    whole: bool,
    /// Ended for another of the same: it is not stored any more.
    ended: bool,
    /// Tells it so; its own, so it names it too.
    end: Arc<tokio::sync::Notify>,
}

/// A blob id held for an upload (`Blobs::claim`), let go when dropped.
pub struct Claim {
    claims: Arc<Claims>,
    id: BlobId,
    end: Arc<tokio::sync::Notify>,
}

impl Claim {
    fn with<T>(&self, change: impl FnOnce(&mut UnderWay) -> T) -> Option<T> {
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        claims.get_mut(&self.id)?.iter_mut().find(|upload| Arc::ptr_eq(&upload.end, &self.end)).map(change)
    }

    /// Its body brought something.
    fn heard(&self) {
        self.with(|upload| upload.heard = Instant::now());
    }

    /// Its body is there: whether it is to be stored. Decided with `ended` under one lock, so it is one of the two.
    #[must_use]
    fn whole(&self) -> bool {
        self.with(|upload| {
            upload.whole = !upload.ended;
            upload.whole
        })
        .unwrap_or(false)
    }

    /// Until it is ended for another of the same.
    async fn ended(&self) {
        self.end.notified().await;
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(under_way) = claims.get_mut(&self.id) {
            under_way.retain(|upload| !Arc::ptr_eq(&upload.end, &self.end));
            if under_way.is_empty() {
                claims.remove(&self.id);
            }
        }
    }
}

/// An upload under way of a user; its place is given back when it is dropped.
pub type Slot<'a> = Place;

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGIT: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        text.push(DIGIT[(b >> 4) as usize] as char);
        text.push(DIGIT[(b & 15) as usize] as char);
    }
    text
}

/// A stored blob: its id and when it was stored, which tells one upload under an id from another.
pub type Stored = (BlobId, u64);

/// A blob file's name back to the blob: `{hex id}.{stored at}`.
fn stored_of(name: &str) -> Option<Stored> {
    let (id, at) = name.split_once('.')?;
    Some((unhex(id)?, at.parse().ok()?))
}

pub(crate) fn unhex(text: &str) -> Option<BlobId> {
    if text.len() != 2 * BLOB_ID_LEN {
        return None;
    }
    let bytes: Option<Vec<u8>> =
        (0..BLOB_ID_LEN).map(|i| text.get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect();
    bytes?.try_into().ok()
}

/// Room held for an upload under way; given back when it is dropped.
pub struct Reserved {
    blobs: Arc<Blobs>,
    size: u64,
}

impl Drop for Reserved {
    fn drop(&mut self) {
        // After the blob's row (if it was stored): for a moment it counts twice, never not at all.
        let _admission = self.blobs.admission.lock().unwrap_or_else(PoisonError::into_inner);
        self.blobs.incoming.fetch_sub(self.size, Ordering::Relaxed);
    }
}

/// A file in `tmp/`, deleted when dropped unless it was moved into place.
pub struct Incoming {
    pub path: PathBuf,
    kept: bool,
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Blobs {
    pub fn open(config: &BlobConfig) -> io::Result<Self> {
        std::fs::create_dir_all(config.dir.join("tmp"))?;
        Ok(Blobs {
            dir: config.dir.clone(),
            budget: config.budget_bytes,
            min_free: config.min_free_bytes,
            incoming: AtomicU64::new(0),
            admission: Mutex::default(),
            uploads: Arc::default(),
            claimed: Arc::default(),
            waiting: Arc::default(),
            storing: Arc::default(),
            draining: Arc::default(),
            unsigned: Arc::default(),
        })
    }

    /// Holds `id` for an upload of the content `by` names. Two of it may be under way: the second is the same sent
    /// again beside one whose connection went silent, which else held the id for its whole time (`UPLOAD_TIME`). For a
    /// third of the same device and content the one silent longest is ended (`Claim::ended`), and it has the place once
    /// everything of that one is let go. `None`, "later": of another device or content, or no place within
    /// `CLAIM_WAIT`, or another waits already.
    pub async fn claim(&self, id: BlobId, by: By) -> Option<Claim> {
        let mut waits = None;
        let since = Instant::now();
        loop {
            match self.claim_now(id, by) {
                Some(Ok(claim)) => return Some(claim),
                Some(Err(NotYet)) if since.elapsed() < CLAIM_WAIT => {}
                _ => return None,
            }
            if waits.is_none() {
                waits = Some(take_place(&self.waiting, id, 1, None)?);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// `claim` as it is now: `NotYet` for one that may have a place soon.
    fn claim_now(&self, id: BlobId, by: By) -> Option<Result<Claim, NotYet>> {
        let mut claimed = self.claimed.lock().unwrap_or_else(PoisonError::into_inner);
        let under_way = claimed.entry(id).or_default();
        if under_way.len() < UPLOADS_PER_ID {
            let end = Arc::new(tokio::sync::Notify::new());
            under_way.push(UnderWay { by, heard: Instant::now(), whole: false, end: end.clone(), ended: false });
            return Some(Ok(Claim { claims: self.claimed.clone(), id, end }));
        }
        if !under_way.iter().any(|upload| upload.by == by) {
            return None;
        }
        // One at a time: the place of the one ended is this one's.
        if !under_way.iter().any(|upload| upload.ended) {
            let silent = under_way.iter_mut().filter(|u| u.by == by && !u.whole && u.heard.elapsed() >= SILENT);
            if let Some(upload) = silent.min_by_key(|upload| upload.heard) {
                upload.ended = true;
                upload.end.notify_one();
            }
        }
        Some(Err(NotYet))
    }

    /// The turn to store `id`, its body whole: the other upload of it finds it there after (409), so it is kept and
    /// counted once. `None`: the other still stores after 10 s.
    async fn storing(&self, id: BlobId) -> Option<Place> {
        for _ in 0..500 {
            if let Some(place) = take_place(&self.storing, id, 1, None) {
                return Some(place);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }

    /// A place for one more upload of `user`, within `UPLOADS_PER_USER` and `UPLOADS`.
    pub fn uploading(&self, user: UserId) -> Option<Slot<'_>> {
        take_place(&self.uploads, user, UPLOADS_PER_USER, Some(UPLOADS))
    }

    /// A place for one more refused upload of `user` whose body is read before its answer, within `UPLOADS_PER_USER`
    /// and `UPLOADS`; without one it is answered at once (and the connection closed under the body).
    pub fn draining(&self, user: UserId) -> Option<Place> {
        take_place(&self.draining, user, UPLOADS_PER_USER, Some(UPLOADS))
    }

    /// A refusal before any signature (an upload's that does not hold, a ticket that opens nothing, a middleware's)
    /// answered after its body: read up to its announced length within `UNSIGNED_TIME`, as `drained`. Unsigned, so
    /// within places of their own (`UNSIGNED_DRAINS`); past them the answer goes at once, as before. A body past a
    /// blob's size is read only that far: such a request is no app's.
    pub(crate) async fn after_refusal(&self, announced: Option<u64>, body: axum::body::Body) {
        let most = limits::MAX_BLOB_LEN as u64;
        let size = announced.unwrap_or(most).min(most);
        if size == 0 {
            return;
        }
        if let Some(_place) = take_place(&self.unsigned, [0; 16], UNSIGNED_DRAINS, None) {
            drained(body, size, UNSIGNED_TIME).await;
        }
    }

    /// A blob's file: in one of 256 directories, named with when it was stored, so uploads under one id never meet.
    fn path(&self, (id, at): &Stored) -> PathBuf {
        self.dir.join(hex(&id[..1])).join(format!("{}.{at}", hex(id)))
    }

    /// Holds room for `size` bytes if the budget and the disk have it, with what is stored and what is coming in.
    pub fn reserve<E>(
        self: &Arc<Self>,
        size: u64,
        stored: impl FnOnce() -> Result<u64, E>,
    ) -> Result<Option<Reserved>, E> {
        let admission = self.admission.lock().unwrap_or_else(PoisonError::into_inner);
        let stored = stored()?;
        let incoming = self.incoming.fetch_add(size, Ordering::Relaxed) + size;
        drop(admission);
        let reserved = Reserved { blobs: self.clone(), size };
        // An error asking the disk counts as no room: better a refusal than a full disk.
        let free = || rustix::fs::statvfs(&self.dir).map_or(0, |stat| stat.f_bavail.saturating_mul(stat.f_frsize));
        Ok((stored.saturating_add(incoming) <= self.budget && free() >= self.min_free.saturating_add(incoming))
            .then_some(reserved))
    }

    /// A new file in `tmp/` for an upload.
    pub fn incoming(&self) -> io::Result<(tokio::fs::File, Incoming)> {
        let mut name = [0u8; 16];
        getrandom::fill(&mut name).map_err(io::Error::other)?;
        let path = self.dir.join("tmp").join(hex(&name));
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
        Ok((tokio::fs::File::from_std(file), Incoming { path, kept: false }))
    }

    /// Moves a complete upload into place durably: a power cut must not keep the row without the file.
    pub fn keep(&self, mut incoming: Incoming, blob: &Stored) -> io::Result<()> {
        std::fs::File::open(&incoming.path)?.sync_all()?;
        let path = self.path(blob);
        let shard = path.parent().unwrap_or(&self.dir);
        let new_shard = !shard.exists();
        std::fs::create_dir_all(shard)?;
        std::fs::rename(&incoming.path, &path)?;
        incoming.kept = true;
        sync_dir(shard)?;
        if new_shard {
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    /// Opens a blob of `size` bytes; none when the file is not there or not whole.
    pub async fn read(&self, blob: &Stored, size: u64) -> Option<tokio::fs::File> {
        let file = tokio::fs::File::open(self.path(blob)).await.ok()?;
        (file.metadata().await.ok()?.len() == size).then_some(file)
    }

    /// Whether a blob's file is in place.
    pub fn has(&self, blob: &Stored) -> bool {
        self.path(blob).is_file()
    }

    pub fn remove(&self, blob: &Stored) {
        let _ = std::fs::remove_file(self.path(blob));
    }

    /// Removes files the database does not know, and old uploads in `tmp/`; files are listed before rows are read.
    pub fn sweep(&self, db: &Db) -> io::Result<usize> {
        let mut files = Vec::new();
        for shard in std::fs::read_dir(&self.dir)? {
            let shard = shard?;
            if shard.file_name() == "tmp" || !shard.file_type()?.is_dir() {
                continue;
            }
            for file in std::fs::read_dir(shard.path())? {
                files.push(file?.path());
            }
        }
        let known: HashSet<Stored> = db.blob_ids().map_err(io::Error::other)?.into_iter().collect();
        let mut removed = 0;
        for path in files {
            let blob = path.file_name().and_then(|n| n.to_str()).and_then(stored_of);
            if blob.is_none_or(|blob| !known.contains(&blob)) && std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        for file in std::fs::read_dir(self.dir.join("tmp"))? {
            let file = file?;
            let old = file.metadata()?.modified()?.elapsed().is_ok_and(|age| age > TMP_KEPT);
            if old && std::fs::remove_file(file.path()).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }
}

/// A GET slot taken (`Db::take_blob_get`): `done(complete)` when dropped, on a blocking thread.
pub struct Taken {
    done: Option<Box<dyn FnOnce(bool) + Send>>,
    complete: bool,
}

impl Taken {
    pub fn new(done: impl FnOnce(bool) + Send + 'static) -> Self {
        Taken { done: Some(Box::new(done)), complete: false }
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let complete = self.complete;
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => drop(runtime.spawn_blocking(move || done(complete))),
                Err(_) => done(complete),
            }
        }
    }
}

/// A blob's bytes as read: a fetch counts once its last chunk is handed on, one cut off before gives it back.
pub struct Counted<S> {
    inner: S,
    left: u64,
    taken: Taken,
}

impl<S> Counted<S> {
    pub fn new(inner: S, size: u64, taken: Taken) -> Self {
        Counted { inner, left: size, taken }
    }
}

impl<S: Stream<Item = io::Result<Bytes>> + Unpin> Stream for Counted<S> {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let polled = std::task::ready!(Pin::new(&mut self.inner).poll_next(cx));
        if let Some(Ok(chunk)) = &polled {
            self.left = self.left.saturating_sub(chunk.len() as u64);
            // Handed on as it is returned: from here the fetch is complete.
            self.taken.complete = self.left == 0;
        }
        Poll::Ready(polled)
    }
}

/// "Later": another upload of the id is under way (spec 4.3).
fn under_way() -> Refusal {
    failed(StatusCode::SERVICE_UNAVAILABLE, "upload")
}

/// The outcome of storing a blob's row, as the route answers it.
fn refused(put: &BlobPut) -> Option<Refusal> {
    match put {
        BlobPut::Stored => None,
        BlobPut::Taken => Some(refuse(StatusCode::CONFLICT)),
        // Not "there" yet: a 409 would tell the uploader it is, and its message would name a blob nobody can fetch.
        BlobPut::Unfinished => Some(under_way()),
        BlobPut::Quota => Some(refuse(StatusCode::TOO_MANY_REQUESTS)),
        BlobPut::Full => Some(failed(StatusCode::INSUFFICIENT_STORAGE, "media-full")),
        BlobPut::DeviceGone => Some(refuse(StatusCode::GONE)),
    }
}

/// A directory's entries on the disk (a file moved or made in it).
fn sync_dir(dir: &std::path::Path) -> io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

// ---- routes ----

/// The longest an upload may take: a whole blob over a slow line, and no longer.
const UPLOAD_TIME: Duration = Duration::from_secs(300);

/// A signed upload admitted before its body comes: its signer and quota, the id's claim, its place among the uploads,
/// its room and its file. Let go in the other order, so with the claim everything is (`Blobs::claim`).
type Admitted =
    (crate::request::Signed, crate::db::BlobQuota, Claim, Slot<'static>, Reserved, tokio::fs::File, Incoming);

/// What a signed upload is checked for before its body is taken (spec 4.3).
async fn admit_upload(
    hub: &Arc<crate::Hub>,
    id: BlobId,
    size: u64,
    fetches: u32,
    body_hash: [u8; 32],
    device: crate::request::Signed,
) -> Res<Admitted> {
    let app = &device.app.config;
    let most = if app.add_devices { limits::MAX_BLOB_FETCHES } else { limits::MAX_BLOB_FETCHES_ONE_DEVICE };
    if fetches > most && !is_open(fetches) {
        return Err(bad());
    }
    // Held before the body comes (spec 4.3).
    let claim = hub.blobs.claim(id, (device.device_id, body_hash)).await.ok_or_else(under_way)?;
    let (device, quota) = hub
        .blocking(move |hub| {
            // The operator's bot accounts upload without a quota of their own (only the disk's room holds them).
            let quota = match hub.bot(&device.user_id) {
                Some(_) => crate::config::Limits::unlimited().blob_quota(),
                None => device.app.config.limits.blob_quota(),
            };
            // One app's blobs at its `totals.blob_bytes`: no more of its uploads, whatever the others leave free.
            if let Some(most) = device.app.config.total_blob_bytes {
                if hub.db.blob_bytes_of(device.app.name())?.saturating_add(size) > most {
                    return Err(failed(StatusCode::INSUFFICIENT_STORAGE, "app-full"));
                }
            }
            Ok::<_, Refusal>((device, quota))
        })
        .await??;
    let state = match hub.db.blob_ready_state(&id).await {
        // While a member is out of reach Murmur cannot tell "none" (an incomplete lookup) and no new photo would go
        // up. The put below refuses an id that is there (409); an earlier copy only on the absent node is the same
        // device's same upload.
        Err(error) if hub.db.murm.is_some() && error.to_string().contains("incomplete row lookup") => None,
        state => state?,
    };
    match state {
        Some(true) => return Err(refuse(StatusCode::CONFLICT)),
        // Another upload of it is not done: "later", not "there" (spec 4.3).
        Some(false) => return Err(under_way()),
        None => {}
    }
    // A few uploads of one user at once, no more: none can hold the room of everyone's.
    let slot = hub.blobs.uploading(device.user_id).ok_or_else(|| refuse(StatusCode::TOO_MANY_REQUESTS))?;
    let user = device.user_id;
    let (room, file, incoming) = hub
        .blocking(move |hub| {
            if !hub.db.blob_quota_left(&user, size, now_ms(), &quota)? {
                return Err(refuse(StatusCode::TOO_MANY_REQUESTS));
            }
            let room = hub.blobs.reserve(size, || hub.db.blobs_stored())?;
            let room = room.ok_or_else(|| failed(StatusCode::INSUFFICIENT_STORAGE, "media-full"))?;
            let (file, incoming) = hub.blobs.incoming().map_err(|error| {
                eprintln!("oy: blob upload: {error}");
                failed(StatusCode::INTERNAL_SERVER_ERROR, "file")
            })?;
            Ok::<_, Refusal>((room, file, incoming))
        })
        .await??;
    Ok((device, quota, claim, slot, room, file, incoming))
}

/// The rest of a refused upload's body, read and dropped: up to the `size` it announced, within `time`. Its answer
/// then comes after the whole request, on a connection that stays open, as a proxy in front expects.
async fn drained(body: axum::body::Body, size: u64, time: Duration) {
    use futures_util::StreamExt;
    let mut stream = body.into_data_stream();
    let read = async {
        let mut got = 0u64;
        while let Some(Ok(chunk)) = stream.next().await {
            got += chunk.len() as u64;
            if got >= size {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(time, read).await;
}

/// `PUT /v1/blobs/{id}?fetches=n`: signed by its body's hash, checked before the body is taken, kept only if it holds.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn put_blob(
    State(hub): Hubs,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Body,
) -> Res<StatusCode> {
    use futures_util::StreamExt;
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let announced: Option<u64> = header(&headers, CONTENT_LENGTH).and_then(|v| v.parse().ok());
    let checked: Res<_> = async {
        let id: BlobId = path_id(&id)?;
        let size = announced.ok_or_else(|| refuse(StatusCode::LENGTH_REQUIRED))?;
        if size > limits::MAX_BLOB_LEN as u64 {
            return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE));
        }
        // A ChaCha20-Poly1305 ciphertext has its 16-byte tag at least.
        if size < 16 {
            return Err(bad());
        }
        // As many as the devices it can go to: while each account has one device, a group's and room (spec 4.3).
        // Bounded before the signature as always (an unsigned request out of bounds is 400, not 401), by the app the
        // request names; then again by the signer's app (below): the app a request names may be none (`yo`).
        let named = hub.request_app(&headers)?;
        let most =
            if named.config.add_devices { limits::MAX_BLOB_FETCHES } else { limits::MAX_BLOB_FETCHES_ONE_DEVICE };
        let fetches: u32 = match query::<u8>(&uri, "open") {
            Some(1) => limits::OPEN_BLOB,
            _ => query(&uri, "fetches").filter(|n| (1..=most).contains(n)).ok_or_else(bad)?,
        };
        let body_hash: [u8; 32] = header(&headers, HEADER_BODY_HASH).and_then(b64_array).ok_or_else(bad)?;
        let device = hub.blocking(move |hub| hub.authenticate_hash(&method, &uri, &headers, &body_hash)).await??;
        Ok((id, size, fetches, body_hash, device))
    }
    .await;
    // Refused before the signature holds (no length, too large, out of bounds, not signed by a device): answered
    // after the body as well (`Blobs::after_refusal`), else the proxy in front answers 502 in place of it.
    let (id, size, fetches, body_hash, device) = match checked {
        Ok(checked) => checked,
        Err(refusal) => {
            hub.blobs.after_refusal(announced, body).await;
            return Err(refusal);
        }
    };
    // Signed: from here a refusal takes the rest of the body first (`drained`). Answered while the body still came,
    // the connection was closed under it, and Cloudflare's tunnel answered 502 in its place: the app never saw its 409
    // ("there already", after a lost answer) and sent the same upload again, and again.
    // Within a budget of their own (`Blobs::draining`): a refused upload holds no upload's place meanwhile.
    let user = device.user_id;
    let admitted = admit_upload(&hub, id, size, fetches, body_hash, device).await;
    let (device, quota, claim, _slot, room, mut file, incoming) = match admitted {
        Ok(admitted) => admitted,
        Err(refusal) => {
            if let Some(_place) = hub.blobs.draining(user) {
                drained(body, size, UPLOAD_TIME).await;
            }
            return Err(refusal);
        }
    };
    let failed = |error: std::io::Error| {
        eprintln!("oy: blob upload: {error}");
        failed(StatusCode::INTERNAL_SERVER_ERROR, "file")
    };
    let taken = async {
        let mut stream = body.into_data_stream();
        let mut hash = sha2::Sha256::new();
        let mut got = 0u64;
        // A write that failed (the disk full) ends the upload after its body, as a refusal does (`drained`).
        let mut unwritten = None;
        while let Some(chunk) = stream.next().await {
            // The client went away, or sent something that is no body.
            let chunk = chunk.map_err(|_| bad())?;
            claim.heard();
            got += chunk.len() as u64;
            if got > size {
                return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE));
            }
            if unwritten.is_none() {
                hash.update(&chunk);
                unwritten = file.write_all(&chunk).await.err();
            }
        }
        if let Some(error) = unwritten {
            return Err(failed(error));
        }
        file.flush().await.map_err(failed)?;
        if got != size || <[u8; 32]>::from(hash.finalize()) != body_hash {
            return Err(bad());
        }
        Ok(())
    };
    tokio::select! {
        taken = tokio::time::timeout(UPLOAD_TIME, taken) => taken.map_err(|_| refuse(StatusCode::REQUEST_TIMEOUT))??,
        // Silent, and the same came again: what it holds is that one's now.
        () = claim.ended() => return Err(under_way()),
    }
    drop(file);
    if !claim.whole() {
        return Err(under_way());
    }

    let turn = hub.blobs.storing(id).await.ok_or_else(under_way)?;
    // The same upload on another connection was first. Not to be told now: the put below refuses one that is there.
    if matches!(hub.db.blob_ready_state(&id).await, Ok(Some(true))) {
        return Err(refuse(StatusCode::CONFLICT));
    }
    // The room is held until the blob's row counts it.
    let stored_at = now_ms();
    if let Some(store) = &hub.db.murm {
        // Retired (or its account deleted) while the body came: gone, as on the SQLite path, not a 500.
        let from_node: String = rusqlite::OptionalExtension::optional(hub.db.conn().query_row(
            "SELECT home_node FROM account_device WHERE id=? AND user_id=?",
            rusqlite::params![device.device_id, device.user_id],
            |r| r.get(0),
        ))?
        .ok_or_else(|| refuse(StatusCode::GONE))?;
        let meta = BlobMeta {
            from_node,
            hash_node: store.hash_node(&id)?,
            size,
            recipients: fetches,
            created_at: stored_at,
            user_id: hex(&device.user_id),
        };
        if let Err(error) = store.put_file_blob(&id, &meta, incoming.path.clone()).await {
            if error.to_string().contains("upload quota exceeded") {
                // A non-home first holder can have accepted this upload before the home veto. Taking it back
                // can fail (a holder out of reach): the answer stays 429, the copy goes with its time.
                let taken_back = async {
                    if store.find_blob(&id).await?.as_ref() == Some(&meta) {
                        store.delete_found("message_blob", &hex(&id)).await?;
                    }
                    Ok::<_, rusqlite::Error>(())
                };
                if let Err(error) = taken_back.await {
                    eprintln!("oy: taking back an upload over quota: {error}");
                }
                return Err(refuse(StatusCode::TOO_MANY_REQUESTS));
            }
            if error.to_string().contains("immutable row ID conflict") {
                return Err(refuse(StatusCode::CONFLICT));
            }
            return Err(error.into());
        }
        hub.count_upload(&device.user_id, size);
        return Ok(StatusCode::CREATED);
    }
    hub.blocking(move |hub| {
        let (_room, _turn) = (room, turn);
        let total = device.app.config.total_blob_bytes;
        let put = hub.db.put_blob_within(&device.device_id, &id, size, fetches, stored_at, &quota, total)?;
        if let Some(refusal) = refused(&put) {
            return Err(refusal);
        }
        if let Err(error) = hub.blobs.keep(incoming, &(id, stored_at)) {
            let _ = hub.db.delete_blob(&id);
            return Err(failed(error));
        }
        // Handed out from now on. Left not ready (a crash just before), it goes at the next start or within the hour.
        match hub.db.blob_ready(&id, stored_at) {
            Ok(true) => {
                hub.count_upload(&device.user_id, size);
                Ok(StatusCode::CREATED)
            }
            // Its row went meanwhile (the account deleted while it came): no file left behind, and no 201.
            Ok(false) => {
                hub.blobs.remove(&(id, stored_at));
                Err(refuse(StatusCode::NOT_FOUND))
            }
            Err(error) => {
                let _ = hub.db.delete_blob(&id);
                hub.blobs.remove(&(id, stored_at));
                Err(error.into())
            }
        }
    })
    .await?
}

/// `GET /v1/blobs/{id}`, anonymous: spends only the GET budget; a cut-off stream gives it back (`Taken`).
pub(crate) async fn get_blob(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Res<Response> {
    let app = hub.limit_anonymous(peer, &headers)?;
    let id: BlobId = path_id(&id)?;
    // Its retention is its uploader's app's, the one the request names (else none such): `owned`.
    let ttl = app.config.limits.blob_ttl_days * DAY_MS;
    if let Some(store) = &hub.db.murm {
        let key = hex(&id);
        let meta = store.find_blob(&id).await?.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
        if !owned(&hub, &app, &meta)? || meta.created_at < now_ms().saturating_sub(ttl) {
            return Err(refuse(StatusCode::NOT_FOUND));
        }
        // Fetched by all it was for (view once): gone, even while a copy waits for its tombstone or release.
        if store.blob_taken(&key, &meta).await? {
            return Err(refuse(StatusCode::NOT_FOUND));
        }
        let preferred = store.handle.members().into_iter().find(|m| m.name == meta.hash_node).map(|m| m.id);
        let file =
            store.handle.open_stray_file_from("message_blob", &key, preferred).await.map_err(|error| {
                match error.kind() {
                    io::ErrorKind::NotFound => refuse(StatusCode::NOT_FOUND),
                    io::ErrorKind::ConnectionRefused => failed(StatusCode::SERVICE_UNAVAILABLE, "mesh"),
                    _ => Refusal::from(crate::murmur::sql_err(error)),
                }
            })?;
        let counter = hub.clone();
        let taken = Taken::new(move |complete| {
            if complete {
                counter.count(crate::Event::MediaOut, 1);
            }
        });
        let stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
        return Ok(octets(meta.size, axum::body::Body::from_stream(Counted::new(stream, meta.size, taken))));
    }
    let name = app.name().to_owned();
    let taking = hub
        .blocking(move |hub| -> Res<_> {
            if hub.db.blob_app(&id)?.is_some_and(|owner| owner != name) {
                return Ok(None);
            }
            Ok(hub.db.take_blob_get(&id, now_ms(), ttl)?)
        })
        .await??;
    let (size, created_at) = taking.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
    let counter = hub.clone();
    let taken = Taken::new(move |complete| match complete {
        true => counter.count(crate::Event::MediaOut, 1),
        false => drop(counter.db.return_blob_get(&id, created_at)),
    });
    let file = hub.blobs.read(&(id, created_at), size).await.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
    let stream = Counted::new(tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024), size, taken);
    Ok(octets(size, axum::body::Body::from_stream(stream)))
}

/// Whether `GET /v1/blobs/{id}` would serve the blob now, for the app the request names: checked when a ticket for it
/// is asked inside OHTTP (spec 4.1), so "gone" is the hub's answer, never one of the direct transfer. Spends nothing.
pub(crate) async fn fetchable(hub: &crate::Hub, app: &crate::apps::App, id: &BlobId) -> rusqlite::Result<bool> {
    let ttl = app.config.limits.blob_ttl_days * DAY_MS;
    let cutoff = now_ms().saturating_sub(ttl);
    if let Some(store) = &hub.db.murm {
        let Some(meta) = store.find_blob(id).await? else { return Ok(false) };
        if !owned(hub, app, &meta)? || meta.created_at < cutoff {
            return Ok(false);
        }
        return Ok(!store.blob_taken(&hex(id), &meta).await?);
    }
    if hub.db.blob_app(id)?.is_some_and(|owner| owner != app.name()) {
        return Ok(false);
    }
    hub.db.blob_fetchable(id, cutoff)
}

/// `DELETE /v1/blobs/{id}`, anonymous like GET: one fetch stored for good; the last removes the blob.
pub(crate) async fn delete_blob(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Res<StatusCode> {
    let app = hub.limit_anonymous(peer, &headers)?;
    let id: BlobId = path_id(&id)?;
    let ttl = app.config.limits.blob_ttl_days * DAY_MS;
    // One that is no tag is refused, never counted as an acknowledgement without.
    let tag: Option<[u8; 16]> = match header(&headers, HEADER_BLOB_ACK) {
        Some(text) => Some(b64_array(text).ok_or_else(bad)?),
        None => None,
    };

    if let Some(store) = &hub.db.murm {
        if headers.contains_key(oyip::net::request::HEADER_DEVICE) {
            hub.authenticate(&Method::DELETE, &uri, &headers, &[])?;
        }
        // Another app's blob is none to this one: nothing marked.
        if let Some(meta) = store.find_blob(&id).await?.filter(|meta| owned(&hub, &app, meta).unwrap_or(false)) {
            let key = hex(&id);
            store.mark_done(&key, &meta, tag).await?;
            // The fetch counts from here: whatever fails now, the answer is 204. A 503 would make the app send the
            // DELETE again, and that one would count as another recipient's fetch (a photo gone before they saw
            // it). What is left is finished by `Db::settle_cleanups`.
            if let Err(error) = store.finish_blob_delete(&key, &meta).await {
                eprintln!("oy: delete of blob {key} left for later: {error}");
                if let Err(error) = hub.db.owe_blob(&id, now_ms()) {
                    eprintln!("oy: noting blob {key} for later: {error}");
                }
            }
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    let name = app.name().to_owned();
    hub.blocking(move |hub| -> Res<()> {
        if hub.db.blob_app(&id)?.is_some_and(|owner| owner != name) {
            return Ok(());
        }
        if let Some(created_at) = hub.db.ack_blob(&id, tag.as_ref(), now_ms(), ttl)? {
            hub.blobs.remove(&(id, created_at));
        }
        Ok(())
    })
    .await??;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/blobs/{id}?fetches=n`, signed by the uploader: how many fetches an open blob is for in all. From then on it
/// goes with the last of them, at once if they are all there; never named, it stays for its time.
pub(crate) async fn close_blob(
    State(hub): Hubs,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Res<StatusCode> {
    let id: BlobId = path_id(&id)?;
    let fetches: u32 = query(&uri, "fetches").filter(|n| *n <= limits::MAX_BLOB_FETCHES).ok_or_else(bad)?;
    let device = hub.blocking(move |hub| hub.authenticate(&method, &uri, &headers, &body)).await??;
    let ttl = device.app.config.limits.blob_ttl_days * DAY_MS;
    if let Some(store) = &hub.db.murm {
        let user = hex(&device.user_id);
        let meta = store.find_blob(&id).await?;
        let meta = meta
            .filter(|meta| meta.user_id == user && meta.created_at >= now_ms().saturating_sub(ttl))
            .ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
        let key = hex(&id);
        if !is_open(meta.recipients) || store.is_closed(&key).await? {
            return Err(refuse(StatusCode::CONFLICT));
        }
        store.mark(&key, &meta, &format!("{FINAL}{fetches}")).await?;
        // Named from here, whatever fails now: as an acknowledgement (`delete_blob`).
        if let Err(error) = store.finish_blob_delete(&key, &meta).await {
            eprintln!("oy: delete of blob {key} left for later: {error}");
            if let Err(error) = hub.db.owe_blob(&id, now_ms()) {
                eprintln!("oy: noting blob {key} for later: {error}");
            }
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    hub.blocking(move |hub| match hub.db.close_blob(&id, &device.user_id, fetches, now_ms(), ttl)? {
        BlobClose::Unknown => Err(refuse(StatusCode::NOT_FOUND)),
        BlobClose::NotOpen => Err(refuse(StatusCode::CONFLICT)),
        BlobClose::Closed => Ok(StatusCode::NO_CONTENT),
        BlobClose::Gone(created_at) => {
            hub.blobs.remove(&(id, created_at));
            Ok(StatusCode::NO_CONTENT)
        }
    })
    .await?
}

/// Whether a blob is `app`'s: its uploader's account is of it (an uploader gone: whoever asks, until the blob goes).
fn owned(hub: &crate::Hub, app: &crate::apps::App, meta: &BlobMeta) -> rusqlite::Result<bool> {
    let Some(user) = unhex(&meta.user_id) else { return Ok(false) };
    Ok(hub.db.app_of_user(&user)?.is_none_or(|owner| owner == app.name()))
}

#[derive(PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct BlobMeta {
    pub from_node: String,
    pub hash_node: String,
    pub recipients: u32,
    pub user_id: String,
    pub created_at: u64,
    pub size: u64,
}

impl crate::murmur::Store {
    pub(crate) async fn put_file_blob(&self, id: &BlobId, meta: &BlobMeta, path: PathBuf) -> rusqlite::Result<()> {
        let row = murmur::Row {
            id: hex(id),
            value: serde_json::to_string(meta).map_err(crate::murmur::sql_err)?,
            blob: None,
        };
        self.handle
            .put_stray_reader(
                "message_blob",
                row,
                tokio::fs::File::open(path).await.map_err(crate::murmur::sql_err)?,
                &[&meta.from_node, &meta.hash_node],
            )
            .await
            .map_err(crate::murmur::sql_err)
    }

    pub(crate) async fn find_blob(&self, id: &BlobId) -> rusqlite::Result<Option<BlobMeta>> {
        let key = hex(id);
        let preferred = self.hash_node(id)?;
        let row =
            self.handle.get_stray_from("message_blob", &key, &[&preferred]).await.map_err(crate::murmur::sql_err)?;
        row.map(|row| serde_json::from_str(&row.value).map_err(crate::murmur::sql_err)).transpose()
    }

    /// Whether every fetch the blob was uploaded for has been acknowledged (its `blob_done` markers): asked at the
    /// markers' holders and here, where an ACK just taken may still wait for its parity copies.
    pub(crate) async fn blob_taken(&self, key: &str, meta: &BlobMeta) -> rusqlite::Result<bool> {
        let args = [murmur::Value::Text(key.to_owned())];
        let most = marks_needed(meta.recipients);
        let hints = [meta.from_node.as_str(), meta.hash_node.as_str(), self.node_id()];
        let ask = async |hints: &[&str]| {
            self.handle
                .query_stray("blob_done", "blob_id=?", &args, "id", most, hints)
                .await
                .map_err(crate::murmur::sql_err)
        };
        let mut page = ask(&hints).await?;
        if !page.complete {
            page = ask(&[]).await?;
        }
        Ok(all_fetched(meta.recipients, page.rows.iter().map(|row| row.id.as_str())))
    }

    /// Whether an open blob's number was named, as far as the hubs in reach know (its mark is the first).
    async fn is_closed(&self, key: &str) -> rusqlite::Result<bool> {
        let page = self
            .handle
            .query_stray("blob_done", "blob_id=?", &[key.to_owned().into()], "id", 1, &[])
            .await
            .map_err(crate::murmur::sql_err)?;
        Ok(page.rows.first().is_some_and(|row| row.id.contains(FINAL)))
    }

    /// Stores one fetch's marker (`blob_done`): from then on that fetch counts, one with the same `tag` once.
    async fn mark_done(&self, key: &str, meta: &BlobMeta, tag: Option<[u8; 16]>) -> rusqlite::Result<()> {
        let tag = match tag {
            Some(tag) => tag,
            None => {
                let mut nonce = [0; 16];
                getrandom::fill(&mut nonce).map_err(crate::murmur::sql_err)?;
                nonce
            }
        };
        self.mark(key, meta, &hex(&tag)).await
    }

    /// Stores a blob's marker `{key}/{mark}`; the same one again is the one that is there.
    async fn mark(&self, key: &str, meta: &BlobMeta, mark: &str) -> rusqlite::Result<()> {
        let value = serde_json::json!({"from_node":meta.from_node,"hash_node":meta.hash_node,
            "blob_id":key,"created_at":meta.created_at});
        self.handle
            .put_stray(
                "blob_done",
                murmur::Row { id: format!("{key}/{mark}"), value: value.to_string(), blob: None },
                &[&meta.from_node, &meta.hash_node],
            )
            .await
            .map_err(crate::murmur::sql_err)
    }

    /// Deletes the blob everywhere once all its fetches are marked. `Ok` when it is gone or still has fetches to
    /// come; an error when that cannot be told or done now (a holder out of reach, a count Murmur marks incomplete),
    /// so that it is tried again: no later DELETE may come, and a holder's own `finish_blob` releases only its
    /// copy, and only once every marker reached it.
    pub(crate) async fn finish_blob_delete(&self, key: &str, meta: &BlobMeta) -> rusqlite::Result<()> {
        let most = marks_needed(meta.recipients);
        if most > 1 {
            let page = self
                .handle
                .query_stray("blob_done", "blob_id=?", &[key.to_owned().into()], "id", most, &[])
                .await
                .map_err(crate::murmur::sql_err)?;
            if !all_fetched(meta.recipients, page.rows.iter().map(|row| row.id.as_str())) {
                return match page.complete {
                    true => Ok(()),
                    false => Err(crate::murmur::sql_err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "incomplete count of the blob's fetches",
                    ))),
                };
            }
        }
        let holders = self.holder_ids(&[&meta.from_node, &meta.hash_node]);
        match self.handle.delete_stray_on("message_blob", key, &holders).await {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(crate::murmur::sql_err(error)),
            _ => Ok(()),
        }
    }

    pub(crate) fn watch_blob_acks(&self) -> rusqlite::Result<()> {
        let mut acks = self.handle.subscribe("blob_done");
        let mut files = self.handle.subscribe("message_blob");
        let mut db = self.read()?;
        let node = self.handle.clone();
        self.spawn(async move {
            let mut rescan = true;
            loop {
                if rescan {
                    if let Err(e) = reconcile_acks(&mut db, &node) {
                        eprintln!("oy: reconciling blob acknowledgements: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                    rescan = false;
                }
                let event = tokio::select! {
                    result = acks.recv() => result,
                    result = files.recv() => result,
                };
                match event {
                    Ok(e) if e.kind == murmur::RowEventKind::Inserted => {
                        let key = e.id.split('/').next().unwrap_or(&e.id);
                        if let Err(error) = finish_blob(&mut db, &node, key) {
                            eprintln!("oy: finishing blob: {error}");
                            rescan = true;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => rescan = true,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    _ => {}
                }
            }
        });
        Ok(())
    }

    pub(crate) async fn clear_user_blobs(&self, user: &UserId) -> rusqlite::Result<()> {
        loop {
            let page = self
                .handle
                .query_stray("message_blob", "user_id=?", &[hex(user).into()], "id", 128, &[])
                .await
                .map_err(crate::murmur::sql_err)?;
            if page.rows.is_empty() {
                return crate::db::cleared(page.complete);
            }
            for row in page.rows {
                self.delete_found("message_blob", &row.id).await?;
            }
        }
    }

    /// Releases this holder's expired copies. One Murmur holds back for now ("handover pending" while this node hands
    /// over its rows, a delivery still owed: `WouldBlock`) stays for the next prune; the rest go on past it.
    /// Blobs, and their fetches' marks, past their app's time (`cutoffs`: an app's name and its cutoff, ms; an
    /// uploader gone, or an app not named: `earliest`).
    pub(crate) fn prune_files(&self, cutoffs: &[(&str, u64)], earliest: u64) -> rusqlite::Result<()> {
        let db = self.read()?;
        let latest = cutoffs.iter().map(|(_, at)| *at).max().unwrap_or(earliest);
        let cutoff_of = |app: Option<&str>| {
            app.and_then(|app| cutoffs.iter().find(|(name, _)| *name == app)).map_or(earliest, |(_, at)| *at)
        };
        for table in ["message_blob", "blob_done"] {
            // A fetch's mark by its blob's app; a blob's by its uploader's.
            let owner = match table {
                "message_blob" => "t.user_id",
                _ => "(SELECT b.user_id FROM stray.message_blob b WHERE b.id = t.blob_id)",
            };
            let mut expired = db.prepare(&format!(
                "SELECT t.id, t.created_at, a.app FROM stray.{table} t LEFT JOIN account a ON a.id = unhex({owner})
                 WHERE t.created_at<? AND t.id>? ORDER BY t.id LIMIT 1024"
            ))?;
            let (mut after, mut held) = (String::new(), 0usize);
            loop {
                let rows = expired
                    .query_map(rusqlite::params![latest, after], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?, r.get::<_, Option<String>>(2)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let Some(last) = rows.last().map(|(id, _, _)| id.clone()) else { break };
                let ids = rows.into_iter().filter(|(_, at, app)| *at < cutoff_of(app.as_deref())).map(|(id, _, _)| id);
                for id in ids {
                    match self.handle.forget_local(table, &id) {
                        Ok(()) => {}
                        Err(error) if held_back(&error) => held += 1,
                        Err(error) => return Err(crate::murmur::sql_err(error)),
                    }
                }
                after = last;
            }
            if held > 0 {
                eprintln!("oy: {held} expired {table} copies held back by Murmur (a handover): the next prune");
            }
        }
        Ok(())
    }
}
/// Murmur's "not now" for releasing a local copy (`forget_local`): a handover or a delivery still pending.
fn held_back(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
}

fn reconcile_acks(db: &mut rusqlite::Connection, node: &murmur::Node) -> rusqlite::Result<()> {
    let mut cursor = String::new();
    loop {
        let keys = db
            .prepare("SELECT id FROM stray.message_blob WHERE id>? AND EXISTS (SELECT 1 FROM stray.blob_done WHERE blob_id=message_blob.id) ORDER BY id LIMIT 128")?
            .query_map([&cursor], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if keys.is_empty() {
            return Ok(());
        }
        for key in keys {
            finish_blob(db, node, &key)?;
            cursor = key;
        }
    }
}

fn finish_blob(db: &mut rusqlite::Connection, node: &murmur::Node, key: &str) -> rusqlite::Result<()> {
    let recipients: Option<u32> = rusqlite::OptionalExtension::optional(
        db.prepare_cached("SELECT recipients FROM stray.message_blob WHERE id=?1")?.query_row([key], |r| r.get(0)),
    )?;
    let Some(recipients) = recipients else { return Ok(()) };
    let marks = db
        .prepare_cached("SELECT id FROM stray.blob_done WHERE blob_id=?1 ORDER BY id LIMIT ?2")?
        .query_map(rusqlite::params![key, marks_needed(recipients) as i64], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if all_fetched(recipients, marks.iter().map(String::as_str)) {
        match node.forget_local("message_blob", key) {
            // Held back while this node hands over its rows: its file goes with the handover or its time.
            Err(error) if held_back(&error) => {}
            result => result.map_err(crate::murmur::sql_err)?,
        }
    }
    // A first-copy ACK can still be queued for parity here. Keep markers until retention
    // so a slower holder can receive them even after this node released its file.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    /// An open blob is done once its number is named and reached, in whichever order; any other by its count alone.
    #[test]
    fn an_open_blob_is_done_once_its_number_is_named_and_reached() {
        let done = |recipients, marks: &[&str]| all_fetched(recipients, marks.iter().copied());
        assert!(!done(limits::OPEN_BLOB, &["ab/01", "ab/02"]), "not named");
        assert!(!done(limits::OPEN_BLOB, &["ab/+3", "ab/01", "ab/02"]));
        assert!(done(limits::OPEN_BLOB, &["ab/+2", "ab/01", "ab/02"]));
        assert!(done(limits::OPEN_BLOB, &["ab/+0"]), "for nobody");
        assert!(!done(limits::OPEN_BLOB, &["ab/+1", "ab/+2", "ab/01"]), "named twice: the larger");
        assert!(done(2, &["ab/01", "ab/02"]) && !done(2, &["ab/01"]) && !done(0, &[]));
        assert!(FINAL < '0', "read first, however many acknowledge");
        assert!(limits::OPEN_BLOB as usize > marks_needed(limits::OPEN_BLOB), "never reached on a hub from before");
    }

    /// A fetch of three chunks, which records how it ended.
    fn counted(
        ended: Arc<Mutex<Vec<bool>>>,
    ) -> Counted<futures_util::stream::Iter<std::vec::IntoIter<io::Result<Bytes>>>> {
        let items: Vec<io::Result<Bytes>> = (0..3).map(|_| Ok(Bytes::from(vec![0u8; 1000]))).collect();
        Counted::new(
            futures_util::stream::iter(items),
            3000,
            Taken::new(move |complete| ended.lock().unwrap().push(complete)),
        )
    }

    async fn poll_once<S: Stream + Unpin>(stream: &mut S) -> Poll<Option<S::Item>> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *stream).poll_next(cx))).await
    }

    async fn ended_as(ended: &Mutex<Vec<bool>>, count: usize) -> Vec<bool> {
        while ended.lock().unwrap().len() < count {
            tokio::task::yield_now().await;
        }
        ended.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn a_fetch_counts_once_its_last_chunk_is_handed_on() {
        let ended = Arc::new(Mutex::new(Vec::new()));
        let mut stream = counted(ended.clone());
        stream.next().await.unwrap().unwrap();
        stream.next().await.unwrap().unwrap();
        drop(stream); // cut off
        assert_eq!(ended_as(&ended, 1).await, [false], "given back");
        let mut stream = counted(ended.clone());
        for _ in 0..3 {
            stream.next().await.unwrap().unwrap();
        }
        drop(stream); // as the server does after the last byte
        assert_eq!(ended_as(&ended, 2).await, [false, true], "counted");
        let mut stream = counted(ended.clone());
        for _ in 0..3 {
            stream.next().await.unwrap().unwrap();
        }
        assert!(stream.next().await.is_none());
        drop(stream);
        assert_eq!(ended_as(&ended, 3).await, [false, true, true], "once");
    }

    /// The last chunk was held back while the fetch was counted: cut off then, it counted (the blob deleted after its
    /// last fetch) though the last chunk never went. Now a fetch counts only once its last chunk is handed on.
    #[tokio::test]
    async fn a_fetch_cut_off_at_its_last_chunk_is_given_back() {
        let ended = Arc::new(Mutex::new(Vec::new()));
        let mut stream = counted(ended.clone());
        stream.next().await.unwrap().unwrap();
        stream.next().await.unwrap().unwrap();
        let handed = matches!(poll_once(&mut stream).await, Poll::Ready(Some(Ok(_))));
        drop(stream); // cut off right after the last chunk was asked for
        assert_eq!(ended_as(&ended, 1).await, [handed], "counted only if it was handed on");
        // A last chunk not read yet when cut off: given back.
        let first: Vec<io::Result<Bytes>> = vec![Ok(Bytes::from(vec![0u8; 1000]))];
        let inner = futures_util::stream::iter(first).chain(futures_util::stream::pending());
        let mut stream = Counted::new(inner, 2000, {
            let ended = ended.clone();
            Taken::new(move |complete| ended.lock().unwrap().push(complete))
        });
        stream.next().await.unwrap().unwrap();
        assert!(poll_once(&mut stream).await.is_pending());
        drop(stream);
        assert_eq!(ended_as(&ended, 2).await, [handed, false]);
    }

    #[test]
    fn a_user_has_a_few_uploads_at_once() {
        let blobs = Blobs::open(&crate::config::BlobConfig::for_tests()).unwrap();
        let held: Vec<Slot<'_>> = (0..UPLOADS_PER_USER).map(|_| blobs.uploading([1; 16]).unwrap()).collect();
        assert!(blobs.uploading([1; 16]).is_none());
        assert!(blobs.uploading([2; 16]).is_some(), "another user's are their own");
        drop(held);
        assert!(blobs.uploading([1; 16]).is_some());
        assert!(blobs.uploads.lock().unwrap().len() <= 1);
        let _ = std::fs::remove_dir_all(blobs.dir());
    }

    #[tokio::test]
    async fn an_id_is_held_by_two_uploads_at_most() {
        let blobs = Arc::new(Blobs::open(&crate::config::BlobConfig::for_tests()).unwrap());
        let (ann, ben, other) = (([1; 16], [1; 32]), ([2; 16], [1; 32]), ([1; 16], [2; 32]));
        let claim = blobs.claim([7; 16], ann).await.expect("free");
        let beside = blobs.claim([7; 16], ann).await.expect("the same again beside it");
        let at_once = Instant::now();
        assert!(blobs.claim([7; 16], ben).await.is_none(), "a third, of another device");
        assert!(blobs.claim([7; 16], other).await.is_none(), "a third, of another content");
        assert!(at_once.elapsed() < Duration::from_secs(1), "told at once");
        assert!(blobs.claim([8; 16], ann).await.is_some(), "another id");
        drop(claim);
        assert!(blobs.claim([7; 16], ben).await.is_some(), "let go");
        drop(beside);
        assert!(blobs.claimed.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(blobs.dir());
    }

    /// Of two uploads of an id a third of the same ends the one silent longest and has its place once it is let go,
    /// never one whose body comes or is there; whichever is first, an upload is ended or stored, not both.
    #[tokio::test]
    async fn a_third_upload_ends_only_one_that_is_silent_and_not_whole() {
        let blobs = Arc::new(Blobs::open(&crate::config::BlobConfig::for_tests()).unwrap());
        let ann = ([1; 16], [1; 32]);
        let silent = |claim: &Claim, secs| {
            claim.with(|upload| upload.heard = Instant::now().checked_sub(Duration::from_secs(secs)).unwrap());
        };
        let ended = |claim: &Claim| claim.with(|upload| upload.ended).unwrap();
        let [first, second] = [blobs.claim([7; 16], ann).await.unwrap(), blobs.claim([7; 16], ann).await.unwrap()];
        assert!(blobs.claim_now([7; 16], ann).unwrap().is_err() && !ended(&first) && !ended(&second), "both come");
        silent(&first, 5);
        silent(&second, 9);
        assert!(first.whole(), "its body is there");
        assert!(second.whole());
        assert!(blobs.claim_now([7; 16], ann).unwrap().is_err() && !ended(&first) && !ended(&second), "both stored");
        drop((first, second));

        let [first, second] = [blobs.claim([7; 16], ann).await.unwrap(), blobs.claim([7; 16], ann).await.unwrap()];
        silent(&first, 5);
        silent(&second, 9);
        assert!(blobs.claim_now([7; 16], ([2; 16], [1; 32])).is_none() && !ended(&second), "not for another device's");
        assert!(blobs.claim_now([7; 16], ann).unwrap().is_err());
        assert!(ended(&second) && !ended(&first), "the one silent longest");
        assert!(blobs.claim_now([7; 16], ann).unwrap().is_err() && !ended(&first), "one for one");
        tokio::time::timeout(Duration::from_secs(1), second.ended()).await.expect("told so");
        assert!(!second.whole(), "ended: its body comes to nothing");
        let third = tokio::spawn({
            let blobs = blobs.clone();
            async move { blobs.claim([7; 16], ann).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!third.is_finished(), "not before the other let go");
        let fourth = Instant::now();
        assert!(blobs.claim([7; 16], ann).await.is_none(), "one waits, no more");
        assert!(fourth.elapsed() < Duration::from_secs(1));
        drop(second);
        let third = third.await.unwrap().expect("its place");
        assert!(first.whole() && third.whole());
        drop((first, third));

        // Another device's is let be, however long it is silent.
        let [mine, theirs] =
            [blobs.claim([7; 16], ann).await.unwrap(), blobs.claim([7; 16], ([2; 16], [1; 32])).await.unwrap()];
        silent(&mine, 5);
        silent(&theirs, 9);
        assert!(blobs.claim_now([7; 16], ann).unwrap().is_err());
        assert!(ended(&mine) && !ended(&theirs));
        drop((mine, theirs));
        assert!(blobs.claimed.lock().unwrap().is_empty() && blobs.waiting.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(blobs.dir());
    }

    #[test]
    fn a_user_has_a_few_refused_uploads_read_at_once_apart_from_uploads() {
        let blobs = Arc::new(Blobs::open(&crate::config::BlobConfig::for_tests()).unwrap());
        let uploads: Vec<_> = (0..UPLOADS_PER_USER).map(|_| blobs.uploading([1; 16]).expect("a place")).collect();
        let draining: Vec<_> =
            (0..UPLOADS_PER_USER).map(|_| blobs.draining([1; 16]).expect("its own budget")).collect();
        assert!(blobs.draining([1; 16]).is_none(), "no more than uploads");
        assert!(blobs.draining([2; 16]).is_some(), "another user");
        drop(draining);
        assert!(blobs.draining([1; 16]).is_some(), "let go");
        drop(uploads);
        let _ = std::fs::remove_dir_all(blobs.dir());
    }

    #[test]
    fn ids_and_their_file_names() {
        let id = [0xab; 16];
        assert_eq!(unhex(&hex(&id)), Some(id));
        assert_eq!(unhex("ab"), None);
        assert_eq!(unhex(&"zz".repeat(16)), None);
        assert_eq!(stored_of(&format!("{}.1762000000000", hex(&id))), Some((id, 1_762_000_000_000)));
        assert_eq!(stored_of(&hex(&id)), None);
    }
}

#[cfg(test)]
mod schema_tests {
    use super::MESSAGE_BLOB_SCHEMA;
    use rusqlite::{params, Connection};

    fn put(db: &Connection, id: &str, user: &str, size: i64, at: i64) -> rusqlite::Result<usize> {
        db.execute(
            "INSERT INTO message_blob(id,from_node,hash_node,user_id,recipients,size,created_at) VALUES(?1,'hub-1','hub-14',?2,1,?3,?4)",
            params![id, user, size, at],
        )
    }
    fn counted(db: &Connection, user: &str) -> (i64, i64, Option<(i64, i64)>) {
        let disk = db.query_row("SELECT bytes FROM blob_disk WHERE id=1", [], |r| r.get(0)).unwrap();
        let usage = db
            .query_row("SELECT coalesce((SELECT bytes FROM blob_usage WHERE user_id=?1),0)", [user], |r| r.get(0))
            .unwrap();
        let day = db
            .query_row("SELECT count, bytes FROM blob_day WHERE user_id=?1", [user], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok();
        (disk, usage, day)
    }

    /// The quota kept by `message_blob`'s triggers on each holder: an upload from a home node with limits is
    /// counted (disk, the user's bytes, the day's count and bytes) and refused once over a limit, unless the user is
    /// exempt; a deleted file is taken off. Run on the schema as Oy registers it, twice (as at every start).
    #[test]
    fn the_blob_schema_counts_uploads_and_refuses_what_is_over_the_quota() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(MESSAGE_BLOB_SCHEMA).unwrap();
        db.execute_batch(MESSAGE_BLOB_SCHEMA).unwrap();
        let day = 20_000 * 86_400_000;
        // No limits for hub-1 yet: counted on disk and per user, not per day, never refused.
        put(&db, "a", "ann", 400, day).unwrap();
        assert_eq!(counted(&db, "ann"), (400, 400, None));
        // hub-1's limits: 1000 bytes stored, 700 a day, 2 uploads a day.
        db.execute("INSERT INTO blob_limits VALUES(1,'hub-1',1000,700,2)", []).unwrap();
        put(&db, "b", "ann", 300, day).unwrap();
        assert_eq!(counted(&db, "ann"), (700, 700, Some((1, 300))));
        let over = |e: rusqlite::Result<usize>| e.unwrap_err().to_string().contains("upload quota exceeded");
        assert!(over(put(&db, "c", "ann", 500, day)), "the day's bytes");
        assert!(over(put(&db, "c", "ann", 301, day + 86_400_000)), "the bytes stored");
        put(&db, "c", "ann", 100, day).unwrap();
        assert!(over(put(&db, "d", "ann", 1, day)), "the day's uploads");
        // Exempt: taken over every limit.
        db.execute("INSERT INTO blob_exempt VALUES('ann')", []).unwrap();
        put(&db, "d", "ann", 5000, day).unwrap();
        // A delete takes the file off the disk and the user's bytes; a user at zero is gone.
        db.execute("DELETE FROM message_blob WHERE id IN ('a','b','c','d')", []).unwrap();
        let (disk, usage, _) = counted(&db, "ann");
        assert_eq!((disk, usage), (0, 0));
        let users: i64 = db.query_row("SELECT count(*) FROM blob_usage", [], |r| r.get(0)).unwrap();
        assert_eq!(users, 0);
    }
}
