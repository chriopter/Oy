//! The hub's store (spec 1): SQLite, one connection, one transaction per method; no content key, sender or contacts.

mod challenge;
pub(crate) use challenge::Challenge;
mod cleanup;
pub(crate) mod dormant;
mod inbox;
pub(crate) use inbox::{Arrivals, Fetching, InboxNotes, RoomToAsk, Rooms, MESSAGE_SCHEMA};
pub mod admin_rows;
pub(crate) mod device_build;
mod first_build;
mod leader;
mod link;
mod mesh_stat;
pub mod ops;
pub(crate) use inbox::cleared;
pub use link::LinkPut;
#[path = "migrations/mod.rs"]
pub(crate) mod migrations;
mod schema;
pub(crate) mod shared;
pub(crate) mod short_names;
pub(crate) mod storage_pages;
pub(crate) use short_names::{Short, LIMITED_MIN, SHORT_NAMES_PER_DEVICE};
mod staged;
pub(crate) mod vault;
pub(crate) mod way_back;
use crate::murmur::{field, statement};
pub(crate) use mesh_stat::MESH_DEVICES;

use crate::murmur::params;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
// The in-file tests use these through `super::*`.
#[cfg(test)]
use migrations::before_the_mesh::{
    as_schema_10, migrate_diagnostics, with_feedback_type, with_support, with_support_done, with_todos,
    LEGACY_FEEDBACK, SCHEMA_10,
};

use oyip::net::api;
use oyip::net::handle::{KIND_ACCOUNT_KEY, KIND_USER, KIND_USERNAME};
use oyip::net::limits::{MAX_BLOB_FETCHES, OPEN_BLOB};
use oyip::seal::control::BlobId;
use oyip::{DeviceId, UserId, KEY_LEN};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

const DAY_MS: u64 = 24 * 3600 * 1000;
const HOUR_MS: u64 = 3600 * 1000;
/// This release's `node_feature` level, one per node for all that a mesh may count on only once every node has it
/// (spec 4.5, rolling updates). 2: its services answer a message that came in at its node first and claim it after
/// (local first, `services::Tables::claim`), and it keeps the storage's pages (`account_storage_page`, spec 4.3).
/// 3: it takes changes of groups past `GROUP_SIZE` (spec 3.4). Each is asked for by its own number: a new level turns
/// off nothing the release before has too. 4: it says whether an account has a backup and stores a first one only as one
/// (`HEADER_BACKUP`, spec 2.4). 5: it has the tables of messages to several accounts and hands them out (db/shared.rs).
/// 6: its way back from them never deletes an ordinary envelope (`Store::unshare`), and it takes groups past 50.
pub const LEVEL: i64 = 6;
/// Local first and the storage's pages.
pub const LEVEL_PAGES: i64 = 2;
/// Groups past `GROUP_SIZE`.
const LEVEL_LARGER_GROUPS: i64 = 3;
/// First backups (`put_first_backup`).
const LEVEL_FIRST_BACKUPS: i64 = 4;
/// Messages to several accounts, stored once (db/shared.rs): who has their tables, is asked for them and hands them
/// out.
pub(crate) const LEVEL_GROUP_SEND: i64 = 5;
/// Whose way back loses none of them: every member, before any is taken; also groups up to `MAX_GROUP` (100).
pub(crate) const LEVEL_WAY_BACK: i64 = 6;
/// Rows of `node_feature` whose name begins with `!` are no node's: that of a way back (db/way_back.rs), and this with
/// a node's name after it while that node may have waiting envelopes in `append.db` (`Store::yo_stores`). Whoever goes
/// through all rows passes over them.
pub(crate) const YO_STORE: &str = "!yo-store:";
/// A standalone hub's own row of `node_dormant` (its node and member).
const STANDALONE: &str = "standalone";
/// A device's fetch noted again from this node at most this often while the mesh has not taken the last one yet.
const FETCH_NOTED_AT_MOST: std::time::Duration = std::time::Duration::from_secs(60);
/// How long after a fetch's note failed those that failed are tried again (`Unnoted`), and how many are kept: past that
/// a device's next fetch notes it.
const UNNOTED_AGAIN: std::time::Duration = std::time::Duration::from_secs(5);
const UNNOTED_MOST: usize = 4096;
/// How many of them go in one write.
const UNNOTED_AT_ONCE: usize = 256;

/// Fetches answered here whose note the mesh did not take (this hub cut off, no leader): the newest of each device, kept
/// with the time it was, until the mesh has it. Late is as good: the latest counts (`dormant::FETCHED`). Gone with the
/// process: the mesh then knows of a fetch at most `dormant::KNOWN_HOURS` before the last one answered.
#[derive(Default)]
pub(crate) struct Unnoted {
    at: std::collections::HashMap<DeviceId, u64>,
    /// `note_again` runs.
    trying: bool,
}

/// Tries them again until none is left. One runs at a time (`Unnoted::trying`).
async fn note_again(node: murmur::Node, unnoted: std::sync::Arc<Mutex<Unnoted>>) {
    loop {
        tokio::time::sleep(UNNOTED_AGAIN).await;
        loop {
            let some: Vec<(DeviceId, u64)> = {
                let mut unnoted = unnoted.lock().unwrap_or_else(PoisonError::into_inner);
                if unnoted.at.is_empty() {
                    unnoted.trying = false;
                    return;
                }
                unnoted.at.iter().take(UNNOTED_AT_ONCE).map(|(device, at)| (*device, *at)).collect()
            };
            let note = |(device, at): &(DeviceId, u64)| {
                let args = vec![murmur::Value::Blob(device.to_vec()), murmur::Value::Integer(*at as i64)];
                (dormant::FETCHED.to_owned(), args)
            };
            if node.transaction_synced(some.iter().map(note).collect()).await.is_err() {
                break;
            }
            // Not one that failed anew meanwhile.
            let mut unnoted = unnoted.lock().unwrap_or_else(PoisonError::into_inner);
            for (device, at) in &some {
                if unnoted.at.get(device) == Some(at) {
                    unnoted.at.remove(device);
                }
            }
        }
    }
}

/// A time as the hub keeps when a device or an install was last heard from (spec 1): the start of its hour (UTC),
/// fine enough for the hourly levels' 24- and 48-hour windows (`phones-24h`, `build:`), no finer.
pub fn to_the_hour(ms: u64) -> u64 {
    ms - ms % HOUR_MS
}
/// How long a crash or error group is kept after it was last seen, and an install's occurrence of one (spec 4).
const DIAGNOSTICS_KEPT_DAYS: u64 = 90;
/// A blob not ready this long after it was stored belongs to no upload under way: its file never came into place.
const NOT_READY_KEPT_MS: u64 = 3600 * 1000;

pub type Key = [u8; KEY_LEN];

/// An install id (spec 4): 16 random bytes a phone makes for help, never tied to an account.
pub type Install = [u8; 16];

/// A user's storage (spec 4.3): its version and its sealed bytes.
pub type Sealed = (u64, Vec<u8>);

pub struct Db {
    pub(crate) murm: Option<crate::murmur::Store>,
    /// Registration adds devices for every app (tests); else for the apps in `linking`.
    pub(crate) add_devices: bool,
    /// The apps whose registrations add devices up to the roster limit (`[apps.NAME] link`), as the hub set them.
    linking: std::sync::RwLock<std::collections::BTreeSet<String>>,
    conn: Mutex<Connection>,
}

/// A device that signs its requests.
pub struct Device {
    pub user_id: UserId,
    pub auth_key: Key,
    /// When it last made a request, to the day (`touch`).
    pub last_seen_at: u64,
    /// The app it last named (`Yo-App`, "ios/202611140619"), if any.
    pub app: Option<String>,
    /// The version that app named with it ("1.0.0-RC36"), if any.
    pub version: Option<String>,
    /// When it last made a request inside OHTTP, to the day (`touch`); none before it did.
    pub ohttp_at: Option<u64>,
    /// The app its account belongs to ([apps.NAME]): what its requests are counted, limited and answered as.
    pub account_app: String,
}

pub struct NewDevice {
    pub device_id: DeviceId,
    pub device_key: Key,
    pub auth_key: Key,
    pub registration_id: u32,
    pub push_platform: u8,
    pub push_token: Vec<u8>,
    /// The app it names (`Yo-App`), if any.
    pub app: Option<String>,
    /// That app's version, if it names one.
    pub version: Option<String>,
}

/// The keys that may sign a backup record's fetch (spec 2.4): the passkey's and the code's; neither for older records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupAuth {
    pub passkey: Option<Key>,
    pub code: Option<Key>,
}

/// Prekey kinds (spec 3.1): signed and last resort, replaced by an upload; one-time ones, handed out once.
const SIGNED: i64 = 0;
const LAST_RESORT: i64 = 1;
const ONE_TIME: i64 = 2;
const KYBER: i64 = 3;

/// A user found by a handle.
pub struct Found {
    pub user_id: UserId,
    pub account_key: Key,
    pub devices: Vec<api::Device>,
    pub bundles: Vec<api::Bundle>,
    /// The user's username as its owner writes it ("YoGPT"), if it has one.
    pub username: Option<String>,
    /// It declares itself a bot.
    pub bot: bool,
}

/// A username nobody may claim (spec 2.2), as the operator's list writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reserved {
    pub spelling: String,
    pub note: Option<String>,
}

/// A user's current account key and devices: what a delivery's device check compares with (spec 3.2).
pub type Roster = api::Devices;

/// A device to wake after a delivery.
#[derive(Clone)]
pub struct Wake {
    pub device_id: DeviceId,
    pub push_platform: u8,
    pub push_token: Vec<u8>,
    /// A bot's device (`is_bot`): its Yos are counted apart (`yo-in-bot`, 1).
    pub bot: bool,
    /// Envelopes waiting for the device (unfetched) after this delivery: past 50 its pushes slow down.
    pub waiting: u32,
    /// Its account's app: whose push credentials, texts and pacing wake it.
    pub app: String,
    /// Dormant as this hub knows it (db/dormant.rs), in a mesh: the id of its copy, stored all the same, until the mesh's
    /// word on it (`Db::settle_asleep`). Not woken before.
    pub asleep: Option<u64>,
}

/// A bot's device: its account carries the bot marker (`PUT /v1/bot`: the bots on the CLI, STATUS, PING, …), or its
/// app is YoGPT (`Yo-App` `yogpt/…`, the operator's service). A person on the CLI (`cli/BUILD VERSION`) is a person:
/// counted as a user, on the platform `cli` with its version.
pub fn is_bot(marked: bool, app: Option<&str>) -> bool {
    marked || app.is_some_and(|app| app.starts_with("yogpt/"))
}

/// SQL: the device `d` of the account `a` is a bot's (`is_bot`).
const BOT_DEVICE: &str = "(coalesce(a.bot, 0) = 1 OR coalesce(d.app, '') LIKE 'yogpt/%')";

/// A delivery for the writer (`Db::deliver`): for a user, with the sender's device check.
pub struct Incoming<'a> {
    pub user: UserId,
    pub devices_hash: [u8; 32],
    /// The sending device, when it writes to its own user: neither checked for nor delivered to (Signal's sync).
    pub from: Option<DeviceId>,
    /// An envelope for each device, by its number (`api::Copies`).
    pub copies: Vec<(u8, &'a [u8])>,
    /// Its receiver is shown it, for certain: how long the hub keeps it, in hours. A device it does not reach hears that
    /// messages are missing (`device_left_out`). None for what nobody would see, or the hub cannot tell.
    pub shown: Option<u64>,
    /// Of a message to several accounts, stored once: `copies` hold only what this account alone has of it.
    pub(crate) shared: Option<SharedWith<'a>>,
}

/// What the rows of a message to several accounts name (`Store::put_shared`).
#[derive(Clone, Copy)]
pub(crate) struct SharedWith<'a> {
    pub body: &'a shared::Body,
    /// The first build that reads the form, for each device by its number.
    pub least: &'a [(u8, i64)],
}

impl SharedWith<'_> {
    fn least(&self, device: u8) -> i64 {
        self.least.iter().find(|(n, _)| *n == device).map_or(shared::NEVER, |(_, least)| *least)
    }
}

impl<'a> Incoming<'a> {
    fn envelope_for(&self, device: u8) -> &'a [u8] {
        self.copies.iter().find(|(n, _)| *n == device).map_or(&[], |(_, envelope)| *envelope)
    }
}

pub enum Delivered {
    Failed(rusqlite::Error),
    Stored(Vec<Wake>),
    /// The sender's view of the user's devices is not the hub's: nothing stored.
    Mismatch(Roster),
    /// A device of the user holds as many envelopes as it may: later.
    Full,
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Conflict {
    SupportFull,
    DeviceTaken,
    /// The account key is, or was, another user's.
    KeyTaken,
    UsernameTaken,
    /// Another user's backup has this locator, or a user this id.
    LocatorTaken,
    /// The account has a backup under another recovery key, or a vault (`put_first_backup`): nothing written.
    BackupThere,
    /// The device was replaced, or its account removed.
    DeviceGone,
    /// A hub that adds devices: the account has 16 already (`409 device_limit`); one goes only by the owner's choice.
    DeviceLimit,
    /// The app has as many accounts as it may (`[apps.NAME.totals] accounts`): `507`.
    Full,
    /// The unsigned attestation challenge a registration was to consume is no longer open (another registration
    /// took it, or it expired): nothing written; the registration counts as unattested (`account::register`).
    ChallengeGone,
    /// The admit token a registration was to consume is no longer open (taken by another, or expired): nothing
    /// written, `403`.
    AdmitGone,
}

pub enum Write<T> {
    Done(T),
    Refused(Conflict),
}

impl<T> Write<T> {
    pub fn done(self) -> Result<T, Conflict> {
        match self {
            Write::Done(done) => Ok(done),
            Write::Refused(conflict) => Err(conflict),
        }
    }
}

/// What a delivery is to its recipient (spec 3.3, `Db::admit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// It shows the recipient's profile key, or the recipient has none.
    Contact,
    /// It shows a key the recipient had before, unsigned: with `HEADER_RETIRED` for the devices that know what comes so
    /// (`Db::takers`), else as `Closed`.
    Retired,
    /// A request of this sender, taken.
    Request,
    /// No contact's (no key, or not the current one) and unsigned.
    Closed,
    /// No such user: `404` before anything is counted for it.
    Unknown,
}

/// How often what a device takes is written to the mesh at most (`Db::note_takes`).
const TAKES_NOTED_AT_MOST: std::time::Duration = std::time::Duration::from_secs(10);
/// How many of the access keys a user had before are kept (`Admission::Retired`), and how long each is good.
pub(crate) const RETIRED_KEYS: usize = 8;
pub(crate) const RETIRED_MS: u64 = 30 * DAY_MS;
/// How such an envelope starts in the mesh, base64 there (`Store::store_envelope`): the mark and `SEALED` after it.
pub(crate) const EARLIER_STARTS: &str = "Xh";

/// The key present until now becomes one of before at ?3; ?1 the device that tells ?2, the new one.
const RETIRE_KEY: &str = "INSERT INTO account_retired_key (user_id, n, key, at)
     SELECT k.user_id, 1 + coalesce((SELECT max(r.n) FROM account_retired_key r WHERE r.user_id = k.user_id), 0), k.current, ?3
     FROM account_contact_key k JOIN account_device d ON d.user_id = k.user_id WHERE d.id = ?1 AND k.current <> ?2";
/// The key of before ?2 at ?3, told by the device ?1: not the present one, nor one there already, which would last longer.
const NOTE_RETIRED: &str = "INSERT INTO account_retired_key (user_id, n, key, at)
     SELECT k.user_id, 1 + coalesce((SELECT max(r.n) FROM account_retired_key r WHERE r.user_id = k.user_id), 0), ?2, ?3
     FROM account_contact_key k JOIN account_device d ON d.user_id = k.user_id
     WHERE d.id = ?1 AND k.current <> ?2
       AND NOT EXISTS (SELECT 1 FROM account_retired_key r WHERE r.user_id = k.user_id AND r.key = ?2)";
/// The present one is none of before (two devices may tell theirs in turn), and only the latest ?3 since ?4 stay.
const RETIRED_LEFT: &str = "DELETE FROM account_retired_key
     WHERE user_id = (SELECT user_id FROM account_device WHERE id = ?1)
       AND (key = ?2 OR at <= ?4 OR n <= (SELECT max(r.n) FROM account_retired_key r WHERE r.user_id = account_retired_key.user_id) - ?3)";

/// What one user may store in blobs (spec 4.1).
#[derive(Debug, Clone, Copy)]
pub struct BlobQuota {
    /// Blobs uploaded per day (UTC).
    pub per_day: u32,
    /// Their bytes per day.
    pub bytes_per_day: u64,
    /// Bytes of the user's blobs not yet fetched by all, at any time.
    pub stored: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BlobPut {
    Stored,
    /// A blob with this id is there.
    Taken,
    /// A blob with this id is on its way (another upload of it is not done): later.
    Unfinished,
    /// The user's quota is used up: later.
    Quota,
    /// The uploader's app holds as many blob bytes as it may (`[apps.NAME.totals] blob_bytes`).
    Full,
    /// The device was replaced, or its account removed, since it authenticated.
    DeviceGone,
}

/// What naming an open blob's number of fetches did (`Db::close_blob`).
#[derive(Debug, PartialEq, Eq)]
pub enum BlobClose {
    /// No such blob of this account.
    Unknown,
    /// Its number is known.
    NotOpen,
    Closed,
    /// All of them were there: its row is gone, its file (stored then) to go.
    Gone(u64),
}

/// A row, if there is one.
fn row<T, P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    f: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Option<T>> {
    conn.prepare_cached(sql)?.query_row(params, f).optional()
}

/// `f` in one immediate transaction, committed when it returns `Ok`.
fn immediate<T>(conn: &mut Connection, f: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let done = f(&tx)?;
    tx.commit()?;
    Ok(done)
}

/// An account's key and its app, if there is one.
pub(crate) fn account(conn: &Connection, user: &UserId) -> rusqlite::Result<Option<(Key, String)>> {
    let sql = "SELECT account_key, coalesce(app, 'yo') FROM account WHERE id = ?1";
    row(conn, sql, [user], |row| Ok((array(row.get(0)?)?, row.get(1)?)))
}

fn array<const N: usize>(bytes: Vec<u8>) -> rusqlite::Result<[u8; N]> {
    bytes.try_into().map_err(|_| rusqlite::Error::InvalidQuery)
}

enum Targets {
    /// Those that get their copy, and what to note of the account's others and of those away (`missing`).
    Devices(Vec<(u8, Wake)>, Vec<(DeviceId, u64)>),
    Skip(Delivered),
}

/// `keep`: a dormant device a copy is named for is among them, marked `Wake::asleep`.
fn delivery_targets(
    tx: &Connection,
    item: &Incoming<'_>,
    dormancy: &dormant::Dormancy,
    keep: bool,
) -> rusqlite::Result<Targets> {
    let Incoming { user, devices_hash, from, copies, .. } = item;
    let Some(account_key) = row(tx, "SELECT account_key FROM account WHERE id = ?1", [user], |row| array(row.get(0)?))?
    else {
        return Ok(Targets::Skip(Delivered::Unknown));
    };
    let states = dormant::devices(tx, user)?;
    if states.is_empty() {
        return Ok(Targets::Skip(Delivered::Unknown));
    }
    // Its dormant devices (db/dormant.rs) get no copy; a sender may still name them (it read the devices before, or
    // it is a device of the same account: those see them all).
    let (active, asleep) = dormancy.split(&states);
    let awake: Vec<u8> = active.iter().map(|d| d.number).collect();
    let as_listed = |devices: &[&dormant::DeviceState]| -> Vec<api::Device> {
        devices.iter().map(|d| api::Device { key: d.key, id: d.number }).collect()
    };
    let all: Vec<&dormant::DeviceState> = states.iter().collect();
    let mut devices: Vec<(u8, Wake)> = tx
        .prepare_cached(
            "SELECT d.id, d.number, d.push_platform, d.push_token, d.app, coalesce(a.app, 'yo'), coalesce(a.bot, 0)
             FROM account_device d LEFT JOIN account a ON a.id = d.user_id WHERE d.user_id = ?1",
        )?
        .query_map([user], |row| {
            Ok((
                row.get(1)?,
                Wake {
                    device_id: array(row.get(0)?)?,
                    push_platform: row.get(2)?,
                    push_token: row.get(3)?,
                    bot: is_bot(row.get(6)?, row.get::<_, Option<String>>(4)?.as_deref()),
                    waiting: 0,
                    app: row.get(5)?,
                    asleep: None,
                },
            ))
        })?
        .collect::<Result<_, _>>()?;
    let sender = from.and_then(|from| devices.iter().find(|(_, d)| d.device_id == from).map(|(n, _)| *n));
    devices.retain(|(number, _)| Some(*number) != sender);
    let addressed = |list: &[&dormant::DeviceState]| -> Vec<Key> {
        list.iter().filter(|d| Some(d.number) != sender).map(|d| d.key).collect()
    };
    let (seen, every) = (addressed(&active), addressed(&all));
    let matches = |keys: &[Key]| !keys.is_empty() && oyip::net::devices::hash(&account_key, keys) == *devices_hash;
    // The sender knows the roster as it is (the hash): as senders see it, or with its dormant devices (a device of the
    // same account, an app that read it before); it may write to some of its devices only (a decryption error's
    // answer, a message sent again to one device, a sync to devices it trusts).
    let listed: Vec<u8> = copies.iter().map(|(n, _)| *n).collect();
    if !(matches(&seen) || matches(&every))
        || listed.is_empty()
        || !listed.iter().all(|n| devices.iter().any(|(d, _)| d == n))
    {
        // Its own account's device is told every device, a contact the devices as senders see them.
        let current = Roster { account_key, devices: as_listed(if sender.is_some() { &all } else { &active }) };
        return Ok(Targets::Skip(Delivered::Mismatch(current)));
    }
    devices.retain(|(number, _)| listed.contains(number) && (keep || awake.contains(number)));
    devices.iter_mut().for_each(|(number, wake)| wake.asleep = (!awake.contains(number)).then_some(0));
    if let Some(token) = stale_push() {
        devices.iter_mut().for_each(|(_, wake)| wake.push_token = token.into());
    }
    if devices.is_empty() {
        // Copies for dormant devices only: dropped, the delivery done (nothing waits for them).
        return Ok(Targets::Skip(Delivered::Stored(Vec::new())));
    }
    // One kept misses nothing yet.
    let asleep: Vec<_> = asleep.into_iter().filter(|(d, _)| !(keep && listed.contains(&d.number))).collect();
    let missing = match item.shown {
        Some(kept) => missing(tx, &listed, &active, &asleep, dormancy, kept)?,
        None => Vec::new(),
    };
    Ok(Targets::Devices(devices, missing))
}

/// What a message its receiver is shown leaves to note (`device_left_out`): a dormant device gets no copy, from now;
/// one that has not fetched for long gets its copy, and misses it only if it does not fetch while the copy is kept
/// (its next fetch before that takes the note back). Only what no note says already: one write per device and
/// absence, none per message.
fn missing(
    tx: &Connection,
    listed: &[u8],
    active: &[&dormant::DeviceState],
    asleep: &[(&dormant::DeviceState, u64)],
    dormancy: &dormant::Dormancy,
    kept: u64,
) -> rusqlite::Result<Vec<(DeviceId, u64)>> {
    // Written to some of the account's devices only: not meant for the others.
    let all = active.iter().all(|d| listed.contains(&d.number));
    let asleep = asleep.iter().filter(|(d, _)| all || listed.contains(&d.number)).map(|(d, _)| (d.id, dormancy.now));
    let away = active.iter().filter(|d| listed.contains(&d.number) && dormancy.away(d));
    let gone = dormancy.now.saturating_add((kept + dormant::PRUNED_HOURS) * dormancy.hour);
    let away = away.map(|d| (d.id, gone));
    let mut missing = Vec::new();
    for (device, at) in asleep.chain(away) {
        if left_out_from(tx, &device)?.is_none_or(|noted| noted > at) {
            missing.push((device, at));
        }
    }
    Ok(missing)
}

/// Notes from when on messages are missing at a device (`device_left_out`), until it knows: the earliest counts.
const LEFT_OUT: &str = "INSERT INTO device_left_out(device_id, at)
    SELECT id, ?2 FROM account_device WHERE id = ?1
    ON CONFLICT(device_id) DO UPDATE SET at = excluded.at WHERE excluded.at < device_left_out.at";

fn left_out_from(conn: &Connection, device: &DeviceId) -> rusqlite::Result<Option<u64>> {
    conn.prepare_cached("SELECT at FROM device_left_out WHERE device_id = ?1")?
        .query_row([device], |r| r.get::<_, i64>(0))
        .optional()
        .map(|at| at.map(|at| at.max(0) as u64))
}

fn deliver_local(
    tx: &Connection,
    item: &Incoming<'_>,
    now: u64,
    most: u32,
    dormancy: &dormant::Dormancy,
) -> rusqlite::Result<Delivered> {
    let (devices, mut left_out) = match delivery_targets(tx, item, dormancy, false)? {
        Targets::Skip(outcome) => return Ok(outcome),
        Targets::Devices(devices, missing) => (devices, missing),
    };
    // Only the last allowed slot matters: an index probe, no count. A device without room gets no copy, the others
    // theirs; `507` only when none has room (`Db::deliver`).
    let mut slot = tx.prepare_cached("SELECT 1 FROM inbox_message WHERE device_id = ?1 LIMIT 1 OFFSET ?2")?;
    if most == 0 {
        return Ok(Delivered::Full);
    }
    let mut room = Vec::with_capacity(devices.len());
    for (number, device) in devices {
        match slot.exists(params![device.device_id, most - 1])? {
            false => room.push((number, device)),
            true if item.shown.is_some() => left_out.push((device.device_id, now)),
            true => {}
        }
    }
    let mut devices = room;
    if devices.is_empty() {
        return Ok(Delivered::Full);
    }
    for (device, at) in left_out {
        tx.prepare_cached(LEFT_OUT)?.execute(params![device, at as i64])?;
    }
    let mut waiting = tx.prepare_cached("SELECT COUNT(*) FROM inbox_message WHERE device_id = ?1")?;
    // Each device only its own copy (Signal's per-device message): nothing stored N times.
    for (number, device) in &mut devices {
        let envelope = item.envelope_for(*number);
        tx.prepare_cached("INSERT INTO message(device_id,envelope,received_at) VALUES(?,?,?)")?.execute(params![
            device.device_id,
            envelope,
            now
        ])?;
        device.waiting = waiting.query_row([device.device_id], |row| row.get::<_, u32>(0))?;
    }
    let devices = devices.into_iter().map(|(_, wake)| wake).collect();
    Ok(Delivered::Stored(devices))
}

fn roster(tx: &Connection, user: &UserId, view: Option<&dormant::Dormancy>) -> rusqlite::Result<Option<Roster>> {
    let Some(account_key) = row(tx, "SELECT account_key FROM account WHERE id = ?1", [user], |row| array(row.get(0)?))?
    else {
        return Ok(None);
    };
    Ok(Some(Roster { account_key, devices: roster_devices(tx, user, view)? }))
}

/// An account's devices, by device key: as senders see them with `view` (its dormant ones left out, db/dormant.rs),
/// all of them without (its own devices see them all).
fn roster_devices(
    tx: &Connection,
    user: &UserId,
    view: Option<&dormant::Dormancy>,
) -> rusqlite::Result<Vec<api::Device>> {
    let devices = dormant::devices(tx, user)?;
    let listed: Vec<&dormant::DeviceState> = match view {
        Some(dormancy) => dormancy.split(&devices).0,
        None => devices.iter().collect(),
    };
    Ok(listed.into_iter().map(|d| api::Device { key: d.key, id: d.number }).collect())
}

/// Stores an upload of prekeys, up to `most` one-time ones of each kind, none with an id used before: never twice.
fn insert_prekeys(tx: &Transaction<'_>, device: &DeviceId, prekeys: &api::Prekeys, most: u32) -> rusqlite::Result<()> {
    let mut insert = tx.prepare_cached(
        "INSERT OR IGNORE INTO account_prekey (device_id, kind, id, key, signature) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for (kind, signed) in [(SIGNED, &prekeys.signed), (LAST_RESORT, &prekeys.last_resort)] {
        if let Some(signed) = signed {
            tx.execute("DELETE FROM account_prekey WHERE device_id = ?1 AND kind = ?2", params![device, kind])?;
            insert.execute(params![device, kind, signed.id, signed.key.as_slice(), signed.signature.as_slice()])?;
        }
    }
    let count = |kind: i64| -> rusqlite::Result<u32> {
        tx.prepare_cached("SELECT count(*) FROM account_prekey WHERE device_id = ?1 AND kind = ?2")?
            .query_row(params![device, kind], |row| row.get(0))
    };
    let max: u32 =
        row(tx, "SELECT prekey_max FROM account_device WHERE id = ?1", [device], |row| row.get(0))?.unwrap_or(0);
    let room = most.saturating_sub(count(ONE_TIME)?) as usize;
    for one in prekeys.one_time.iter().filter(|p| p.id > max).take(room) {
        insert.execute(params![device, ONE_TIME, one.id, one.key.as_slice(), &[] as &[u8]])?;
    }
    let room = most.saturating_sub(count(KYBER)?) as usize;
    for kyber in prekeys.kyber.iter().filter(|p| p.id > max).take(room) {
        insert.execute(params![device, KYBER, kyber.id, kyber.key.as_slice(), kyber.signature.as_slice()])?;
    }
    let newest = prekeys.one_time.iter().map(|p| p.id).chain(prekeys.kyber.iter().map(|p| p.id)).max().unwrap_or(0);
    tx.execute("UPDATE account_device SET prekey_max = max(prekey_max, ?2) WHERE id = ?1", params![device, newest])?;
    Ok(())
}

/// A prekey of a kind for a device, the oldest first; with `take`, gone from here.
fn prekey(tx: &Transaction<'_>, device: &[u8], kind: i64, take: bool) -> rusqlite::Result<Option<api::SignedPrekey>> {
    let found: Option<(u32, Vec<u8>, Vec<u8>)> = row(
        tx,
        "SELECT id, key, signature FROM account_prekey WHERE device_id = ?1 AND kind = ?2 ORDER BY id LIMIT 1",
        params![device, kind],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if let (Some((id, _, _)), true) = (&found, take) {
        tx.execute(
            "DELETE FROM account_prekey WHERE device_id = ?1 AND kind = ?2 AND id = ?3",
            params![device, kind, id],
        )?;
    }
    Ok(found.map(|(id, key, signature)| api::SignedPrekey { id, key: key.into(), signature: signature.into() }))
}

/// A push token is one app on one phone (released within that app only: another app's device never clears it, its
/// tokens are its own service's): another device still holding it (an account signed out of the phone or left
/// for another one there) is woken with it no more. Else its Yos woke the phone's next account, or none ("You may have
/// received a Yo" for an account the phone no longer has: NotificationFallback noAccount).
fn release_push_token(tx: &Transaction<'_>, device: &DeviceId, platform: u8, token: &[u8]) -> rusqlite::Result<()> {
    if !token.is_empty() {
        tx.prepare_cached(
            "UPDATE account_device SET push_platform = 0, push_token = x''
             WHERE push_platform = ?2 AND push_token = ?3 AND id != ?1 AND user_id IN
                 (SELECT id FROM account WHERE app = (SELECT a.app FROM account a JOIN account_device d ON d.user_id = a.id WHERE d.id = ?1))",
        )?
        .execute(params![device, platform, token])?;
    }
    Ok(())
}

/// Removes a user's devices with their prekeys and envelopes. Their own requests answer 410 from then on.
fn retire_devices(tx: &Transaction<'_>, user: &UserId, now: u64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO account_device_gone (id, gone_at) SELECT id, ?2 FROM account_device WHERE user_id = ?1",
        params![user, now],
    )?;
    for table in ["account_prekey", "message"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE device_id IN (SELECT id FROM account_device WHERE user_id = ?1)"),
            [user],
        )?;
    }
    tx.execute("DELETE FROM account_device WHERE user_id = ?1", [user])?;
    Ok(())
}

/// A user's devices by number: registered, last seen, the app it named.
fn devices_of(conn: &Connection, user: &UserId) -> rusqlite::Result<Vec<api::OwnDevice>> {
    conn.prepare_cached(
        "SELECT number, created_at, last_seen_at, coalesce(app, '') FROM account_device WHERE user_id = ?1 ORDER BY number",
    )?
    .query_map([user], |row| {
        Ok(api::OwnDevice {
            number: row.get(0)?,
            created_at: row.get::<_, i64>(1)? as u64,
            last_seen_at: row.get::<_, i64>(2)? as u64,
            app: row.get::<_, String>(3)?.into_bytes().into(),
        })
    })?
    .collect()
}

/// Removes one device of a user, by its number, with its prekeys and envelopes; its own requests answer 410 from
/// then on. `false`: none of that number.
fn retire_device(tx: &Transaction<'_>, user: &UserId, number: u8, now: u64) -> rusqlite::Result<bool> {
    let Some(id): Option<Vec<u8>> =
        row(tx, "SELECT id FROM account_device WHERE user_id = ?1 AND number = ?2", params![user, number], |row| {
            row.get(0)
        })?
    else {
        return Ok(false);
    };
    tx.execute("INSERT OR REPLACE INTO account_device_gone (id, gone_at) VALUES (?1, ?2)", params![id, now])?;
    for table in ["account_prekey", "message"] {
        tx.execute(&format!("DELETE FROM {table} WHERE device_id = ?1"), [&id])?;
    }
    tx.execute("DELETE FROM account_device WHERE id = ?1", [&id])?;
    Ok(true)
}

/// The user of a device, in a transaction: none for a device replaced since it authenticated.
fn user_of_device(tx: &Transaction<'_>, device: &DeviceId) -> rusqlite::Result<Option<UserId>> {
    row(tx, "SELECT user_id FROM account_device WHERE id = ?1", [device], |row| array(row.get(0)?))
}

/// Removes a user and everything about it; its devices answer 410. Reports about it go; help by install ids (spec
/// 4) names no account and stays.
fn remove_user(tx: &Transaction<'_>, user: &UserId, now: u64) -> rusqlite::Result<()> {
    retire_devices(tx, user, now)?;
    // Its blobs' files go with the next sweep, or at once where the route knows them (`blobs_of`).
    for table in [
        "account_backup",
        "account_name",
        "account_key",
        "account_storage",
        "account_storage_page",
        "account_contact_key",
        "account_retired_key",
        "account_profile",
        "message_blob",
        "message_blob_quota",
        "stat_request",
    ] {
        tx.execute(&format!("DELETE FROM {table} WHERE user_id = ?1"), [user])?;
    }
    tx.execute("DELETE FROM support_report WHERE reported_id = ?1", [user])?;
    tx.execute("DELETE FROM account WHERE id = ?1", [user])?;
    Ok(())
}

/// A user's username as it writes it (a name from before spellings: its skeleton), in a transaction.
fn username_of(tx: &Connection, user: &UserId) -> rusqlite::Result<Option<String>> {
    row(
        tx,
        "SELECT coalesce(spelling, CAST(value AS TEXT)) FROM account_name WHERE user_id = ?1 AND kind = ?2",
        params![user, KIND_USERNAME],
        |row| row.get(0),
    )
}

/// Whether a skeleton is reserved in `app`, in a transaction.
fn is_reserved(tx: &Transaction<'_>, app: &str, skeleton: &[u8]) -> rusqlite::Result<bool> {
    tx.prepare_cached("SELECT 1 FROM name_reserved WHERE app = ?1 AND skeleton = CAST(?2 AS TEXT)")?
        .exists(params![app, skeleton])
}

/// What an app reports that is no fault of its own (domain, codes, a text its place must contain): the network's errors
/// (a lost, timed-out or refused connection, a busy or failing server, a slow request) and what is expected (a limit, a
/// locked phone, iOS taking the time back). None counts against a phone in the error-free share (levels
/// `problem-installs-24h`), nor does what the app itself marks expected (`severity`). The operator page's rules are the
/// same (`NETWORK_ERRORS` and `EXPECTED_REPORTS` in ops/admin/users.py; its test_problems.py compares them), but for
/// those that hold for builds before a date only: no such build reaches a hub any more.
const NOT_THE_APPS: [(&str, &[&str], &str); 11] = [
    (
        "NSURLErrorDomain",
        &["-999", "-1000", "-1001", "-1003", "-1004", "-1005", "-1006", "-1009", "-1017", "-1018", "-1020"],
        "",
    ),
    ("HTTP", &["429", "502", "503", "504", "507"], ""),
    ("HTTP", &["403"], "POST v1/inbox"),
    ("NotificationFallback", &["network", "busy", "timeout", "lockedBeforeFirstUnlock"], ""),
    ("Keychain", &["-25308"], ""),
    ("SharedAccess", &["a slow request"], ""),
    (
        "YoCore.YoError",
        &["Save/Busy", "Save/TurnEnded", "Save/Io/6922", "Replaced", "NotOnYo", "Blocked", "GroupEmpty", "Clock"],
        "",
    ),
    ("StateMigration", &["StateMigration V1 Io/6922"], ""),
    ("com.apple.AuthenticationServices.AuthorizationError", &["1004"], ""),
    ("LiveActivity", &["request visibility", "disabled"], ""),
    ("attest", &["unrecognized_app"], ""),
];

/// SQL (on `diagnostics d`) true for a report that is a problem of the app: neither marked expected nor one of
/// `NOT_THE_APPS`.
fn own_problem_sql() -> String {
    let field = |name: &str| format!("coalesce(CAST(json_extract(d.payload, '$.{name}') AS TEXT), '')");
    let each: Vec<String> = NOT_THE_APPS
        .iter()
        .map(|(domain, codes, place)| {
            let codes: Vec<String> = codes.iter().map(|code| format!("'{code}'")).collect();
            let place = match *place {
                "" => String::new(),
                place => format!(" AND instr({}, '{place}') > 0", field("place")),
            };
            format!("({} = '{domain}' AND {} IN ({}){place})", field("domain"), field("code"), codes.join(","))
        })
        .collect();
    format!("{} <> 'expected' AND NOT ({})", field("severity"), each.join(" OR "))
}

/// SQL true where the app in column `col` is a person's own device: a phone (`ios/…`, `android/…`) or a watch
/// (`watchos/…`, `wearos/…`); bots and the CLI not. The admin's `PHONE_APP` (ops/admin/users.py) is the same list:
/// change both together.
fn device_app(col: &str) -> String {
    format!("({col} LIKE 'ios/%' OR {col} LIKE 'android/%' OR {col} LIKE 'watchos/%' OR {col} LIKE 'wearos/%')")
}

/// A problem's identity (spec 4), without the build: kind and domain, code and place (errors), or exception, top
/// frames and termination (crashes). The builds it came in are counted apart (`diagnostic_builds`).
fn diagnostic_signature(kind: &str, payload: &serde_json::Value) -> String {
    let field = |name| payload[name].as_str().unwrap_or("");
    let identity = if kind == "error" {
        serde_json::json!([kind, field("domain"), field("code"), field("place")])
    } else {
        serde_json::json!([kind, field("exception"), field("frames"), field("termination")])
    };
    oyip::b64(&oyip::sha256(identity.to_string().as_bytes()))
}

/// The newest build per platform among `apps` ("ios/202611241344,android/202611241341"), as `YO_MIN_APP` is written.
fn newest_builds<'a>(apps: impl IntoIterator<Item = &'a str>) -> String {
    let mut newest: Vec<(String, u64)> = Vec::new();
    for (platform, build) in apps.into_iter().filter_map(crate::config::app) {
        match newest.iter_mut().find(|(p, _)| *p == platform) {
            Some(known) => known.1 = known.1.max(build),
            None => newest.push((platform, build)),
        }
    }
    newest.sort();
    newest.iter().map(|(p, b)| format!("{p}/{b}")).collect::<Vec<_>>().join(",")
}

/// Whether `app` is newer than every build a problem was marked done in (`done_builds`): a build of its platform
/// above that platform's, or a platform it was not seen on then.
fn newer_than(app: &str, done_builds: &str) -> bool {
    let Some((platform, build)) = crate::config::app(app) else { return false };
    crate::config::parse_min_app(done_builds)
        .ok()
        .and_then(|done| done.into_iter().find(|(p, _)| *p == platform))
        .is_none_or(|(_, done)| build > done)
}

fn diagnostic_write(conn: &Connection, kind: &str, payload: &serde_json::Value, now: u64) -> rusqlite::Result<i64> {
    let field = |name| payload[name].as_str().unwrap_or("");
    let signature = diagnostic_signature(kind, payload);
    // One report may stand for several of the same, counted on the phone (checked on receipt).
    let count = field("count").parse::<i64>().unwrap_or(1).max(1);
    // "Expected" (the network, an answer the app takes in, iOS taking time back): counts to learn from, never an open
    // problem, so done from the first report on.
    let expected = field("severity") == "expected";
    conn.execute(
        "INSERT INTO diag(kind, signature, count, first_seen, last_seen, app, os, model, payload, done)
        VALUES (?1,?2,?8,?3,?3,?4,?5,?6,?7,?9)
        ON CONFLICT(signature) DO UPDATE SET count=count+excluded.count, last_seen=excluded.last_seen,
        app=excluded.app, os=excluded.os, model=excluded.model, payload=excluded.payload",
        params![kind, signature, now, field("app"), field("os"), field("model"), payload.to_string(), count, expected],
    )?;
    conn.execute(
        "INSERT INTO stat(metric, hour, value) VALUES ('diagnostics:' || ?2, ?1, ?3)
         ON CONFLICT(metric, key, hour) DO UPDATE SET value = value + excluded.value",
        params![now / HOUR_MS, kind, count],
    )?;
    let (id, done_builds): (i64, Option<String>) = conn.query_row(
        "SELECT id, CASE WHEN done = 1 THEN coalesce(done_builds, '') END FROM diag WHERE signature=?1",
        [&signature],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    // The builds it came in, and reports per hour: "still reported" on the operator's page.
    conn.execute(
        "INSERT INTO diag_build(diagnostic_id, app, count, last_seen) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(diagnostic_id, app) DO UPDATE SET count = count + excluded.count, last_seen = excluded.last_seen",
        params![id, field("app"), count, now],
    )?;
    conn.execute(
        "INSERT INTO stat(metric, key, hour, value) VALUES ('diag', CAST(?1 AS TEXT), ?2, ?3)
         ON CONFLICT(metric, key, hour) DO UPDATE SET value = value + excluded.value",
        params![id, (now / 3_600_000) as i64, count],
    )?;
    // Done, and now reported by a newer build than any it was marked done in: open again. Expected ones stay counts.
    if let Some(done_builds) = done_builds {
        if !expected && newer_than(field("app"), &done_builds) {
            conn.execute("UPDATE diag SET done = 0, done_at = NULL, done_builds = NULL WHERE id = ?1", [id])?;
        }
    }
    Ok(id)
}

fn legacy_crash(text: &str, app: &str) -> serde_json::Value {
    let lines: Vec<_> = text.lines().collect();
    let meta: Vec<_> = lines.first().unwrap_or(&"").split(" · ").collect();
    serde_json::json!({"app": app, "os": meta.get(1).unwrap_or(&""), "model": meta.get(2).unwrap_or(&""),
        "exception": lines.get(1).unwrap_or(&""), "frames": lines.iter().skip(2).copied().collect::<Vec<_>>().join("\n"),
        "termination": "", "details": text})
}

/// Whether a member of the mesh (`members`, by name) notes `app` among its apps (`rows`: node, names, digest).
pub fn served_in_mesh(rows: &[(String, String, String)], members: &[String], app: &str) -> bool {
    rows.iter().any(|(node, names, _)| members.contains(node) && names.split(',').any(|name| name == app))
}

/// The mesh trigger takes the largest value of each field. Each upload first meets its own app's limits.
pub fn most_blob_quota<'a>(limits: impl Iterator<Item = &'a crate::config::Limits>) -> BlobQuota {
    let mut most = BlobQuota { per_day: 0, bytes_per_day: 0, stored: 0 };
    for quota in limits.map(crate::config::Limits::blob_quota) {
        most.per_day = most.per_day.max(quota.per_day);
        most.bytes_per_day = most.bytes_per_day.max(quota.bytes_per_day);
        most.stored = most.stored.max(quota.stored);
    }
    most
}

fn write_blob_limits(tx: &Transaction<'_>, node: &str, quota: &BlobQuota) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO stray.blob_limits VALUES(1,?,?,?,?)",
        params![node, quota.stored.min(i64::MAX as u64), quota.bytes_per_day.min(i64::MAX as u64), quota.per_day],
    )?;
    Ok(())
}

/// Whether a user may store one more blob of `size` bytes on the day of `now`.
fn blob_quota_left(tx: &Connection, user: &UserId, size: u64, now: u64, quota: &BlobQuota) -> rusqlite::Result<bool> {
    let (count, bytes): (i64, i64) = row(
        tx,
        "SELECT count, bytes FROM message_blob_quota WHERE user_id = ?1 AND day = ?2",
        params![user, (now / DAY_MS) as i64],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?
    .unwrap_or((0, 0));
    if count as u64 >= quota.per_day as u64 || bytes as u64 + size > quota.bytes_per_day {
        return Ok(false);
    }
    let stored: i64 = tx
        .prepare_cached("SELECT coalesce(sum(size), 0) FROM message_blob WHERE user_id = ?1")?
        .query_row([user], |row| row.get(0))?;
    Ok(stored as u64 + size <= quota.stored)
}

/// A blob's id and when it was stored, from a row of the two.
fn blob_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(BlobId, u64)> {
    Ok((array(row.get(0)?)?, row.get::<_, i64>(1)? as u64))
}

/// How long a device number its account removed stays unused (`Db::remove_own_device`): far longer than an app
/// takes to send a removal again.
pub(crate) const SLOT_KEPT_MS: u64 = 10 * 60 * 1000;
/// How long what a removed device sent before may still be read by its account's contacts.
pub(crate) const LATE_MS: u64 = 30 * DAY_MS;
/// And how long any device's number rests, whichever way it went, while there are others.
pub(crate) const SLOT_REST_MS: u64 = 25 * 3600 * 1000;

/// The kind of a reserved name (names.rs): `exact` for every row from before, `contains`, `word` or `allow` for a
/// rule. A column of its own, no schema step: added once by the first hub that knows it (through the leader on a
/// mesh), and a hub from before keeps reading and writing the table as it did.
const RESERVED_KIND: &str = "ALTER TABLE name_reserved ADD COLUMN kind TEXT NOT NULL DEFAULT 'exact'";

/// Where a device fetches (`Store::inbox_node`): none until it fetched at a node of release-4 or later. Added as
/// `name_reserved.kind`, once for the mesh by the first hub that knows it, through the leader.
const INBOX_NODE: &str = "ALTER TABLE account_device ADD COLUMN inbox_node TEXT";

/// When a service's state row was removed (`services::Tables::sweep`: the row goes a day later); none while it holds a
/// value, or for a row removed by a node of before (the sweep gives it one). Added as `name_reserved.kind`.
const STATE_GONE_AT: &str = "ALTER TABLE service_state ADD COLUMN gone_at INTEGER";

/// What holds a removed state row's rules also against a node of before (its own compare and set knows no floor, its
/// upsert no `gone_at`), in every node's database alike: a row made at or below the service's floor (a version read
/// before rows went) fails the whole write; a row that holds a value has no removal time, so one a node of before
/// removes is timed anew by the next sweep, never by an earlier removal.
const STATE_TRIGGERS: &str = "
CREATE TRIGGER IF NOT EXISTS service_state_above_floor BEFORE INSERT ON service_state
WHEN NOT EXISTS (SELECT 1 FROM service_state WHERE service=NEW.service AND key=NEW.key)
 AND NEW.version <= coalesce((SELECT version FROM service_state_floor WHERE service=NEW.service), 0)
BEGIN SELECT RAISE(ABORT, 'service state at or below its floor'); END;
CREATE TRIGGER IF NOT EXISTS service_state_live AFTER UPDATE OF value ON service_state
WHEN NEW.value IS NOT NULL AND NEW.gone_at IS NOT NULL
BEGIN UPDATE service_state SET gone_at=NULL WHERE service=NEW.service AND key=NEW.key; END;";

/// Name rules written per transaction (`Db::add_name_rules`): an import of thousands is many small log entries.
const RULES_PER_BATCH: usize = 200;

/// The waiting envelopes' age bands, sampled hourly (`Db::sample_levels`): under an hour, 1-6 hours, 6-24 hours,
/// 1-7 days, older.
const QUEUE_AGES: [&str; 5] = ["queue-age-1h", "queue-age-6h", "queue-age-24h", "queue-age-7d", "queue-age-older"];

// Startup can race a sustained stream of incoming Murmur copies. Retry the
// entire transaction after SQLITE_BUSY, including an expired busy timeout.
fn startup_write(
    conn: &mut Connection,
    mut f: impl FnMut(&Transaction<'_>) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    loop {
        match immediate(conn, &mut f) {
            Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

/// How long a starting node waits for its first synced write while the mesh says "later" (a catch-up); then it exits
/// and systemd starts it again.
const START_PATIENCE: std::time::Duration = std::time::Duration::from_secs(15 * 60);
/// How long it retries any other failure of that write (as before: an election, a leader not known yet).
const START_QUICK: std::time::Duration = std::time::Duration::from_secs(15);
/// How often it says that it is still waiting.
const START_SAY: std::time::Duration = std::time::Duration::from_secs(15);

/// A failure of the first synced write that only means "later": the node catching up, no majority yet, a holder or
/// the leader out of reach (the kinds a request answers 503 for, `error.rs`).
fn startup_later(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        error.kind(),
        NotConnected
            | TimedOut
            | ConnectionReset
            | ConnectionRefused
            | ConnectionAborted
            | BrokenPipe
            | UnexpectedEof
            | WouldBlock
            | ResourceBusy
            | Interrupted
    )
}

pub(crate) fn initialize(store: &crate::murmur::Store) -> rusqlite::Result<()> {
    let node = &store.handle;
    store
        .wait(async {
            use std::time::Duration;
            const SYNCED: &str = include_str!("db/synced.sql");
            const LOCAL: &str = include_str!("db/local.sql");
            // A newly bootstrapped or joined node may still be learning who the leader is, and a node that joined a
            // big mesh catches up for minutes ("home is catching up to a committed write", timeouts): it waits, saying
            // so, instead of exiting and starting the catch-up over. A node that stopped on its own meanwhile (an
            // older copy found, removed) will not answer: its fault ends the wait at once.
            let start = tokio::time::Instant::now();
            let mut said = start;
            let mut last = None;
            loop {
                if let Some(fault) = crate::murmur::fault(node) {
                    return Err(std::io::Error::other(crate::murmur::RefusedForGood(fault)));
                }
                if node.leader().is_some() {
                    match node.execute_synced(SYNCED, &[]).await {
                        Ok(_) => break,
                        Err(e) => last = Some(e),
                    }
                }
                let waited = start.elapsed();
                // Past the first seconds only a "later" from a mesh whose leader is known is worth waiting for (a
                // catch-up); no leader at all, or any other failure, ends it as before.
                let later = node.leader().is_some() && last.as_ref().is_some_and(startup_later);
                if waited >= START_PATIENCE || (waited >= START_QUICK && !later) {
                    return Err(last.unwrap_or_else(|| std::io::Error::other("no Murmur leader")));
                }
                if said.elapsed() >= START_SAY {
                    said = tokio::time::Instant::now();
                    let why = last.as_ref().map_or("no leader known yet".to_owned(), ToString::to_string);
                    eprintln!("oy: waiting for the mesh ({} s): {why}", waited.as_secs());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // The schema committed: its own while to be applied here (behind a catch-up, that can be minutes), not
            // what the leader search left of the first.
            let deadline = tokio::time::Instant::now() + START_PATIENCE;
            let mut db = node.connection()?;
            startup_write(&mut db, |tx| tx.execute_batch(LOCAL)).map_err(std::io::Error::other)?;
            while !db
                .query_row(
                    "SELECT count(*)=12 FROM synchronized.sqlite_schema WHERE name IN ('account_prekey',
                     'account_device_removed','device_removed','account_numbers_gone','device_limit',
                     'account_device_proof','device_left_out','account_retired_key','device_takes_earlier',
                     'device_build','group_first_build','group_look')",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(std::io::Error::other)?
            {
                if tokio::time::Instant::now() >= deadline {
                    return Err(std::io::Error::other("waiting for synced schema"));
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Columns added since the tables were made, once for the mesh: another node may add one first (the
            // leader then refuses this one), so what counts is that it is here before the hub serves.
            for (table, column, add) in [
                ("name_reserved", "kind", RESERVED_KIND),
                ("account_device", "inbox_node", INBOX_NODE),
                ("service_state", "gone_at", STATE_GONE_AT),
            ] {
                let has = |db: &rusqlite::Connection| {
                    db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1, 'synchronized') WHERE name=?2)",
                        [table, column],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(std::io::Error::other)
                };
                if has(&db)? {
                    continue;
                }
                if let Err(error) = node.execute_synced(add, &[]).await {
                    eprintln!("oy: adding {table}.{column}: {error} (another node may have added it)");
                }
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while !has(&db)? {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(std::io::Error::other(format!("waiting for {table}.{column}")));
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            // The removed state rows' rules, after their column: once for the mesh, as the columns.
            let triggers = |db: &rusqlite::Connection| {
                db.query_row(
                    "SELECT count(*)=2 FROM synchronized.sqlite_schema WHERE type='trigger'
                     AND name IN ('service_state_above_floor', 'service_state_live')",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(std::io::Error::other)
            };
            if !triggers(&db)? {
                if let Err(error) = node.execute_synced(STATE_TRIGGERS, &[]).await {
                    eprintln!("oy: adding the service state triggers: {error} (another node may have added them)");
                }
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while !triggers(&db)? {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(std::io::Error::other("waiting for the service state triggers"));
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            // Every table now made: one that lives elsewhere than murmur.toml says is said (Murmur's report).
            crate::murmur::say_misplaced_tables(node);
            Ok(())
        })
        .map_err(|e| match e.get_ref().is_some_and(|inner| inner.is::<crate::murmur::RefusedForGood>()) {
            true => rusqlite::Error::ToSqlConversionFailure(e.into_inner().expect("checked above")),
            false => crate::murmur::sql_err(e),
        })
}

/// How long after this node noted a device fetching here it still counts as just moved (`Fetching::moved`): 30 s;
/// `YO_TEST_MOVED_MS` the tests' shorter, never set on a hub.
fn moved_window() -> std::time::Duration {
    static WINDOW: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *WINDOW.get_or_init(|| {
        let ms = std::env::var("YO_TEST_MOVED_MS").ok().and_then(|ms| ms.parse().ok()).unwrap_or(30_000);
        std::time::Duration::from_millis(ms)
    })
}

/// `YO_TEST_STALE_INBOX=1`: deliveries keep their envelopes at this hub alone (tests only: a Yo away from where the
/// device fetches, which a fetch finds by asking the others); never set on a hub.
fn stale_inbox() -> bool {
    static STALE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *STALE.get_or_init(|| std::env::var("YO_TEST_STALE_INBOX").is_ok_and(|v| v == "1"))
}

/// `YO_TEST_ASLEEP_FAILS=1`: a dormant device's copy is refused half a second after the others are stored, as one its holder did
/// not take (tests only); never set on a hub.
fn asleep_fails() -> bool {
    static FAILS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FAILS.get_or_init(|| std::env::var("YO_TEST_ASLEEP_FAILS").is_ok_and(|v| v == "1"))
}

/// A look for a token that came late begins (`inbox::note_asked`: tests only).
pub(crate) fn note_late_look() {
    inbox::note_asked("push_token", 1);
}

/// `YO_TEST_LATE_LOOKS=N`: the first N looks for a token that came late find neither a leader nor the token (tests only,
/// never on a hub).
pub(crate) fn late_look_fails() -> bool {
    static LEFT: std::sync::OnceLock<std::sync::atomic::AtomicU64> = std::sync::OnceLock::new();
    let left =
        LEFT.get_or_init(|| std::env::var("YO_TEST_LATE_LOOKS").ok().and_then(|n| n.parse().ok()).unwrap_or(0).into());
    use std::sync::atomic::Ordering::Relaxed;
    left.try_update(Relaxed, Relaxed, |n| n.checked_sub(1)).is_ok()
}

/// `YO_TEST_STALE_PUSH=TOKEN` (empty: none): deliveries read this as every device's push token, as at a node whose copy
/// does not have a token set at another yet (tests only); never set on a hub.
fn stale_push() -> Option<&'static str> {
    static STALE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    STALE.get_or_init(|| std::env::var("YO_TEST_STALE_PUSH").ok()).as_deref()
}

impl Db {
    /// WAL, `synchronous = NORMAL`: a power loss may roll back recent commits (SECURITY.md, Hub).
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let mut conn = Connection::open(path)?;
        // 16K WAL pages amortize checkpoint syncs; the default 1000 stall too often under continuous deliveries.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA wal_autocheckpoint = 16384;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        schema::upgrade(&mut conn)?;
        conn.execute_batch("CREATE TEMP VIEW inbox_message AS SELECT * FROM main.message")?;
        // Expected groups are counts, never open problems (`diagnostic_write`): those kept open before are done too.
        conn.execute(
            "UPDATE diag SET done = 1 WHERE done = 0 AND json_extract(payload, '$.severity') = 'expected'",
            [],
        )?;
        Ok(Db { murm: None, conn: Mutex::new(conn), add_devices: false, linking: Default::default() })
    }

    /// A single-node mesh in `dir` (its own leader), its synced tables made (unit tests).
    #[cfg(test)]
    pub(crate) fn test_mesh(dir: &std::path::Path) -> Self {
        Self::test_mesh_named(dir, "hub-0", None)
    }

    /// `test_mesh` of a node with this name and number (`node_number`).
    #[cfg(test)]
    pub(crate) fn test_mesh_named(dir: &std::path::Path, name: &str, number: Option<u64>) -> Self {
        let mut cfg: toml::Table = toml::from_str(include_str!("../tests/fixtures/node.toml")).unwrap();
        let node = cfg["node"].as_table_mut().unwrap();
        node.insert("id".into(), name.into());
        node.insert("listen".into(), "127.0.0.1:0".into());
        node.insert("data_dir".into(), dir.join("data").to_str().unwrap().into());
        let config = murmur::Config::from_parts(crate::murmur::TABLES, &toml::to_string(&cfg).unwrap()).unwrap();
        let store = crate::murmur::Store::start_numbered(config, None, true, number).unwrap();
        initialize(&store).unwrap();
        let conn = store.read().unwrap();
        Db { murm: Some(store), conn: Mutex::new(conn), add_devices: false, linking: Default::default() }
    }

    pub(crate) fn configured(config: &crate::config::Config) -> rusqlite::Result<Self> {
        if let Some(murm_cfg) = &config.murmur {
            let store = crate::murmur::Store::open(murm_cfg)?;
            initialize(&store)?;
            let mut conn = store.read()?;
            let quota = most_blob_quota(config.apps.iter().map(|app| &app.limits));
            startup_write(&mut conn, |tx| {
                write_blob_limits(tx, store.node_id(), &quota)?;
                tx.execute("DELETE FROM stray.blob_exempt", [])?;
                for (_, user) in &config.bots {
                    tx.execute("INSERT OR IGNORE INTO stray.blob_exempt VALUES(?)", [crate::blobs::hex(user)])?;
                }
                Ok(())
            })?;
            conn.execute_batch("CREATE TEMP VIEW account_device AS SELECT d.id,d.user_id,d.home_node,d.device_key,
                d.auth_key,d.push_platform,d.push_token,d.created_at,coalesce(a.last_seen_at,d.last_seen_at) AS last_seen_at,
                coalesce(a.app,d.app) AS app,d.registration_id,d.number,d.prekey_max,
                CASE WHEN a.app IS NULL THEN d.version ELSE a.version END AS version,
                coalesce(a.ohttp_at,d.ohttp_at) AS ohttp_at,d.inbox_node FROM synchronized.account_device d LEFT JOIN local.device_activity a ON a.id=d.id")?;
            return Ok(Db {
                murm: Some(store),
                conn: Mutex::new(conn),
                add_devices: false,
                linking: Default::default(),
            });
        }
        Self::open(&config.db_path)
    }

    /// The mesh's upload trigger to the most any app allows now (`most_blob_quota`): at a reload. Without Murmur
    /// nothing to do: every upload meets its app's quota in code.
    pub fn set_blob_limits(&self, quota: &BlobQuota) -> rusqlite::Result<()> {
        let Some(store) = &self.murm else { return Ok(()) };
        startup_write(&mut self.conn(), |tx| write_blob_limits(tx, store.node_id(), quota))
    }

    /// The apps whose registrations add devices (`[apps.NAME] link`): set at start and by a reload.
    pub fn set_linking(&self, apps: impl IntoIterator<Item = String>) {
        *self.linking.write().unwrap_or_else(PoisonError::into_inner) = apps.into_iter().collect();
    }

    /// Whether a registration of `app` adds a device instead of replacing the account's one.
    fn adds_devices(&self, app: &str) -> bool {
        self.add_devices || self.linking.read().unwrap_or_else(PoisonError::into_inner).contains(app)
    }

    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a statement changed exactly one row.
    fn one_changed<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<bool> {
        Ok(self.conn().prepare_cached(sql)?.execute(params)? == 1)
    }

    fn run<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<()> {
        self.conn().prepare_cached(sql)?.execute(params)?;
        Ok(())
    }

    fn local_write<T>(&self, f: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        if self.murm.is_none() {
            return immediate(&mut self.conn(), f);
        }
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let result = f(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    fn write<T: Send>(&self, f: impl FnMut(&Transaction<'_>) -> rusqlite::Result<T> + Send) -> rusqlite::Result<T> {
        immediate(&mut self.conn(), f)
    }

    /// `write` for a device's user, checked in the same transaction: a device replaced since it authenticated is gone.
    fn as_device<T: Send>(
        &self,
        device: &DeviceId,
        mut f: impl FnMut(&Transaction<'_>, UserId) -> rusqlite::Result<Write<T>> + Send,
    ) -> rusqlite::Result<Write<T>> {
        self.write(|tx| match user_of_device(tx, device)? {
            Some(user) => f(tx, user),
            None => Ok(Write::Refused(Conflict::DeviceGone)),
        })
    }

    // ---- reserved names (spec 2.2) ----

    /// An app's stored names and their notes for the admin API; its rules (names.rs) apart.
    pub fn reserved_state(&self, app: &str) -> rusqlite::Result<serde_json::Value> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT spelling, note FROM name_reserved WHERE app = ?1 AND kind = 'exact' ORDER BY skeleton")?;
        let rows = stmt
            .query_map([app], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let notes: serde_json::Map<_, _> =
            rows.iter().filter_map(|(name, note)| Some((name.clone(), note.clone()?.into()))).collect();
        let names: Vec<_> = rows.into_iter().map(|(name, _)| name).collect();
        Ok(serde_json::json!({"names": names, "notes": notes}))
    }

    /// Removes a reserved name (`kind` `None`), or a rule of that kind by its pattern.
    pub async fn remove_reserved(
        &self,
        app: &str,
        name: &str,
        kind: Option<crate::names::Kind>,
    ) -> rusqlite::Result<()> {
        let skeleton = match kind {
            None => oyip::net::handle::skeleton(name),
            Some(kind) => crate::names::Rule::parse(&format!("{}{name}", kind.mark()), None)
                .map_or_else(String::new, |rule| rule.line()),
        };
        if let Some(m) = &self.murm {
            let stmt = statement("DELETE FROM name_reserved WHERE app=? AND skeleton=?", params![app, skeleton])?;
            m.execute(stmt).await?;
            return Ok(());
        }
        self.run("DELETE FROM name_reserved WHERE app=?1 AND skeleton=?2", params![app, skeleton])
    }

    /// Add names to `app`'s by skeleton, preserving existing spellings and notes. Returns how many were new.
    pub async fn add_reserved(&self, app: &str, names: &[Reserved], now: u64) -> rusqlite::Result<usize> {
        self.reserve(app, names, false, now).await
    }

    /// Add names to `app`'s by skeleton or, for names already reserved, replace their note (`None` clears it);
    /// existing spellings stay. Returns how many were new.
    pub async fn set_reserved_notes(&self, app: &str, names: &[Reserved], now: u64) -> rusqlite::Result<usize> {
        self.reserve(app, names, true, now).await
    }

    async fn reserve(&self, app: &str, names: &[Reserved], notes: bool, now: u64) -> rusqlite::Result<usize> {
        if let Some(m) = &self.murm {
            let mut batch = Vec::new();
            for name in names {
                let skeleton = oyip::net::handle::skeleton(&name.spelling);
                batch.push(statement(
                    "INSERT OR IGNORE INTO name_reserved(app,skeleton,spelling,note,created_at) VALUES(?,?,?,?,?)",
                    params![app, skeleton, name.spelling, name.note, now],
                )?);
                if notes {
                    batch.push(statement(
                        "UPDATE name_reserved SET note=? WHERE app=? AND skeleton=?",
                        params![name.note, app, skeleton],
                    )?);
                }
            }
            if batch.is_empty() {
                return Ok(0);
            }
            return Ok(m
                .batch(batch)
                .await?
                .iter()
                .step_by(if notes { 2 } else { 1 })
                .map(|r| r.changes as usize)
                .sum());
        }
        self.write(|tx| {
            let mut insert = tx.prepare_cached(
                "INSERT OR IGNORE INTO name_reserved (app, skeleton, spelling, note, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut note = tx.prepare_cached("UPDATE name_reserved SET note=?3 WHERE app=?1 AND skeleton=?2")?;
            let mut added = 0;
            for name in names {
                let skeleton = oyip::net::handle::skeleton(&name.spelling);
                let new = insert.execute(params![app, skeleton, name.spelling, name.note, now])?;
                if new == 0 && notes {
                    note.execute(params![app, skeleton, name.note])?;
                }
                added += new;
            }
            Ok(added)
        })
    }

    // ---- name rules (names.rs): reserved names of kind contains, word or allow ----

    /// `app`'s rules; kinds this hub does not know are left out.
    pub fn name_rules(&self, app: &str) -> rusqlite::Result<Vec<crate::names::Rule>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT kind, spelling, note FROM name_reserved WHERE app = ?1 AND kind <> 'exact' ORDER BY skeleton",
        )?;
        let rows = stmt.query_map([app], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get(2)?)))?;
        let mut rules = Vec::new();
        for row in rows {
            let (kind, pattern, reason) = row?;
            if let Some(kind) = crate::names::Kind::parse(&kind) {
                rules.push(crate::names::Rule { kind, pattern, reason });
            }
        }
        Ok(rules)
    }

    /// What changes when one of `app`'s rules is added or removed: their number, summed times and key lengths
    /// (`names::Cache`).
    pub fn name_rules_fingerprint(&self, app: &str) -> rusqlite::Result<(i64, i64, i64)> {
        self.conn().query_row(
            "SELECT count(*), coalesce(sum(created_at), 0), coalesce(sum(length(skeleton)), 0) FROM name_reserved
             WHERE app = ?1 AND kind <> 'exact'",
            [app],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
    }

    /// Adds rules to `app`'s (one there already keeps its time, and its note unless `notes`: then a note given
    /// replaces it). Returns how many were new. Written in batches: an import of hundreds is no single log entry.
    pub async fn add_name_rules(
        &self,
        app: &str,
        rules: &[crate::names::Rule],
        notes: bool,
        now: u64,
    ) -> rusqlite::Result<usize> {
        const INSERT: &str = "INSERT OR IGNORE INTO name_reserved(app,skeleton,spelling,note,created_at,kind)
                              VALUES(?1,?2,?3,?4,?5,?6)";
        const NOTE: &str = "UPDATE name_reserved SET note=?3 WHERE app=?1 AND skeleton=?2 AND ?3 IS NOT NULL
                            AND note IS NOT ?3 AND ?4";
        if let Some(m) = &self.murm {
            let mut added = 0;
            for chunk in rules.chunks(RULES_PER_BATCH) {
                let mut batch = Vec::new();
                for r in chunk {
                    let key = r.line();
                    batch.push(statement(INSERT, params![app, key, r.pattern, r.reason, now, r.kind.name()])?);
                    batch.push(statement(NOTE, params![app, key, r.reason, notes])?);
                }
                added += m.batch(batch).await?.iter().step_by(2).map(|r| r.changes as usize).sum::<usize>();
            }
            return Ok(added);
        }
        self.write(|tx| {
            let mut added = 0;
            for r in rules {
                added += tx.execute(INSERT, params![app, r.line(), r.pattern, r.reason, now, r.kind.name()])?;
                tx.execute(NOTE, params![app, r.line(), r.reason, notes])?;
            }
            Ok(added)
        })
    }

    /// Every username of `app` as its owner spells it (the skeleton where no spelling is kept).
    pub fn usernames(&self, app: &str) -> rusqlite::Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT coalesce(spelling, CAST(value AS TEXT)) FROM account_name WHERE app = ?1 AND kind = ?2 ORDER BY 1",
        )?;
        let rows = stmt.query_map(params![app, KIND_USERNAME], |r| r.get(0))?;
        rows.collect()
    }

    // ---- users and devices ----

    pub fn device(&self, device: &DeviceId) -> rusqlite::Result<Option<Device>> {
        let sql = "SELECT d.user_id, d.auth_key, d.last_seen_at, d.app, d.version, d.ohttp_at, coalesce(a.app, 'yo')
             FROM account_device d LEFT JOIN account a ON a.id = d.user_id WHERE d.id = ?1";
        row(&self.conn(), sql, [device], |row| {
            Ok(Device {
                user_id: array(row.get(0)?)?,
                auth_key: array(row.get(1)?)?,
                last_seen_at: row.get::<_, i64>(2)? as u64,
                app: row.get(3)?,
                version: row.get(4)?,
                ohttp_at: row.get::<_, Option<i64>>(5)?.map(|at| at as u64),
                account_app: row.get(6)?,
            })
        })
    }

    /// The signing device's account's devices, by number (`GET /v1/devices`).
    pub fn own_devices(&self, device: &DeviceId) -> rusqlite::Result<Write<Vec<api::OwnDevice>>> {
        self.local_write(|tx| match user_of_device(tx, device)? {
            Some(user) => Ok(Write::Done(devices_of(tx, &user)?)),
            None => Ok(Write::Refused(Conflict::DeviceGone)),
        })
    }

    /// A user's devices as `own_devices` lists them (none for no user): for `409 device_limit`.
    pub fn devices_of_user(&self, user: &UserId) -> rusqlite::Result<Vec<api::OwnDevice>> {
        devices_of(&self.conn(), user)
    }

    pub(crate) fn numbers_rested(&self) {
        self.conn().execute("DELETE FROM account_slot_gone", []).unwrap();
    }

    /// Removes another device of the signing device's account (`DELETE /v1/devices/{n}`): `None` none of that
    /// number, `Some(false)` the signing device itself. With
    /// `key` only the device that has that key: a number is given again to another.
    pub async fn remove_own_device(
        &self,
        device: &DeviceId,
        number: u8,
        key: Option<&Key>,
        now: u64,
    ) -> rusqlite::Result<Write<Option<bool>>> {
        if let Some(murm) = &self.murm {
            let target="FROM account_device WHERE user_id=(SELECT user_id FROM account_device WHERE id=?1) AND number=?2 AND id!=?1 AND (?3 IS NULL OR device_key=?3)";
            let key = key.map(|k| k.to_vec());
            // The retired device's envelopes are owed (`cleanup`): noted in the same batch, so also if this write's
            // outcome stays unknown and it is committed later.
            // The number stays unused for `SLOT_KEPT_MS` (`account_slot_gone`): this removal sent again after a
            // "later" (committed after all) finds it gone, `204`, and never retires a device registered meanwhile.
            let batch = vec![
                statement("SELECT number FROM account_device WHERE id=?", params![device])?,
                statement(
                    "SELECT 1 FROM account_slot_gone WHERE user_id=(SELECT user_id FROM account_device WHERE id=?1)
                     AND number=?2 AND at>?3",
                    params![device, number, now.saturating_sub(SLOT_KEPT_MS)],
                )?,
                statement(
                    &format!("INSERT INTO account_device_gone SELECT id,?4 {target}"),
                    params![device, number, key, now],
                )?,
                cleanup::note("device", target, params![device, number, key, now])?,
                statement(
                    &format!("INSERT OR REPLACE INTO account_slot_gone SELECT user_id,number,?4 {target}"),
                    params![device, number, key, now],
                )?,
                statement(&format!("DELETE {target} RETURNING id"), params![device, number, key])?,
            ];
            let r = murm.batch(batch).await?;
            self.settle(&cleanup::noted(&r[3].rows)?).await;
            let Some(own) = r[0].rows.first() else { return Ok(Write::Refused(Conflict::DeviceGone)) };
            if field::<u8>(own, 0)? == number {
                return Ok(Write::Done(Some(false)));
            }
            if !r[5].rows.is_empty() || !r[1].rows.is_empty() {
                return Ok(Write::Done(Some(true)));
            }
            return Ok(Write::Done(None));
        }
        self.as_device(device, |tx, user| {
            let own: u8 = tx.query_row("SELECT number FROM account_device WHERE id = ?1", [device], |r| r.get(0))?;
            if own == number {
                return Ok(Write::Done(Some(false)));
            }
            if let Some(key) = key {
                let held: Option<Vec<u8>> = row(
                    tx,
                    "SELECT device_key FROM account_device WHERE user_id = ?1 AND number = ?2",
                    params![user, number],
                    |r| r.get(0),
                )?;
                if held.as_deref() != Some(&key[..]) {
                    return Ok(Write::Done(None));
                }
            }
            Ok(Write::Done(retire_device(tx, &user, number, now)?.then_some(true)))
        })
    }

    /// The signing device leaves its account (`DELETE /v1/devices/self`, a sign-out): gone with its keys and
    /// envelopes, its number unused for a while. `false`: it is the account's only device, which stays (an account
    /// without a device is nobody to write to).
    pub async fn leave(&self, device: &DeviceId, now: u64) -> rusqlite::Result<Write<bool>> {
        if let Some(murm) = &self.murm {
            let target = "FROM account_device WHERE id=?1 AND EXISTS
                (SELECT 1 FROM account_device o WHERE o.user_id=account_device.user_id AND o.id!=?1)";
            let batch = vec![
                statement("SELECT 1 FROM account_device WHERE id=?", params![device])?,
                statement(
                    &format!("INSERT OR REPLACE INTO account_device_gone SELECT id,?2 {target}"),
                    params![device, now],
                )?,
                cleanup::note("device", target, params![device, now])?,
                statement(
                    &format!("INSERT OR REPLACE INTO account_slot_gone SELECT user_id,number,?2 {target}"),
                    params![device, now],
                )?,
                statement(&format!("DELETE {target} RETURNING id"), params![device])?,
            ];
            let r = murm.batch(batch).await?;
            self.settle(&cleanup::noted(&r[2].rows)?).await;
            return Ok(match r[0].rows.is_empty() {
                true => Write::Refused(Conflict::DeviceGone),
                false => Write::Done(!r[4].rows.is_empty()),
            });
        }
        self.as_device(device, |tx, user| {
            let others: i64 = tx.query_row(
                "SELECT count(*) FROM account_device WHERE user_id = ?1 AND id != ?2",
                params![user, device],
                |r| r.get(0),
            )?;
            if others == 0 {
                return Ok(Write::Done(false));
            }
            let own: u8 = tx.query_row("SELECT number FROM account_device WHERE id = ?1", [device], |r| r.get(0))?;
            Ok(Write::Done(retire_device(tx, &user, own, now)?))
        })
    }

    /// Of these devices, those `user` removed in the last 30 days, and when (`LOOKUP_REMOVED`). One not found is read
    /// again at a barrier: this copy may be behind the roster that left it out.
    pub async fn removed_devices(&self, user: &UserId, keys: &[Key]) -> rusqlite::Result<Vec<api::RemovedDevice>> {
        let read = || -> rusqlite::Result<Vec<api::RemovedDevice>> {
            let conn = self.conn();
            let mut at = conn.prepare_cached(
                "SELECT at FROM account_device_removed WHERE user_id = ?1 AND device_key = ?2 AND at >= ?3",
            )?;
            let since = crate::now_ms().saturating_sub(30 * DAY_MS);
            let mut found = Vec::new();
            for key in keys {
                if let Some(at) = at.query_row(params![user, key, since], |r| r.get::<_, i64>(0)).optional()? {
                    found.push(api::RemovedDevice { key: *key, at_ms: at as u64 });
                }
            }
            Ok(found)
        };
        let found = read()?;
        match &self.murm {
            Some(murm) if found.len() < keys.len() => {
                murm.fresh().await?;
                read()
            }
            _ => Ok(found),
        }
    }

    pub fn is_gone(&self, device: &DeviceId) -> rusqlite::Result<bool> {
        self.conn().prepare_cached("SELECT 1 FROM account_device_gone WHERE id = ?1")?.exists([device])
    }

    /// Seen at `now` (kept to the hour), with the app it names and that app's version (no app: the one it had stays,
    /// with its version); `inside` OHTTP, seen there at `now` too.
    pub fn touch(
        &self,
        device: &DeviceId,
        now: u64,
        app: Option<(&str, Option<&str>)>,
        inside: bool,
    ) -> rusqlite::Result<()> {
        let (app, version) = (app.map(|(a, _)| a), app.and_then(|(_, v)| v));
        if self.murm.is_some() {
            let hour = to_the_hour(now);
            return self.run("INSERT INTO local.device_activity(id,last_seen_at,app,version,ohttp_at) VALUES(?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET last_seen_at=excluded.last_seen_at,
                app=coalesce(excluded.app,app),version=CASE WHEN excluded.app IS NULL THEN version ELSE excluded.version END,
                ohttp_at=coalesce(excluded.ohttp_at,ohttp_at)",
                params![device,hour,app,version,inside.then_some(hour)]);
        }
        self.run(
            "UPDATE account_device SET last_seen_at = ?2, app = coalesce(?3, app),
                 version = CASE WHEN ?3 IS NULL THEN version ELSE ?4 END,
                 ohttp_at = CASE WHEN ?5 THEN ?2 ELSE ohttp_at END WHERE id = ?1",
            params![device, to_the_hour(now), app, version, inside],
        )
    }

    /// The user an account key belongs to now: a registration with it restores that user (spec 4.2).
    pub fn user_of_account_key(&self, account_key: &Key) -> rusqlite::Result<Option<UserId>> {
        row(&self.conn(), "SELECT id FROM account WHERE account_key = ?1", [account_key], |row| array(row.get(0)?))
    }

    /// Who has a username (by its skeleton) in `app`, if anyone.
    pub fn username_owner(&self, app: &str, skeleton: &[u8]) -> rusqlite::Result<Option<UserId>> {
        row(
            &self.conn(),
            "SELECT user_id FROM account_name WHERE app = ?3 AND kind = ?1 AND value = ?2",
            params![KIND_USERNAME, skeleton, app],
            |row| array(row.get(0)?),
        )
    }

    pub fn account_key(&self, user: &UserId) -> rusqlite::Result<Option<Key>> {
        row(&self.conn(), "SELECT account_key FROM account WHERE id = ?1", [user], |row| array(row.get(0)?))
    }

    /// Registers a device (spec 4.2): the current account key's user again, else a new user of `app` by a name free in
    /// it. An account key of another app's account is taken (`KeyTaken`): an account belongs to one app.
    #[allow(clippy::too_many_arguments)]
    pub async fn register(
        &self,
        app: &str,
        skeleton: &[u8],
        spelling: &str,
        fresh: &UserId,
        account_key: &Key,
        device: &NewDevice,
        prekeys: &api::Prekeys,
        most: u32,
        replace: Option<u8>,
        now: u64,
    ) -> rusqlite::Result<Write<(UserId, Option<String>, u8)>> {
        self.register_within(
            app,
            skeleton,
            spelling,
            fresh,
            account_key,
            device,
            prekeys,
            most,
            replace,
            now,
            None,
            None,
            None,
            None,
        )
        .await
    }

    /// `register`, a new account only while `app` has fewer than `total` (`[apps.NAME.totals] accounts`), counted
    /// where the account is written (`Conflict::Full`): two registrations at once never pass it together.
    /// `challenge`: an unsigned attestation challenge of `app` (db/challenge.rs) consumed with the device, in the
    /// same write; `Conflict::ChallengeGone`, nothing written, if it is not open. `admit`: the hash of an admit token
    /// of the account (db/vault.rs), likewise consumed with the device; `Conflict::AdmitGone` if it is not open.
    /// `password`: the new device's hub password hash, written with it (a registration that writes no device, one
    /// sent again included, sets none).
    #[allow(clippy::too_many_arguments)]
    pub async fn register_within(
        &self,
        app: &str,
        skeleton: &[u8],
        spelling: &str,
        fresh: &UserId,
        account_key: &Key,
        device: &NewDevice,
        prekeys: &api::Prekeys,
        most: u32,
        replace: Option<u8>,
        now: u64,
        total: Option<u64>,
        challenge: Option<&[u8]>,
        admit: Option<&[u8; 32]>,
        password: Option<&[u8; 32]>,
    ) -> rusqlite::Result<Write<(UserId, Option<String>, u8)>> {
        if let Some(murm) = &self.murm {
            let (registered, retired) = murm
                .register(
                    app,
                    skeleton,
                    spelling,
                    fresh,
                    account_key,
                    device,
                    prekeys,
                    most,
                    self.adds_devices(app),
                    replace,
                    now,
                    total,
                    challenge,
                    admit,
                    password,
                )
                .await?;
            self.settle(&retired).await;
            return Ok(registered);
        }
        self.write(|tx| {
            if let Some(challenge) = challenge {
                let open: bool =
                    tx.prepare_cached(challenge::OPEN)?.query_row(params![challenge, app, now], |r| r.get(0))?;
                if !open {
                    return Ok(Write::Refused(Conflict::ChallengeGone));
                }
            }
            if let Some(admit) = admit {
                let user: Option<UserId> =
                    row(tx, "SELECT id FROM account WHERE account_key = ?1", [account_key], |r| array(r.get(0)?))?;
                let open = match user {
                    Some(user) => {
                        tx.prepare_cached(vault::ADMIT_OPEN)?.query_row(params![admit, user, now], |r| r.get(0))?
                    }
                    None => false,
                };
                if !open {
                    return Ok(Write::Refused(Conflict::AdmitGone));
                }
            }
            let taken = tx
                .prepare_cached(
                    "SELECT 1 FROM account_device WHERE id = ?1 OR device_key = ?2 UNION ALL SELECT 1 FROM account_device_gone WHERE id = ?1",
                )?
                .exists(params![device.device_id, device.device_key])?;
            if taken {
                return Ok(Write::Refused(Conflict::DeviceTaken));
            }
            let restored: Option<(UserId, String)> =
                row(tx, "SELECT id, app FROM account WHERE account_key = ?1", [account_key], |row| {
                    Ok((array(row.get(0)?)?, row.get(1)?))
                })?;
            let user = match restored {
                Some((_, other)) if other != app => return Ok(Write::Refused(Conflict::KeyTaken)),
                Some((user, _)) => user,
                None => {
                    if tx.prepare_cached("SELECT 1 FROM account_key WHERE key = ?1")?.exists([account_key])? {
                        return Ok(Write::Refused(Conflict::KeyTaken));
                    }
                    let holder = tx
                        .prepare_cached("SELECT 1 FROM account_name WHERE app = ?3 AND kind = ?1 AND value = ?2")?
                        .exists(params![KIND_USERNAME, skeleton, app])?;
                    if holder || is_reserved(tx, app, skeleton)? {
                        return Ok(Write::Refused(Conflict::UsernameTaken));
                    }
                    if let Some(most) = total {
                        let n: u64 = tx.query_row("SELECT count(*) FROM account WHERE app = ?1", [app], |r| r.get(0))?;
                        if n >= most {
                            return Ok(Write::Refused(Conflict::Full));
                        }
                    }
                    tx.execute(
                        "INSERT INTO account (id, account_key, created_at, app) VALUES (?1, ?2, ?3, ?4)",
                        params![fresh, account_key, now, app],
                    )?;
                    tx.execute("INSERT INTO account_key (key, user_id) VALUES (?1, ?2)", params![account_key, fresh])?;
                    tx.execute(
                        "INSERT INTO account_name (app, kind, value, user_id, spelling) VALUES (?5, ?1, ?2, ?3, ?4)",
                        params![KIND_USERNAME, skeleton, fresh, spelling, app],
                    )?;
                    *fresh
                }
            };
            if !self.adds_devices(app) {
                retire_devices(tx, &user, now)?;
            } else {
                // The one the owner chose to go for this one (`RegisterReplacing`), if it is there.
                if let Some(number) = replace {
                    retire_device(tx, &user, number, now)?;
                }
                let count: usize =
                    tx.query_row("SELECT count(*) FROM account_device WHERE user_id = ?1", [&user], |r| r.get(0))?;
                // Never one removed by itself: the new device asks which one may go (multi-device phase 2).
                if count >= oyip::net::limits::MAX_DEVICES {
                    return Ok(Write::Refused(Conflict::DeviceLimit));
                }
            }
            let taken: Vec<u8> = tx
                .prepare_cached("SELECT number FROM account_device WHERE user_id = ?1")?
                .query_map([&user], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            // The lowest that did not go within `SLOT_REST_MS`, else the one that rested longest.
            let resting = tx
                .prepare_cached("SELECT number, at FROM account_slot_gone WHERE user_id = ?1 AND at > ?2")?
                .query_map(params![user, now.saturating_sub(SLOT_REST_MS)], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<std::collections::HashMap<u8, i64>, _>>()?;
            let number = (1..=127u8)
                .filter(|n| !taken.contains(n))
                .min_by_key(|n| (resting.get(n).copied().unwrap_or(0), *n))
                .ok_or(rusqlite::Error::InvalidQuery)?;
            tx.execute(
                "INSERT INTO account_device
                     (id, user_id, device_key, auth_key, push_platform, push_token, created_at, last_seen_at, app,
                      registration_id, number, version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?11, ?8, ?9, ?10, ?12)",
                params![
                    device.device_id,
                    user,
                    device.device_key,
                    device.auth_key,
                    device.push_platform,
                    device.push_token,
                    now,
                    device.app,
                    device.registration_id,
                    number,
                    to_the_hour(now),
                    device.version
                ],
            )?;
            release_push_token(tx, &device.device_id, device.push_platform, &device.push_token)?;
            insert_prekeys(tx, &device.device_id, prekeys, most)?;
            if let Some(challenge) = challenge {
                tx.execute(challenge::CONSUME, params![challenge, app, device.device_id])?;
            }
            if let Some(admit) = admit {
                tx.execute(vault::ADMIT_TAKE, params![admit, device.device_id])?;
            }
            if let Some(password) = password {
                tx.execute(vault::PASSWORD_WITH_DEVICE, params![device.device_id, password])?;
            }
            let username = username_of(tx, &user)?;
            Ok(Write::Done((user, username, number)))
        })
    }

    /// Marks the account a bot (spec 2.1), one-way: false only if it is none; false for a bot gives `false` (`409`).
    /// Written as `device`, which must still be there (a replaced one is `410`).
    pub async fn set_bot(&self, device: &DeviceId, bot: bool) -> rusqlite::Result<Write<bool>> {
        if let Some(m) = &self.murm {
            let stmt = statement("UPDATE account SET bot=max(bot,?2) WHERE id=(SELECT user_id FROM account_device WHERE id=?1) RETURNING bot",params![device,bot])?;
            let result = m.execute(stmt).await?;
            return Ok(match result.rows.first() {
                Some(r) => Write::Done(field::<bool>(r, 0)? == bot),
                None => Write::Refused(Conflict::DeviceGone),
            });
        }
        self.as_device(device, |tx, user| {
            if bot {
                tx.execute("UPDATE account SET bot = 1 WHERE id = ?1", params![user])?;
                return Ok(Write::Done(true));
            }
            let is: bool = tx.query_row("SELECT bot FROM account WHERE id = ?1", params![user], |r| r.get(0))?;
            Ok(Write::Done(!is))
        })
    }

    pub async fn set_access_key(
        &self,
        device: &DeviceId,
        check: &[u8; 32],
        requests_open: bool,
        commitment: &[u8],
    ) -> rusqlite::Result<Write<()>> {
        let now = crate::now_ms();
        let (at, since, kept) = (now as i64, now.saturating_sub(RETIRED_MS) as i64, RETIRED_KEYS as i64);
        if let Some(m) = &self.murm {
            let batch = vec![
                statement(RETIRE_KEY, params![device, check, at])?,
                statement(
                    "INSERT OR REPLACE INTO account_contact_key SELECT user_id,?2,?3 FROM account_device WHERE id=?1",
                    params![device, check, requests_open],
                )?,
                statement(
                    "INSERT OR REPLACE INTO account_profile SELECT user_id,?2 FROM account_device WHERE id=?1",
                    params![device, commitment],
                )?,
                statement(RETIRED_LEFT, params![device, check, kept, since])?,
            ];
            let r = m.batch(batch).await?;
            return Ok(if r[1].changes > 0 { Write::Done(()) } else { Write::Refused(Conflict::DeviceGone) });
        }
        self.as_device(device, |tx, user| {
            tx.prepare_cached(RETIRE_KEY)?.execute(params![device, check.as_slice(), at])?;
            tx.prepare_cached(RETIRED_LEFT)?.execute(params![device, check.as_slice(), kept, since])?;
            tx.prepare_cached(
                "INSERT INTO account_contact_key (user_id, current, requests_open) VALUES (?1, ?2, ?3)
                 ON CONFLICT(user_id) DO UPDATE SET current = ?2, requests_open = ?3",
            )?
            .execute(params![user, check.as_slice(), requests_open])?;
            tx.prepare_cached(
                "INSERT INTO account_profile (user_id, commitment) VALUES (?1, ?2)
                 ON CONFLICT(user_id) DO UPDATE SET commitment = ?2",
            )?
            .execute(params![user, commitment])?;
            Ok(Write::Done(()))
        })
    }

    /// A key the account of `device` had before and did not tell (spec 3.3): one of before now; the present one stays.
    pub async fn note_retired_key(&self, device: &DeviceId, check: &[u8; 32]) -> rusqlite::Result<Write<()>> {
        let now = crate::now_ms();
        let (at, since, kept) = (now as i64, now.saturating_sub(RETIRED_MS) as i64, RETIRED_KEYS as i64);
        // The present key is not among them: nothing but the oldest go.
        let none: &[u8] = &[];
        if let Some(m) = &self.murm {
            let batch = vec![
                statement(NOTE_RETIRED, params![device, check, at])?,
                statement(RETIRED_LEFT, params![device, none, kept, since])?,
            ];
            m.batch(batch).await?;
            return Ok(Write::Done(()));
        }
        self.as_device(device, |tx, _| {
            tx.prepare_cached(NOTE_RETIRED)?.execute(params![device, check.as_slice(), at])?;
            tx.prepare_cached(RETIRED_LEFT)?.execute(params![device, none, kept, since])?;
            Ok(Write::Done(()))
        })
    }

    /// Beside the one device there is: number 2 of the same account, its id and keys all twos, without a push token.
    #[cfg(test)]
    pub(crate) fn second_device_for_tests(&self) {
        let sql =
            "INSERT INTO account_device (id, user_id, device_key, auth_key, push_platform, push_token, created_at,
                                               last_seen_at, registration_id, number)
                   SELECT ?1, user_id, ?2, ?2, 0, x'', created_at, last_seen_at, 2, 2 FROM account_device";
        self.run(sql, params![[2u8; 16], [2u8; 32]]).unwrap();
    }

    /// For tests: a commitment without an account.
    #[cfg(test)]
    pub fn set_commitment_for_tests(&self, user: &UserId, commitment: &[u8]) {
        if let Some(m) = &self.murm {
            // Synced: through the mesh, with an account for it (its key made up from the id).
            let key = [&user[..], &user[..]].concat();
            let batch = vec![
                statement(
                    "INSERT OR IGNORE INTO account(id,account_key,created_at) VALUES(?1,?2,0)",
                    params![user, key],
                )
                .unwrap(),
                statement(
                    "INSERT OR REPLACE INTO account_profile (user_id, commitment) VALUES (?1, ?2)",
                    params![user, commitment],
                )
                .unwrap(),
            ];
            tokio::task::block_in_place(|| m.wait(m.batch(batch))).unwrap();
            return;
        }
        self.write(|tx| {
            // An account for it, as through the mesh: a credential is only for an account of the asking app.
            tx.execute(
                "INSERT OR IGNORE INTO account(id,account_key,created_at) VALUES(?1,?2,0)",
                params![user, [&user[..], &user[..]].concat()],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO account_profile (user_id, commitment) VALUES (?1, ?2)",
                params![user, commitment],
            )?;
            Ok(())
        })
        .unwrap();
    }

    /// A user's profile key commitment (spec 3.4), if it told one.
    pub fn commitment(&self, user: &UserId) -> rusqlite::Result<Option<Vec<u8>>> {
        row(&self.conn(), "SELECT commitment FROM account_profile WHERE user_id = ?1", [user], |row| row.get(0))
    }

    /// What a delivery to `user` is (spec 3.3): a contact's (its key shown, or none set), one with a key of before, a
    /// signed request, or closed.
    pub fn admit(
        &self,
        user: &UserId,
        shown: Option<[u8; 32]>,
        sender: Option<&UserId>,
    ) -> rusqlite::Result<Admission> {
        let current: Option<Vec<u8>> =
            row(&self.conn(), "SELECT current FROM account_contact_key WHERE user_id = ?1", [user], |row| row.get(0))?;
        let Some(current) = current else {
            // A made-up id must not leave a recipient's bucket behind (`inbound:<user>`, kept a day).
            let known = self.conn().prepare_cached("SELECT 1 FROM account WHERE id = ?1")?.exists([user])?;
            return Ok(if known { Admission::Contact } else { Admission::Unknown });
        };
        // In constant time, as Signal compares an access key; those of before are read and compared whichever is shown.
        let is = |key: &[u8]| shown.is_some_and(|shown| bool::from(subtle::ConstantTimeEq::ct_eq(key, &shown[..])));
        let conn = self.conn();
        let mut before = conn.prepare_cached("SELECT key FROM account_retired_key WHERE user_id = ?1 AND at > ?2")?;
        let since = crate::now_ms().saturating_sub(RETIRED_MS) as i64;
        let mut retired = false;
        for key in before.query_map(params![user, since], |row| row.get::<_, Vec<u8>>(0))? {
            retired |= is(&key?);
        }
        // Signed: a request, never refused for being one; the device drops strangers' itself (as Signal's).
        Ok(match (is(&current), sender) {
            (true, _) => Admission::Contact,
            (_, Some(_)) => Admission::Request,
            _ if retired => Admission::Retired,
            _ => Admission::Closed,
        })
    }

    /// The devices of `user`, by number, that know what comes with a key of before (`HEADER_TAKES`).
    pub(crate) fn takers(&self, user: &UserId) -> rusqlite::Result<Vec<u8>> {
        self.conn()
            .prepare_cached(
                "SELECT d.number FROM account_device d JOIN device_takes_earlier t ON t.device_id = d.id
                 WHERE d.user_id = ?1",
            )?
            .query_map([user], |row| row.get(0))?
            .collect()
    }

    /// What a device says with a fetch, whether it knows what comes with a key of before: written only when it changes
    /// (an app put back to a version of before says nothing, so it gets none from then on).
    pub(crate) fn note_takes(&self, device: &DeviceId, takes: bool) -> rusqlite::Result<()> {
        let noted =
            self.conn().prepare_cached("SELECT 1 FROM device_takes_earlier WHERE device_id=?1")?.exists([device])?;
        if noted == takes {
            return Ok(());
        }
        let sql = match takes {
            true => "INSERT OR IGNORE INTO device_takes_earlier SELECT id FROM account_device WHERE id=?1",
            false => "DELETE FROM device_takes_earlier WHERE device_id=?1",
        };
        let Some(m) = &self.murm else { return self.run(sql, params![device]).map(drop) };
        // As `note_fetched`: not again before the mesh has the last one.
        let now = std::time::Instant::now();
        {
            let mut noted = m.takes_noted.lock().unwrap_or_else(PoisonError::into_inner);
            noted.retain(|_, at| now.duration_since(*at) < TAKES_NOTED_AT_MOST);
            if noted.contains_key(device) {
                return Ok(());
            }
            noted.insert(*device, now);
        }
        let (node, args) = (m.handle.clone(), [murmur::Value::Blob(device.to_vec())]);
        m.spawn(async move {
            if let Err(error) = node.execute_synced(sql, &args).await {
                eprintln!("oy: noting what a device takes: {error}");
            }
        });
        Ok(())
    }

    /// A read barrier (`Store::fresh`): what this hub reads next is no older than what the mesh had committed when
    /// it was called; "later" (`NotConnected`/`TimedOut`) when no majority answers. Before any answer that a copy
    /// behind the others would get wrong for good: "not on Yo", a delivery to a roster that changed, a backup.
    /// Without Murmur this copy is the directory.
    pub async fn fresh(&self) -> rusqlite::Result<()> {
        match &self.murm {
            Some(murm) => murm.fresh().await,
            None => Ok(()),
        }
    }

    /// `fresh`, or a read barrier that passed at most `age` ago (`Store::fresh_within`).
    pub async fn fresh_within(&self, age: std::time::Duration) -> rusqlite::Result<()> {
        match &self.murm {
            Some(murm) => murm.fresh_within(age).await,
            None => Ok(()),
        }
    }

    /// Whether a username (by its skeleton) belongs to anyone in `app` or is reserved there: what registration would
    /// find taken.
    pub fn username_taken(&self, app: &str, skeleton: &[u8]) -> rusqlite::Result<bool> {
        self.conn()
            .prepare_cached(
                "SELECT 1 FROM account_name WHERE app = ?3 AND kind = ?1 AND value = ?2
                 UNION ALL SELECT 1 FROM name_reserved WHERE app = ?3 AND skeleton = CAST(?2 AS TEXT)",
            )?
            .exists(params![KIND_USERNAME, skeleton, app])
    }

    /// A user of `app` by a handle as stored: id, account key, devices and, if `take`, a bundle per device (spec
    /// 3.1). Another app's account is not found: apps never see each other's. Its devices as senders see them
    /// (`lookup_for`).
    pub async fn lookup(
        &self,
        app: &str,
        kind: u8,
        value: &[u8],
        take: bool,
        except: &[Key],
    ) -> rusqlite::Result<Option<Found>> {
        self.lookup_for(app, kind, value, take, except, None, None).await
    }

    /// `lookup` asked by a device of `asker`: an account's own devices see all its devices, anyone else them as
    /// senders see them, its dormant ones left out (db/dormant.rs), with no bundle of theirs taken. `after`: the one
    /// device asked after, which wrote just now (`LOOKUP_LATE`): named also while this node takes it for dormant, or its
    /// Yo would be thrown away as a replaced device's. Never with bundles.
    #[allow(clippy::too_many_arguments)]
    pub async fn lookup_for(
        &self,
        app: &str,
        kind: u8,
        value: &[u8],
        take: bool,
        except: &[Key],
        asker: Option<&UserId>,
        after: Option<&Key>,
    ) -> rusqlite::Result<Option<Found>> {
        let now = crate::now_ms();
        // The dormant devices' keys, left out for someone else (none for the account itself).
        let dormant_keys = |conn: &Connection, user: &UserId| -> rusqlite::Result<Vec<Key>> {
            if asker == Some(user) {
                return Ok(Vec::new());
            }
            let dormancy = self.dormancy(conn, now)?;
            let devices = dormant::devices(conn, user)?;
            let named = after.filter(|_| !take);
            Ok(dormancy.split(&devices).1.into_iter().map(|(d, _)| d.key).filter(|key| Some(key) != named).collect())
        };
        if let Some(murm) = &self.murm {
            // Account metadata is read at the hub's read point, at most READ_POINT_AGE old, as a send reads its
            // recipient (no round trip to the leader; a bundle request's claims go to the leader anyway). A copy
            // behind the others would answer "not on Yo" for a new account: "not found" from it waits for a read
            // barrier and reads again. What it can give that a barrier would not: an account as it was up to
            // READ_POINT_AGE ago (its devices before one added or removed then, the old owner of a name released and
            // taken again within it), as a send sees it; the client's session checks the keys it gets as always.
            murm.fresh_within(crate::mail::READ_POINT_AGE).await?;
            let read = || -> rusqlite::Result<_> {
                // One snapshot: the account, its devices and its name as of one moment, not across a replacement.
                let mut conn = self.conn();
                let conn = conn.transaction()?;
                let id = |row: &rusqlite::Row<'_>| array(row.get(0)?);
                let user: Option<UserId> = match kind {
                    KIND_USER => {
                        row(&conn, "SELECT id FROM account WHERE id = ?1 AND app = ?2", params![value, app], id)?
                    }
                    KIND_ACCOUNT_KEY => row(
                        &conn,
                        "SELECT id FROM account WHERE account_key = ?1 AND app = ?2",
                        params![value, app],
                        id,
                    )?,
                    _ => row(
                        &conn,
                        "SELECT user_id FROM account_name WHERE app = ?3 AND kind = ?1 AND value = ?2",
                        params![kind, value, app],
                        id,
                    )?,
                };
                let found = match user {
                    Some(user) => row(&conn, "SELECT account_key,bot FROM account WHERE id=?", [&user], |r| {
                        Ok((array(r.get(0)?)?, r.get(1)?))
                    })?
                    .map(|found| (user, found)),
                    None => None,
                };
                Ok(match found {
                    Some((user, (account_key, bot))) => {
                        let devices = if take { Vec::new() } else { roster_devices(&conn, &user, None)? };
                        let username = username_of(&conn, &user)?;
                        let dormant = dormant_keys(&conn, &user)?;
                        Some((user, account_key, devices, username, bot, dormant))
                    }
                    None => None,
                })
            };
            let mut found = read()?;
            if found.is_none() {
                murm.fresh().await?;
                found = read()?;
            }
            let Some((user, account_key, roster_devices, username, bot, dormant)) = found else { return Ok(None) };
            let (mut roster_devices, bundles) = if take {
                // No bundle of a dormant device taken: its one-time prekeys stay for when it wakes.
                let except: Vec<Key> = except.iter().chain(&dormant).copied().collect();
                let Some(found) = murm.lookup_bundles(&user, &except).await? else {
                    return Ok(None);
                };
                found
            } else if roster_devices.is_empty() {
                return Ok(None);
            } else {
                (roster_devices, Vec::new())
            };
            roster_devices.retain(|d| !dormant.contains(&d.key));
            return Ok(Some(Found { user_id: user, account_key, devices: roster_devices, bundles, username, bot }));
        }
        self.write(|tx| {
            let id = |row: &rusqlite::Row<'_>| array(row.get(0)?);
            let user: Option<UserId> = match kind {
                KIND_USER => row(tx, "SELECT id FROM account WHERE id = ?1 AND app = ?2", params![value, app], id)?,
                KIND_ACCOUNT_KEY => {
                    row(tx, "SELECT id FROM account WHERE account_key = ?1 AND app = ?2", params![value, app], id)?
                }
                _ => row(
                    tx,
                    "SELECT user_id FROM account_name WHERE app = ?3 AND kind = ?1 AND value = ?2",
                    params![kind, value, app],
                    id,
                )?,
            };
            let Some(user) = user else { return Ok(None) };
            let dormant = dormant_keys(tx, &user)?;
            let Some(Roster { account_key, devices: mut roster_devices }) = roster(tx, &user, None)? else {
                return Ok(None);
            };
            roster_devices.retain(|d| !dormant.contains(&d.key));
            if roster_devices.is_empty() {
                return Ok(None);
            }
            let mut bundles = Vec::new();
            if take {
                let devices: Vec<(Vec<u8>, Key, u32)> = tx
                    .prepare_cached(
                        "SELECT id, device_key, registration_id FROM account_device WHERE user_id = ?1 ORDER BY device_key",
                    )?
                    .query_map([&user], |row| Ok((row.get(0)?, array(row.get(1)?)?, row.get(2)?)))?
                    .collect::<Result<_, _>>()?;
                for (device, device_key, registration_id) in
                    devices.iter().filter(|(_, key, _)| !except.contains(key) && !dormant.contains(key))
                {
                    let (Some(signed), Some(last_resort)) =
                        (prekey(tx, device, SIGNED, false)?, prekey(tx, device, LAST_RESORT, false)?)
                    else {
                        // A device without prekeys: an app from before sessions.
                        continue;
                    };
                    let kyber = prekey(tx, device, KYBER, true)?.unwrap_or(last_resort);
                    let one_time = prekey(tx, device, ONE_TIME, true)?.map(|p| api::Prekey { id: p.id, key: p.key });
                    bundles.push(api::Bundle {
                        device_key: *device_key,
                        registration_id: *registration_id,
                        signed,
                        kyber,
                        one_time,
                    });
                }
            }
            let username = username_of(tx, &user)?;
            let bot = tx.query_row("SELECT bot FROM account WHERE id = ?1", [&user], |row| row.get(0))?;
            Ok(Some(Found { user_id: user, account_key, devices: roster_devices, bundles, username, bot }))
        })
    }

    /// Deletes a device's account (spec 4.2) with everything about it (`remove_user`).
    pub async fn delete_account(&self, device: &DeviceId, now: u64) -> rusqlite::Result<Write<()>> {
        if let Some(murm) = &self.murm {
            return Ok(
                match self.remove_account(murm, "(SELECT user_id FROM account_device WHERE id=?1)", device, now).await?
                {
                    Some(_) => Write::Done(()),
                    None => Write::Refused(Conflict::DeviceGone),
                },
            );
        }
        self.as_device(device, |tx, user| {
            remove_user(tx, &user, now)?;
            Ok(Write::Done(()))
        })
    }

    /// Operator deletion, using the same cleanup as account deletion; unknown users change nothing.
    pub async fn admin_delete_user(&self, user: &UserId, now: u64) -> rusqlite::Result<Option<Vec<(BlobId, u64)>>> {
        if let Some(murm) = &self.murm {
            return self.remove_account(murm, "?1", user, now).await;
        }
        self.write(|tx| {
            if !tx.prepare_cached("SELECT 1 FROM account WHERE id = ?1")?.exists([user])? {
                return Ok(None);
            }
            let blobs = tx
                .prepare_cached("SELECT id, created_at FROM message_blob WHERE user_id = ?1")?
                .query_map([user], blob_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            remove_user(tx, user, now)?;
            Ok(Some(blobs))
        })
    }

    async fn remove_account(
        &self,
        m: &crate::murmur::Store,
        target: &str,
        id: &[u8; 16],
        now: u64,
    ) -> rusqlite::Result<Option<Vec<(BlobId, u64)>>> {
        // What the account and its devices hold is owed (`cleanup`): noted in the same batch, so also if this
        // write's outcome stays unknown and it is committed later.
        let devices = format!("FROM account_device WHERE user_id={target}");
        let account = format!("FROM account WHERE id={target}");
        let batch = vec![
            cleanup::note("device", &devices, params![id, now])?,
            cleanup::note("account", &account, params![id, now])?,
            statement(
                &format!("INSERT INTO account_device_gone SELECT id,?2 {devices} RETURNING id"),
                params![id, now],
            )?,
            statement(&format!("DELETE {account} RETURNING id"), params![id])?,
        ];
        let r = m.batch(batch).await?;
        // Done now if every holder answers, else by `settle_cleanups`: the account is gone either way.
        self.settle(&[cleanup::noted(&r[0].rows)?, cleanup::noted(&r[1].rows)?].concat()).await;
        Ok(r[3].rows.first().map(|_| Vec::new()))
    }

    // ---- groups (spec 3.4) ----

    /// A new group of `app` at revision 1; false if its id is taken (in any app), or was a group that ended.
    pub async fn create_group(
        &self,
        app: &str,
        id: &[u8],
        params: &[u8],
        state: &[u8],
        now: u64,
    ) -> rusqlite::Result<bool> {
        const SQL: &str = "INSERT OR IGNORE INTO grp (id, params, revision, state, updated_at, created_at, app)
             SELECT ?1, ?2, 1, ?3, ?4, ?4, ?5 WHERE NOT EXISTS (SELECT 1 FROM grp_gone WHERE id = ?1)";
        if let Some(m) = &self.murm {
            let stmt = statement(SQL, params![id, params, state, now as i64, app])?;
            return Ok(m.execute(stmt).await?.changes == 1);
        }
        self.one_changed(SQL, params![id, params, state, now as i64, app])
    }

    /// A group's params and state, if it is `app`'s: another app's group is none to it.
    pub fn group(&self, app: &str, id: &[u8]) -> rusqlite::Result<Option<(Vec<u8>, Vec<u8>)>> {
        row(&self.conn(), "SELECT params, state FROM grp WHERE id = ?1 AND app = ?2", params![id, app], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
    }

    /// A group's next revision, only if it is still at `revision` (compare and swap). With Murmur, `digest` (the
    /// request's) is kept as the group's last change in the same batch (`group_change`).
    pub async fn update_group(
        &self,
        id: &[u8],
        revision: u32,
        state: &[u8],
        digest: &[u8; 32],
        now: u64,
    ) -> rusqlite::Result<bool> {
        const SQL: &str =
            "UPDATE grp SET revision = revision + 1, state = ?3, updated_at = ?4 WHERE id = ?1 AND revision = ?2";
        if let Some(m) = &self.murm {
            let batch = vec![
                statement(SQL, params![id, revision, state, now as i64])?,
                statement(
                    "INSERT OR REPLACE INTO grp_change SELECT ?1,?2+1,?4 WHERE EXISTS
                     (SELECT 1 FROM grp WHERE id=?1 AND revision=?2+1 AND state=?3)",
                    params![id, revision, state, digest],
                )?,
            ];
            return Ok(m.batch(batch).await?[0].changes == 1);
        }
        self.one_changed(SQL, params![id, revision, state, now as i64])
    }

    /// The revision a group's last change made and the digest of its request (Murmur only: where a "later" may
    /// follow a change that was committed after all).
    pub fn group_change(&self, id: &[u8]) -> rusqlite::Result<Option<(u32, [u8; 32])>> {
        if self.murm.is_none() {
            return Ok(None);
        }
        row(&self.conn(), "SELECT revision, digest FROM grp_change WHERE id = ?1", [id], |r| {
            Ok((r.get(0)?, array(r.get(1)?)?))
        })
    }

    /// The group ends (its last member left), if it is still at `revision`; its id is gone for good.
    pub async fn end_group(&self, id: &[u8], revision: u32, now: u64) -> rusqlite::Result<bool> {
        if let Some(m) = &self.murm {
            let batch = vec![
                statement(
                    "INSERT OR IGNORE INTO grp_gone SELECT id,?3 FROM grp WHERE id=?1 AND revision=?2",
                    params![id, revision, now],
                )?,
                statement("DELETE FROM grp WHERE id=? AND revision=?", params![id, revision])?,
            ];
            return Ok(m.batch(batch).await?[1].changes == 1);
        }
        self.write(|tx| {
            let ended = tx.execute("DELETE FROM grp WHERE id = ?1 AND revision = ?2", params![id, revision])? == 1;
            if ended {
                tx.execute("INSERT OR IGNORE INTO grp_gone (id, at) VALUES (?1, ?2)", params![id, now as i64])?;
            }
            Ok(ended)
        })
    }

    // ---- reports, support and diagnostics ----

    /// Stores the report of `reported` by an install, the pair's latest; false when there is no such user.
    pub async fn report(&self, install: &Install, reported: &UserId, reason: u8, now: u64) -> rusqlite::Result<bool> {
        const SQL: &str = "INSERT INTO support_report (reporter, reported_id, reason, created_at)
                 SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM account WHERE id = ?2)
                 ON CONFLICT (reporter, reported_id) DO UPDATE SET
                     reason = excluded.reason, created_at = excluded.created_at";
        if let Some(murm) = &self.murm {
            if self.account_key(reported)?.is_none() {
                return Ok(false);
            }
            murm.store_report(install, reported, reason, now).await?;
            return Ok(true);
        }
        let stored = self.conn().prepare_cached(SQL)?.execute(params![install, reported, reason, now])?;
        Ok(stored == 1)
    }

    /// A write to the help threads, one statement: synced in a mesh (every node has every thread, whichever node the
    /// install or the operator reaches), the store's own otherwise. The rows it changed.
    fn support_write(
        &self,
        sql: &str,
        args: &[&dyn crate::murmur::Arg],
    ) -> impl std::future::Future<Output = rusqlite::Result<u64>> + Send + '_ {
        // Owned at once: the borrowed parameters are not Send, and the future holds none of them.
        let statement = crate::murmur::statement(sql, args);
        async move {
            let (sql, args) = statement?;
            if let Some(m) = &self.murm {
                return Ok(m.execute((sql, args)).await?.changes);
            }
            Ok(self.conn().prepare_cached(&sql)?.execute(rusqlite::params_from_iter(args))? as u64)
        }
    }

    /// Stores an install's message to the operator of `app`, up to 1000 messages a thread.
    pub async fn support_message(
        &self,
        app: &str,
        install: &Install,
        text: &str,
        app_version: &str,
        now: u64,
    ) -> rusqlite::Result<Write<()>> {
        // A full thread is retained, never silently trimmed.
        const SQL: &str = "INSERT INTO support(install,from_team,text,created_at,app_version,app)
            SELECT ?1,0,?2,?3,?4,?5 WHERE (SELECT count(*) FROM support WHERE install=?1 AND app=?5)<1000";
        let write = self.support_write(SQL, params![install, text, now, app_version, app]);
        match write.await? {
            0 => Ok(Write::Refused(Conflict::SupportFull)),
            _ => Ok(Write::Done(())),
        }
    }

    /// An install's thread with the operator of `app`.
    pub fn support_thread(&self, app: &str, install: &Install) -> rusqlite::Result<oyip::net::api::SupportThread> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT id,from_team,text,created_at,coalesce(read_at,0) FROM support WHERE install=?1 AND app=?2 ORDER BY created_at,id")?;
        let messages = stmt
            .query_map(params![install, app], |r| {
                Ok(oyip::net::api::SupportMessage {
                    id: r.get(0)?,
                    from_team: r.get(1)?,
                    text: r.get::<_, String>(2)?.into_bytes().into(),
                    created_at: r.get(3)?,
                    read_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let unread = messages.iter().filter(|m| m.from_team == 1 && m.read_at == 0).count() as u32;
        Ok(oyip::net::api::SupportThread { messages, unread })
    }

    /// The team's answers read by the install (`from_team`), or the install's messages handled by the operator.
    pub async fn support_read(
        &self,
        app: Option<&str>,
        install: &Install,
        from_team: bool,
        through: u64,
        now: u64,
    ) -> rusqlite::Result<()> {
        const SQL: &str = "UPDATE support SET read_at=CASE WHEN ?3 THEN coalesce(read_at,?1) ELSE read_at END, done_at=CASE WHEN ?3 THEN done_at ELSE ?1 END WHERE install=?2 AND from_team=?3 AND id<=?4 AND (?5 IS NULL OR app=?5)";

        let write = self.support_write(SQL, params![now, install, from_team, through, app]);
        write.await?;
        Ok(())
    }

    /// The operator's answer, to a thread the install began with `app`; false for none, or a full one.
    pub async fn support_reply(&self, app: &str, install: &Install, text: &str, now: u64) -> rusqlite::Result<bool> {
        const SQL: &str = "INSERT INTO support(install,from_team,text,created_at,app)
            SELECT ?1,1,?2,?3,?4
            WHERE EXISTS (SELECT 1 FROM support WHERE install=?1 AND app=?4)
            AND (SELECT count(*) FROM support WHERE install=?1 AND app=?4)<1000";

        let write = self.support_write(SQL, params![install, text, now, app]);
        Ok(write.await? == 1)
    }

    /// Every thread, by install id (lowercase hex) and app (one install's threads with two apps are two), open ones
    /// first.
    pub fn support_threads(&self) -> rusqlite::Result<serde_json::Value> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT lower(hex(s.install)),max(s.created_at),sum(s.from_team=0 AND s.done_at IS NULL),s.app
            FROM support s GROUP BY s.install,s.app
            ORDER BY (sum(s.from_team=0 AND s.done_at IS NULL)>0) DESC,max(s.created_at) DESC LIMIT 999",
        )?;
        let rows: Vec<_> = stmt.query_map([], |r| Ok(serde_json::json!({"install":r.get::<_,String>(0)?,"at":r.get::<_,i64>(1)?,"unread":r.get::<_,i64>(2)?,"app":r.get::<_,String>(3)?})))?.collect::<rusqlite::Result<_>>()?;
        Ok(serde_json::json!(rows))
    }

    /// An install's thread with `app`, as the operator sees it.
    pub fn admin_support_thread(&self, app: &str, install: &Install) -> rusqlite::Result<serde_json::Value> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id,from_team,text,created_at,read_at,done_at FROM support WHERE install=?1 AND app=?2
             ORDER BY created_at,id",
        )?;
        let rows = stmt.query_map(params![install, app], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"from_team":r.get::<_,bool>(1)?,"text":r.get::<_,String>(2)?,"created_at":r.get::<_,i64>(3)?,"read_at":r.get::<_,Option<i64>>(4)?,"done_at":r.get::<_,Option<i64>>(5)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(serde_json::json!({"messages": rows}))
    }

    /// Deliveries taken in the hour of `now` (`n` more).
    pub fn count_deliveries(&self, now: u64, n: u64) -> rusqlite::Result<()> {
        const SQL: &str = "INSERT INTO stat(metric, hour, value) VALUES ('deliveries', ?1, ?2)
             ON CONFLICT(metric, key, hour) DO UPDATE SET value = value + excluded.value";

        self.run(SQL, params![now / HOUR_MS, n])
    }

    /// One signed request (3.3) a sender sent, counted in its hour; kept 25 hours, for the operator's Users page
    /// ("Requests 24h"). Only requests: a contact's delivery is sealed and never counted by sender.
    pub fn count_request(&self, sender: &UserId, now: u64) -> rusqlite::Result<()> {
        let hour = (now / 3_600_000) as i64;

        let conn = self.conn();
        conn.prepare_cached(
            "INSERT INTO stat_request (user_id, hour, n) VALUES (?1, ?2, 1)
             ON CONFLICT(user_id, hour) DO UPDATE SET n = n + 1",
        )?
        .execute(params![sender, hour])?;
        conn.prepare_cached("DELETE FROM stat_request WHERE hour < ?1")?.execute([hour - 25])?;
        Ok(())
    }

    /// Events counted in the minute of `now`, `(kind, n)`: counts only, nothing of who or what (1).
    pub fn count_events(&self, now: u64, counts: &[(&str, u64)]) -> rusqlite::Result<()> {
        let minute = (now / 60_000) as i64;
        self.local_write(|tx| {
            let mut add = tx.prepare_cached(
                "INSERT INTO stat_minute (kind, minute, n) VALUES (?1, ?2, ?3)
                 ON CONFLICT(kind, minute) DO UPDATE SET n = n + excluded.n",
            )?;
            let mut hourly = tx.prepare_cached(
                "INSERT INTO stat(metric, hour, value) VALUES (?1, ?2, ?3)
                 ON CONFLICT(metric, key, hour) DO UPDATE SET value = value + excluded.value",
            )?;
            for (kind, n) in counts {
                add.execute(params![kind, minute, n])?;
                hourly.execute(params![kind, minute / 60, n])?;
            }
            tx.execute("DELETE FROM stat_minute WHERE minute < ?1", [minute - 120])?;
            Ok(())
        })
    }

    /// The levels at `now` into its hour, counts only, nothing of who or what (1): the hourly sample
    /// keeps an hour's first (a restart within the hour takes none); `problems_only` the open problems alone, right
    /// after one is marked done, replacing the hour's.
    pub fn sample_levels(&self, now: u64, problems_only: bool) -> rusqlite::Result<()> {
        // The problems: the mesh's groups once the mesh has them (every node's reports, db/mesh_stat.rs), else this
        // hub's own.
        let mesh = self.murm.is_some() && self.has_mesh_tables()?;
        let (groups, installs, same) = if mesh {
            ("mesh_diag", "mesh_diag_install", "d.signature = i.signature")
        } else {
            ("diag", "diag_install", "d.id = i.diagnostic_id")
        };
        let open = |kind| format!("SELECT coalesce(sum(count), 0) FROM {groups} WHERE done = 0 AND kind = '{kind}'");
        let problems = [("open-errors", open("error")), ("open-crashes", open("crash"))];
        const OTHERS: [(&str, &str); 5] = [
            ("queue-envelopes", "SELECT count(*) FROM inbox_message"),
            ("queue-media-bytes", "SELECT coalesce(sum(size), 0) FROM message_blob"),
            ("active-24h", "SELECT count(DISTINCT user_id) FROM account_device WHERE last_seen_at > ?1 - 86400000"),
            // People, not bots (`is_bot`): an account with a person's device heard from in 48 hours.
            (
                "active-48h",
                "SELECT count(DISTINCT d.user_id) FROM account_device d LEFT JOIN account a ON a.id = d.user_id \
                 WHERE d.last_seen_at > ?1 - 172800000 AND NOT (coalesce(a.bot, 0) = 1 OR coalesce(d.app, '') LIKE 'yogpt/%')",
            ),
            (
                "active-30d",
                "SELECT count(DISTINCT user_id) FROM account_device WHERE last_seen_at > ?1 - 30 * 86400000",
            ),
        ];
        const OTHERS_MURM: [(&str, &str); 5] = [
            (
                "queue-envelopes",
                "SELECT count(*) FROM (SELECT 1 FROM message WHERE {message} UNION ALL
                 SELECT 1 FROM stray.group_message WHERE {group_message})",
            ),
            ("queue-media-bytes", "SELECT bytes FROM stray.blob_disk WHERE id=1"),
            OTHERS[2],
            OTHERS[3],
            OTHERS[4],
        ];
        // Messages to several accounts (db/shared.rs): the rows that wait, the bodies, the age of the oldest of each in
        // seconds, and the rows held back because the device's build does not read them. Of `message` its age too.
        const SHARED: [(&str, &str); 6] = [
            ("group-messages", "SELECT count(*) FROM stray.group_message WHERE {group_message}"),
            ("group-bodies", "SELECT count(*) FROM stray.group_body WHERE {group_body}"),
            (
                "message-oldest-s",
                "SELECT coalesce(max(0, (?1 - min(received_at)) / 1000), 0) FROM message WHERE {message}",
            ),
            (
                "group-message-oldest-s",
                "SELECT coalesce(max(0, (?1 - min(received_at)) / 1000), 0) FROM stray.group_message WHERE {group_message}",
            ),
            (
                "group-body-oldest-s",
                "SELECT coalesce(max(0, (?1 - min(received_at)) / 1000), 0) FROM stray.group_body WHERE {group_body}",
            ),
            (
                "group-held-back",
                "SELECT count(*) FROM stray.group_message JOIN (SELECT id AS whose, app FROM account_device) d
                 ON d.whose = unhex(group_message.device) WHERE {group_message}
                 AND least > CAST(substr(coalesce(d.app, '/0'), instr(coalesce(d.app, '/0'), '/') + 1) AS INTEGER)",
            ),
        ];
        let is_murm = self.murm.is_some();
        // The devices as the whole mesh saw them where it has them (`device_seen`), else as this hub did.
        let devices = if is_murm && self.has_mesh_tables()? { mesh_stat::MESH_DEVICES } else { "account_device" };
        let on_devices = |sql: &str| sql.replace("FROM account_device", &format!("FROM {devices}"));
        let others: Vec<(&str, String)> = if problems_only {
            vec![]
        } else if is_murm {
            let filled = |sql: &str| {
                let sql = on_devices(sql);
                let tables = ["message", "group_message", "group_body"];
                tables.iter().fold(sql, |sql, t| sql.replace(&format!("{{{t}}}"), &shared::undeleted_in(t)))
            };
            let shared = SHARED.iter().filter(|(k, _)| !k.starts_with("group-") || self.looks());
            OTHERS_MURM.iter().chain(shared).map(|(k, q)| (*k, filled(q))).collect()
        } else {
            OTHERS.iter().map(|(k, q)| (*k, q.to_string())).collect()
        };
        let hour = (now / 3_600_000) as i64;
        self.local_write(|tx| {
            let mut put = tx.prepare_cached(if problems_only {
                "INSERT OR REPLACE INTO stat (metric, hour, value) VALUES (?1, ?2, ?3)"
            } else {
                "INSERT OR IGNORE INTO stat (metric, hour, value) VALUES (?1, ?2, ?3)"
            })?;
            for (kind, sql) in problems.iter().map(|(k, q)| (*k, q.as_str())).chain(others.iter().map(|(k, q)| (*k, q.as_str()))) {
                let mut query = tx.prepare_cached(sql)?;
                let value: i64 = if query.parameter_count() == 1 {
                    query.query_row([now as i64], |r| r.get(0))
                } else {
                    query.query_row([], |r| r.get(0))
                }?;
                put.execute(params![kind, hour, value])?;
            }
            if !problems_only {
                // The devices (phones and watches, `device_app`) seen within 24 hours, and of them the installs that
                // sent an error or crash in those 24 hours (a row without `at`: its day's start; what is no fault of
                // the app left out, `NOT_THE_APPS`): the error-free share of who is still here, in all and per phone
                // platform.
                let own = own_problem_sql();
                let (on_device, on_report) = (device_app("app"), device_app("d.app"));
                for (suffix, like) in [("", "%"), (":ios", "ios/%"), (":android", "android/%")] {
                    let phones = on_devices(&format!(
                        "SELECT count(*) FROM account_device WHERE last_seen_at > ?1 - 86400000 AND app LIKE ?2 \
                         AND {on_device}"
                    ));
                    let hit = format!(
                        "SELECT count(DISTINCT i.install) FROM {installs} i JOIN {groups} d ON {same} \
                         WHERE coalesce(i.at, i.day * 86400000) > ?1 - 86400000 AND d.os NOT LIKE 'mac%' \
                         AND d.app LIKE ?2 AND {on_report} AND {own}"
                    );
                    for (kind, sql) in [("phones-24h", phones.clone()), ("problem-installs-24h", hit)] {
                        let value: i64 = tx.prepare_cached(&sql)?.query_row(params![now as i64, like], |r| r.get(0))?;
                        put.execute(params![format!("{kind}{suffix}"), hour, value])?;
                    }
                }
                // The devices per build (`build:ios/202611191626`, `build:watchos/…`, `build:unknown` for none named)
                // seen within 48 hours, of the device apps (`device_app`; bots and the CLI left out): the operator's
                // releases over time. Counts only.
                // 48 hours, not 24: last seen is written once a day, so a phone used every day stays in the window
                // and the hourly shares move smoothly instead of stepping each time a day-old touch ages out.
                let mut builds = tx.prepare_cached(&on_devices(&format!(
                    "SELECT 'build:' || coalesce(app, 'unknown'), count(*) FROM account_device WHERE last_seen_at > ?1 - 172800000 \
                     AND (app IS NULL OR {on_device}) GROUP BY 1",
                )))?;
                let rows = builds
                    .query_map([now as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (kind, value) in rows {
                    put.execute(params![kind, hour, value])?;
                }
                // The same 48-hour window by install source (`source:play`, `source:fdroid`, `source:github`,
                // `source:android` for older or debug Android builds, `source:ios`, `source:cli`, the watches by their
                // platform, `source:watchos` and `source:wearos`): counts only.
                let mut sources = tx.prepare_cached(&on_devices(&format!(
                    "SELECT 'source:' || CASE \
                     WHEN app LIKE 'ios/%' THEN 'ios' \
                     WHEN app LIKE 'cli/%' THEN 'cli' \
                     WHEN app LIKE 'watchos/%' THEN 'watchos' \
                     WHEN app LIKE 'wearos/%' THEN 'wearos' \
                     WHEN instr(coalesce(version, ''), '+') > 0 \
                          AND substr(version, instr(version, '+') + 1) IN ('play', 'fdroid', 'github') \
                          THEN substr(version, instr(version, '+') + 1) \
                     ELSE 'android' END, count(*) \
                     FROM account_device WHERE last_seen_at > ?1 - 172800000 \
                     AND ({on_device} OR app LIKE 'cli/%') GROUP BY 1",
                )))?;
                let rows = sources
                    .query_map([now as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (kind, value) in rows {
                    put.execute(params![kind, hour, value])?;
                }
                // Count this holder's waiting envelopes by age.
                let mut ages = [0i64; QUEUE_AGES.len()];
                if is_murm {
                    let sql = format!(
                        "SELECT coalesce(sum(age < 3600000), 0), coalesce(sum(age >= 3600000 AND age < 21600000), 0),
                         coalesce(sum(age >= 21600000 AND age < 86400000), 0),
                         coalesce(sum(age >= 86400000 AND age < 604800000), 0), coalesce(sum(age >= 604800000), 0)
                         FROM (SELECT ?1 - received_at AS age FROM message WHERE {}
                         UNION ALL SELECT ?1 - received_at FROM stray.group_message WHERE {})",
                        inbox::undeleted!(),
                        shared::undeleted_in("group_message")
                    );
                    let row = tx.prepare_cached(&sql)?.query_row([now as i64], |r| {
                        Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get::<_, i64>(4)?])
                    })?;
                    ages.iter_mut().zip(row).for_each(|(n, add)| *n += add);
                } else {
                    let sources=&["inbox_message"];
                    for source in sources {
                        let sql = format!(
                            "SELECT coalesce(sum(age < 3600000), 0), coalesce(sum(age >= 3600000 AND age < 21600000), 0),
                             coalesce(sum(age >= 21600000 AND age < 86400000), 0),
                             coalesce(sum(age >= 86400000 AND age < 604800000), 0), coalesce(sum(age >= 604800000), 0)
                             FROM (SELECT ?1 - received_at AS age FROM {source})"
                        );
                        let row = tx.prepare_cached(&sql)?.query_row([now as i64], |r| {
                            Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get::<_, i64>(4)?])
                        })?;
                        ages.iter_mut().zip(row).for_each(|(n, add)| *n += add);
                    }
                }
                for (kind, value) in QUEUE_AGES.iter().zip(ages) {
                    put.execute(params![kind, hour, value])?;
                }
            }
            Ok(())
        })
    }

    /// A crash or error report, with the install that sent it (none: the hub's own), by the day.
    pub fn diagnostic(
        &self,
        kind: &str,
        payload: &serde_json::Value,
        install: Option<&Install>,
        now: u64,
    ) -> rusqlite::Result<()> {
        self.local_write(|tx| {
            let uuid = payload["uuid"].as_str().map(str::to_ascii_lowercase);
            if let Some(uuid) = &uuid {
                // Whether it is known, asked by a write that changes nothing: so the transaction waits here for another
                // writer of local.db (`busy_timeout`). Begun with a read, its first write would be refused at once.
                if tx.execute("UPDATE diag_seen SET uuid = uuid WHERE uuid = ?1", [uuid])? > 0 {
                    return Ok(());
                }
            }
            let id = diagnostic_write(tx, kind, payload, now)?;
            if self.murm.is_some() {
                // For the mesh's groups too, at the next flush (db/mesh_stat.rs).
                let field = |name| payload[name].as_str().unwrap_or("");
                tx.execute(
                    "INSERT INTO local.diag_pending(kind,signature,count,at,app,os,model,payload,uuid,install,expected)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                    params![
                        kind,
                        diagnostic_signature(kind, payload),
                        field("count").parse::<i64>().unwrap_or(1).max(1),
                        now as i64,
                        field("app"),
                        field("os"),
                        field("model"),
                        payload.to_string(),
                        uuid,
                        install,
                        field("severity") == "expected"
                    ],
                )?;
            }
            if let Some(uuid) = uuid {
                tx.execute("INSERT INTO diag_seen(uuid, diagnostic_id) VALUES (?1, ?2)", params![uuid, id])?;
            }
            if let Some(install) = install {
                tx.execute(
                    "INSERT INTO diag_install(diagnostic_id, install, day, at) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(diagnostic_id, install, day) DO UPDATE SET at = ?4",
                    params![id, install, now / DAY_MS, to_the_hour(now) as i64],
                )?;
            }
            Ok(())
        })
    }

    pub fn diagnostics(&self) -> rusqlite::Result<serde_json::Value> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id,kind,count,first_seen,last_seen,app,os,model,payload,done,
            (SELECT count(DISTINCT install) FROM diag_install WHERE diagnostic_id=d.id), done_builds, done_at,
            (SELECT json_group_array(json_array(app, count, last_seen)) FROM diag_build WHERE diagnostic_id=d.id),
            (SELECT json_group_object(hour, value) FROM stat WHERE metric = 'diag' AND key = CAST(d.id AS TEXT)
             AND hour >= unixepoch() / 3600 - 8 * 24)
            FROM diag d ORDER BY last_seen DESC",
        )?;
        let json =
            |text: Option<String>| text.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(serde_json::Value::Null);
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({
            "id":r.get::<_,i64>(0)?, "kind":r.get::<_,String>(1)?, "count":r.get::<_,i64>(2)?,
            "first_seen":r.get::<_,i64>(3)?, "last_seen":r.get::<_,i64>(4)?, "app":r.get::<_,String>(5)?,
            "os":r.get::<_,String>(6)?, "model":r.get::<_,String>(7)?, "payload":r.get::<_,String>(8)?, "done":r.get::<_,bool>(9)?,
            "installs":r.get::<_,i64>(10)?, "done_builds":r.get::<_,Option<String>>(11)?, "done_at":r.get::<_,Option<i64>>(12)?,
            // [[app, reports, last seen]] and {hour: reports} (hours since 1970, the last 8 days).
            "builds":json(r.get(13)?), "hours":json(r.get(14)?)
        })))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(serde_json::json!(rows))
    }

    /// Marked done (with the newest build per platform it came in so far, and when) or open again.
    pub fn diagnostic_done(&self, id: i64, done: bool, now: u64) -> rusqlite::Result<()> {
        self.local_write(|tx| {
            let apps: Vec<String> = tx
                .prepare("SELECT app FROM diag_build WHERE diagnostic_id = ?1")?
                .query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let builds = done.then(|| newest_builds(apps.iter().map(String::as_str)));
            tx.execute(
                "UPDATE diag SET done = ?2, done_builds = ?3, done_at = CASE WHEN ?2 THEN ?4 END WHERE id = ?1",
                params![id, done, builds, now as i64],
            )?;
            Ok(())
        })
    }

    /// A support message done (`Some(at)`) or open again.
    pub async fn message_done(&self, id: i64, done: Option<u64>) -> rusqlite::Result<bool> {
        let write = self.support_write("UPDATE support SET done_at=?1 WHERE id=?2", params![done, id]);
        Ok(write.await? == 1)
    }

    // ---- storage (spec 4.3) ----

    /// The storage of a user: its version and sealed bytes.
    pub fn storage(&self, user: &UserId) -> rusqlite::Result<Option<Sealed>> {
        row(&self.conn(), "SELECT version, data FROM account_storage WHERE user_id = ?1", [user], |row| {
            Ok((row.get::<_, i64>(0)? as u64, row.get(1)?))
        })
    }

    /// Replaces a user's storage if it is at version `replaces` (0: none); else `Err` with the current one. `before`:
    /// the device is on a build from before the vault; if it holds the vault, nothing is replaced: `Err(None)`
    /// (`account::put_storage`).
    pub async fn put_storage(
        &self,
        device: &DeviceId,
        replaces: u64,
        data: &[u8],
        before: bool,
        now: u64,
    ) -> rusqlite::Result<Write<Result<(), Option<Sealed>>>> {
        if let Some(m) = &self.murm {
            let batch = vec![
                statement("INSERT INTO account_storage SELECT d.user_id,?2+1,?3,?4 FROM account_device d WHERE d.id=?1
                    AND coalesce((SELECT version FROM account_storage WHERE user_id=d.user_id),0)=?2
                    AND NOT (?5 AND EXISTS(SELECT 1 FROM account_mailbox WHERE user_id=d.user_id AND kind=0 AND id=d.device_key))
                    ON CONFLICT(user_id) DO UPDATE SET version=excluded.version,data=excluded.data,updated_at=excluded.updated_at",
                    params![device,replaces,data,now,before])?,
                statement("SELECT coalesce(s.version,0),coalesce(s.data,x''),?2 AND EXISTS(SELECT 1 FROM account_mailbox WHERE user_id=d.user_id AND kind=0 AND id=d.device_key)
                    FROM account_device d LEFT JOIN account_storage s ON s.user_id=d.user_id WHERE d.id=?1",params![device,before])?,
            ];
            let r = m.batch(batch).await?;
            return Ok(match r[1].rows.first() {
                None => Write::Refused(Conflict::DeviceGone),
                Some(_) if r[0].changes > 0 => Write::Done(Ok(())),
                Some(row) if field::<u64>(row, 2)? != 0 => Write::Done(Err(None)),
                Some(row) => Write::Done(Err(Some((field(row, 0)?, field(row, 1)?)))),
            });
        }
        self.as_device(device, |tx, user| {
            let current: Sealed =
                row(tx, "SELECT version, data FROM account_storage WHERE user_id = ?1", [&user], |row| {
                    Ok((row.get::<_, i64>(0)? as u64, row.get(1)?))
                })?
                .unwrap_or_default();
            let mut holds = tx.prepare_cached(
                "SELECT 1 FROM account_device d JOIN account_mailbox m
                 ON m.user_id = d.user_id AND m.kind = 0 AND m.id = d.device_key WHERE d.id = ?1",
            )?;
            if before && holds.exists([device])? {
                return Ok(Write::Done(Err(None)));
            }
            if current.0 != replaces {
                return Ok(Write::Done(Err(Some(current))));
            }
            tx.prepare_cached(
                "INSERT INTO account_storage (user_id, version, data, updated_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (user_id) DO UPDATE SET
                     version = excluded.version, data = excluded.data, updated_at = excluded.updated_at",
            )?
            .execute(params![user, (replaces + 1) as i64, data, now])?;
            Ok(Write::Done(Ok(())))
        })
    }

    // ---- backups (spec 2.4) ----

    /// Stores a user's backup record; a locator that is another user's, or any user's id, is refused.
    pub async fn put_backup(
        &self,
        device: &DeviceId,
        locator: Option<&[u8]>,
        record: &[u8],
        auth: &BackupAuth,
        now: u64,
    ) -> rusqlite::Result<Write<()>> {
        if let Some(m) = &self.murm {
            let batch = vec![
                statement("SELECT id FROM account_device WHERE id=?",params![device])?,
                statement("INSERT INTO account_backup SELECT user_id,?2,?3,?4,?5,?6 FROM account_device d WHERE id=?1
                    AND NOT EXISTS(SELECT 1 FROM account WHERE id=?2)
                    AND NOT EXISTS(SELECT 1 FROM account_backup WHERE locator=?2 AND user_id!=d.user_id)
                    ON CONFLICT(user_id) DO UPDATE SET locator=excluded.locator,record=excluded.record,updated_at=excluded.updated_at,auth_passkey=excluded.auth_passkey,auth_code=excluded.auth_code",
                    params![device,locator,record,now,auth.passkey,auth.code])?,
            ];
            let r = m.batch(batch).await?;
            return Ok(if r[0].rows.is_empty() {
                Write::Refused(Conflict::DeviceGone)
            } else if r[1].changes == 0 {
                Write::Refused(Conflict::LocatorTaken)
            } else {
                Write::Done(())
            });
        }
        self.as_device(device, |tx, user| {
            if let Some(locator) = locator {
                let taken = tx
                    .prepare_cached(
                        "SELECT 1 FROM account_backup WHERE locator = ?1 AND user_id != ?2
                         UNION ALL SELECT 1 FROM account WHERE id = ?1",
                    )?
                    .exists(params![locator, user])?;
                if taken {
                    return Ok(Write::Refused(Conflict::LocatorTaken));
                }
            }
            tx.prepare_cached(
                "INSERT INTO account_backup (user_id, locator, record, updated_at, auth_passkey, auth_code)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (user_id) DO UPDATE SET
                     locator = excluded.locator, record = excluded.record, updated_at = excluded.updated_at,
                     auth_passkey = excluded.auth_passkey, auth_code = excluded.auth_code",
            )?
            .execute(params![user, locator, record, now, auth.passkey, auth.code])?;
            Ok(Write::Done(()))
        })
    }

    /// `put_backup` where the account has none and no vault; never a change to a row that is there. One under the same
    /// recovery key is this write sent again, its answer lost: done, and left as it is (a passkey may have come to it).
    /// Checked in the write itself, in a mesh at its leader, so of two devices' first backups one is stored and the
    /// other refused.
    pub async fn put_first_backup(
        &self,
        device: &DeviceId,
        locator: Option<&[u8]>,
        record: &[u8],
        auth: &BackupAuth,
        now: u64,
    ) -> rusqlite::Result<Write<()>> {
        const STORE: &str =
            "INSERT OR IGNORE INTO account_backup SELECT user_id,?2,?3,?4,?5,?6 FROM account_device d WHERE id=?1
            AND NOT EXISTS(SELECT 1 FROM account WHERE id=?2)
            AND NOT EXISTS(SELECT 1 FROM account_backup WHERE locator=?2 OR user_id=d.user_id)
            AND NOT EXISTS(SELECT 1 FROM account_vault v WHERE v.user_id=d.user_id)";
        const THERE: &str = "SELECT 1 FROM account_backup b JOIN account_device d ON d.user_id=b.user_id
            WHERE d.id=?1 AND b.locator=?2 AND NOT EXISTS(SELECT 1 FROM account_vault v WHERE v.user_id=d.user_id)";
        let answer = |stored: bool, there: bool| match stored || there {
            true => Write::Done(()),
            false => Write::Refused(Conflict::BackupThere),
        };
        if let Some(m) = &self.murm {
            let batch = vec![
                statement("SELECT id FROM account_device WHERE id=?", params![device])?,
                statement(STORE, params![device, locator, record, now, auth.passkey, auth.code])?,
                statement(THERE, params![device, locator])?,
            ];
            let r = m.batch(batch).await?;
            return Ok(match r[0].rows.is_empty() {
                true => Write::Refused(Conflict::DeviceGone),
                false => answer(r[1].changes > 0, !r[2].rows.is_empty()),
            });
        }
        self.as_device(device, |tx, _| {
            let stored =
                tx.prepare_cached(STORE)?.execute(params![device, locator, record, now, auth.passkey, auth.code])?;
            Ok(answer(stored > 0, tx.prepare_cached(THERE)?.exists(params![device, locator])?))
        })
    }

    /// A backup record by its user id or, where no user has that id, by its locator.
    pub fn backup(&self, id: &[u8]) -> rusqlite::Result<Option<(Vec<u8>, BackupAuth)>> {
        let key = |value: Option<Vec<u8>>| value.and_then(|v| v.try_into().ok());
        row(
            &self.conn(),
            "SELECT record, auth_passkey, auth_code FROM account_backup WHERE user_id = ?1
             UNION ALL SELECT record, auth_passkey, auth_code FROM account_backup
                 WHERE locator = ?1 AND NOT EXISTS (SELECT 1 FROM account WHERE id = ?1)
             LIMIT 1",
            [id],
            |row| Ok((row.get(0)?, BackupAuth { passkey: key(row.get(1)?), code: key(row.get(2)?) })),
        )
    }

    /// Whether the account has a backup, for its own devices (`HEADER_BACKUP`).
    pub fn has_backup(&self, user: &UserId) -> rusqlite::Result<bool> {
        self.conn().prepare_cached("SELECT 1 FROM account_backup WHERE user_id = ?1")?.exists([user])
    }

    /// The app of the account whose backup `backup` finds by `id`.
    pub fn backup_app(&self, id: &[u8]) -> rusqlite::Result<Option<String>> {
        row(
            &self.conn(),
            "SELECT a.app FROM account_backup b JOIN account a ON a.id = b.user_id WHERE b.user_id = ?1
             UNION ALL SELECT a.app FROM account_backup b JOIN account a ON a.id = b.user_id
                 WHERE b.locator = ?1 AND NOT EXISTS (SELECT 1 FROM account WHERE id = ?1)
             LIMIT 1",
            [id],
            |r| r.get(0),
        )
    }

    // ---- blobs (spec 4.3) ----

    /// Whether a user's quota has room for `size` bytes now; `put_blob` asks again as it stores.
    pub fn blob_quota_left(&self, user: &UserId, size: u64, now: u64, quota: &BlobQuota) -> rusqlite::Result<bool> {
        if self.murm.is_some() {
            let user = crate::blobs::hex(user);
            let conn = self.conn();
            let (count, bytes): (u32, u64) = row(
                &conn,
                "SELECT count,bytes FROM stray.blob_day WHERE user_id=? AND day=?",
                params![user, now / DAY_MS],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
            .unwrap_or_default();
            let stored =
                row(&conn, "SELECT bytes FROM stray.blob_usage WHERE user_id=?", [user], |r| r.get::<_, u64>(0))?
                    .unwrap_or_default();
            return Ok(count < quota.per_day && bytes + size <= quota.bytes_per_day && stored + size <= quota.stored);
        }
        blob_quota_left(&self.conn(), user, size, now, quota)
    }

    /// The bytes of all blobs stored.
    pub fn blobs_stored(&self) -> rusqlite::Result<u64> {
        if self.murm.is_some() {
            return self.conn().query_row("SELECT bytes FROM stray.blob_disk WHERE id=1", [], |r| r.get(0));
        }
        self.conn()
            .prepare_cached("SELECT coalesce(sum(size), 0) FROM message_blob")?
            .query_row([], |row| row.get::<_, i64>(0).map(|n| n as u64))
    }

    pub async fn blob_exists(&self, id: &BlobId) -> rusqlite::Result<bool> {
        if self.murm.is_some() {
            return Ok(self.blob_ready_state(id).await?.is_some());
        }
        self.conn().prepare_cached("SELECT 1 FROM message_blob WHERE id = ?1")?.exists([id])
    }

    /// A blob there and ready (`Some(true)`), there with its file on its way (`Some(false)`), or none.
    pub async fn blob_ready_state(&self, id: &BlobId) -> rusqlite::Result<Option<bool>> {
        if let Some(m) = &self.murm {
            return Ok(m.find_blob(id).await?.map(|_| true));
        }
        row(&self.conn(), "SELECT ready FROM message_blob WHERE id = ?1", [id], |row| row.get(0))
    }

    /// Stores a blob's row, not ready, if the id is free and the quota has room.
    pub fn put_blob(
        &self,
        device: &DeviceId,
        id: &BlobId,
        size: u64,
        fetches: u32,
        now: u64,
        quota: &BlobQuota,
    ) -> rusqlite::Result<BlobPut> {
        self.put_blob_within(device, id, size, fetches, now, quota, None)
    }

    /// `put_blob`, and the bytes of all blobs of the uploader's app within `total` (`[apps.NAME.totals] blob_bytes`),
    /// checked in the same transaction: two uploads at once never pass it together.
    #[allow(clippy::too_many_arguments)]
    pub fn put_blob_within(
        &self,
        device: &DeviceId,
        id: &BlobId,
        size: u64,
        fetches: u32,
        now: u64,
        quota: &BlobQuota,
        total: Option<u64>,
    ) -> rusqlite::Result<BlobPut> {
        self.write(|tx| {
            let Some(user) = user_of_device(tx, device)? else { return Ok(BlobPut::DeviceGone) };
            let ready: Option<bool> = row(tx, "SELECT ready FROM message_blob WHERE id = ?1", [id], |row| row.get(0))?;
            match ready {
                Some(true) => return Ok(BlobPut::Taken),
                Some(false) => return Ok(BlobPut::Unfinished),
                None => {}
            }
            if !blob_quota_left(tx, &user, size, now, quota)? {
                return Ok(BlobPut::Quota);
            }
            if let Some(most) = total {
                let stored: u64 = tx.query_row(
                    "SELECT coalesce(sum(b.size), 0) FROM message_blob b JOIN account a ON a.id = b.user_id
                     WHERE a.app = (SELECT app FROM account WHERE id = ?1)",
                    [&user],
                    |r| r.get(0),
                )?;
                if stored.saturating_add(size) > most {
                    return Ok(BlobPut::Full);
                }
            }
            tx.prepare_cached(
                "INSERT INTO message_blob (id, user_id, size, fetches_left, created_at, ready) VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            )?
            .execute(params![id, user, size as i64, fetches, now])?;
            tx.prepare_cached(
                "INSERT INTO message_blob_quota (user_id, day, count, bytes) VALUES (?1, ?2, 1, ?3)
                 ON CONFLICT (user_id, day) DO UPDATE SET count = count + 1, bytes = bytes + excluded.bytes",
            )?
            .execute(params![user, (now / DAY_MS) as i64, size as i64])?;
            Ok(BlobPut::Stored)
        })
    }

    /// The file is in place, the blob handed out from now on; `false`: its row went meanwhile, the upload failed.
    pub fn blob_ready(&self, id: &BlobId, created_at: u64) -> rusqlite::Result<bool> {
        self.one_changed(
            "UPDATE message_blob SET ready = 1, gets_left = fetches_left + 3 WHERE id = ?1 AND created_at = ?2 AND ready = 0",
            params![id, created_at as i64],
        )
    }

    /// A GET reserves only an abuse-budget slot. Cut-off streams return it.
    pub fn take_blob_get(&self, id: &BlobId, now: u64, ttl_ms: u64) -> rusqlite::Result<Option<(u64, u64)>> {
        row(
            &self.conn(),
            "UPDATE message_blob SET gets_left = gets_left - 1 WHERE id = ?1 AND ready = 1
             AND fetches_left > 0 AND gets_left > 0 AND created_at >= ?2 RETURNING size, created_at",
            params![id, now.saturating_sub(ttl_ms) as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    /// Whether `take_blob_get` would take the blob now (`cutoff`: the oldest `created_at` still served); takes nothing.
    pub fn blob_fetchable(&self, id: &BlobId, cutoff: u64) -> rusqlite::Result<bool> {
        self.conn()
            .prepare_cached(
                "SELECT 1 FROM message_blob WHERE id = ?1 AND ready = 1
                 AND fetches_left > 0 AND gets_left > 0 AND created_at >= ?2",
            )?
            .exists(params![id, cutoff as i64])
    }

    pub fn return_blob_get(&self, id: &BlobId, created_at: u64) -> rusqlite::Result<()> {
        self.run(
            "UPDATE message_blob SET gets_left = gets_left + 1 WHERE id = ?1 AND created_at = ?2",
            params![id, created_at as i64],
        )
    }

    /// One anonymous acknowledgement is one fetch, one with a `tag` counted already none; the last deletes the row
    /// immediately.
    pub fn ack_blob(
        &self,
        id: &BlobId,
        tag: Option<&[u8; 16]>,
        now: u64,
        ttl_ms: u64,
    ) -> rusqlite::Result<Option<u64>> {
        self.write(|tx| {
            if let Some(tag) = tag {
                let new = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO message_blob_ack (blob_id, tag)
                         SELECT id, ?2 FROM message_blob WHERE id = ?1 AND ready = 1 AND created_at >= ?3",
                    )?
                    .execute(params![id, tag, now.saturating_sub(ttl_ms) as i64])?;
                if new == 0 {
                    return Ok(None);
                }
            }
            let last: Option<u64> = tx.prepare_cached(
                "UPDATE message_blob SET fetches_left = fetches_left - 1 WHERE id = ?1 AND ready = 1
                 AND fetches_left > 0 AND created_at >= ?2 RETURNING CASE WHEN fetches_left = 0 THEN created_at ELSE NULL END"
            )?.query_row(params![id, now.saturating_sub(ttl_ms) as i64], |row| row.get::<_, Option<u64>>(0)).optional()?.flatten();
            if last.is_some() {
                tx.execute("DELETE FROM message_blob WHERE id = ?1", [id])?;
            }
            Ok(last)
        })
    }

    /// Names the final number of fetches of an open blob (`OPEN_BLOB`), those acknowledged before counted.
    pub fn close_blob(
        &self,
        id: &BlobId,
        user: &UserId,
        fetches: u32,
        now: u64,
        ttl_ms: u64,
    ) -> rusqlite::Result<BlobClose> {
        self.write(|tx| {
            let found: Option<(i64, i64, i64)> = row(
                tx,
                "SELECT fetches_left, gets_left, created_at FROM message_blob
                 WHERE id = ?1 AND user_id = ?2 AND ready = 1 AND created_at >= ?3",
                params![id, user, now.saturating_sub(ttl_ms) as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let Some((left, gets_left, created_at)) = found else { return Ok(BlobClose::Unknown) };
            if left <= i64::from(MAX_BLOB_FETCHES) {
                return Ok(BlobClose::NotOpen);
            }
            let (open, fetches) = (i64::from(OPEN_BLOB), i64::from(fetches));
            let left = fetches - (open - left);
            if left <= 0 {
                tx.execute("DELETE FROM message_blob WHERE id = ?1", [id])?;
                return Ok(BlobClose::Gone(created_at as u64));
            }
            // The GETs so far count as they would have, but whoever is still to fetch it always can.
            let gets_left = (fetches + 3 - (open + 3 - gets_left)).max(left + 3);
            tx.execute(
                "UPDATE message_blob SET fetches_left = ?2, gets_left = ?3 WHERE id = ?1",
                params![id, left, gets_left],
            )?;
            Ok(BlobClose::Closed)
        })
    }

    pub fn delete_blob(&self, id: &BlobId) -> rusqlite::Result<()> {
        self.run("DELETE FROM message_blob WHERE id = ?1", [id])
    }

    /// Deletes blobs past their time, or not ready for an hour, and returns them (their files go too).
    /// Blobs past their app's time (`ttls` as `prune`'s; an uploader gone: the longest), and day quotas of before.
    pub fn prune_blobs(&self, now: u64, ttls: &[(&str, u64)]) -> rusqlite::Result<Vec<(BlobId, u64)>> {
        let cutoffs: Vec<(&str, u64)> = ttls.iter().map(|(app, ttl)| (*app, now.saturating_sub(*ttl))).collect();
        let earliest = cutoffs.iter().map(|(_, at)| *at).min().unwrap_or(0);
        if let Some(m) = &self.murm {
            m.prune_files(&cutoffs, earliest)?;
            self.run("DELETE FROM stray.blob_day WHERE day < ?", [(now / DAY_MS) as i64 - 1])?;
            return Ok(Vec::new());
        }
        self.write(|tx| {
            let mut ids: Vec<(BlobId, u64)> = Vec::new();
            for (app, cutoff) in &cutoffs {
                let gone = tx
                    .prepare_cached(
                        "DELETE FROM message_blob WHERE created_at < ?1 AND user_id IN (SELECT id FROM account WHERE app=?2)
                         RETURNING id, created_at",
                    )?
                    .query_map(params![*cutoff as i64, app], blob_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                ids.extend(gone);
            }
            let gone = tx
                .prepare_cached(
                    "DELETE FROM message_blob WHERE created_at < ?1 OR (ready = 0 AND created_at < ?2) RETURNING id, created_at",
                )?
                .query_map(params![earliest as i64, now.saturating_sub(NOT_READY_KEPT_MS) as i64], blob_row)?
                .collect::<Result<Vec<_>, _>>()?;
            ids.extend(gone);
            tx.execute("DELETE FROM message_blob_quota WHERE day < ?1", [(now / DAY_MS) as i64 - 1])?;
            Ok(ids)
        })
    }

    /// At a start: fetches under way given back, blobs not ready (a crash mid-upload) deleted and returned.
    pub fn recover_blobs(&self) -> rusqlite::Result<Vec<(BlobId, u64)>> {
        if self.murm.is_some() {
            return Ok(Vec::new());
        }
        self.write(|tx| {
            tx.execute(
                "UPDATE message_blob SET fetches_left = fetches_left + fetching, fetching = 0 WHERE fetching > 0",
                [],
            )?;
            let ids = tx
                .prepare_cached("DELETE FROM message_blob WHERE ready = 0 RETURNING id, created_at")?
                .query_map([], blob_row)?
                .collect::<Result<_, _>>()?;
            Ok(ids)
        })
    }

    /// Every blob, by id and when it was stored: what the sweep keeps.
    pub fn blob_ids(&self) -> rusqlite::Result<Vec<(BlobId, u64)>> {
        if self.murm.is_some() {
            return Ok(Vec::new());
        }
        self.conn().prepare_cached("SELECT id, created_at FROM message_blob")?.query_map([], blob_row)?.collect()
    }

    /// The blobs a device's user uploaded: whose files go when the account is deleted.
    pub fn blobs_of(&self, device: &DeviceId) -> rusqlite::Result<Vec<(BlobId, u64)>> {
        if self.murm.is_some() {
            return Ok(Vec::new());
        }
        self.conn()
            .prepare_cached(
                "SELECT b.id, b.created_at FROM message_blob b JOIN account_device d ON d.user_id = b.user_id WHERE d.id = ?1",
            )?
            .query_map([device], blob_row)?
            .collect()
    }

    // ---- prekeys and push ----

    /// Stores a device's upload of prekeys (`insert_prekeys`).
    pub async fn add_prekeys(
        &self,
        device: &DeviceId,
        prekeys: &api::Prekeys,
        most: u32,
    ) -> rusqlite::Result<Write<()>> {
        if let Some(murm) = &self.murm {
            return murm.upload_prekeys(device, prekeys, most).await;
        }
        self.as_device(device, |tx, _| {
            insert_prekeys(tx, device, prekeys, most)?;
            Ok(Write::Done(()))
        })
    }

    /// The one-time prekeys a device has left here: of the scarcer kind.
    pub fn prekeys_left(&self, device: &DeviceId) -> rusqlite::Result<u32> {
        self.conn()
            .prepare_cached(
                "SELECT min(
                     (SELECT count(*) FROM account_prekey WHERE device_id = ?1 AND kind = ?2),
                     (SELECT count(*) FROM account_prekey WHERE device_id = ?1 AND kind = ?3))",
            )?
            .query_row(params![device, ONE_TIME, KYBER], |row| row.get(0))
    }

    /// A success sticks until the account is deleted. Only a current device can record a verdict.
    pub(crate) async fn record_attestation(
        &self,
        device: &DeviceId,
        platform: &str,
        reason: Option<&str>,
        level: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<()> {
        const SQL: &str = "INSERT INTO account_attestation(user_id,state,platform,reason,level,at_ms)
             SELECT user_id,?2,?3,?4,?5,?6 FROM account_device WHERE id=?1
             ON CONFLICT(user_id) DO UPDATE SET state=excluded.state, platform=excluded.platform,
               reason=excluded.reason, level=excluded.level, at_ms=excluded.at_ms
             WHERE (excluded.state='attested' AND account_attestation.state='failed')
                OR (excluded.state=account_attestation.state AND excluded.at_ms>=account_attestation.at_ms)";
        let state = if reason.is_some() { "failed" } else { "attested" };
        if let Some(murm) = &self.murm {
            let stmt = statement(SQL, params![device, state, platform, reason, level, now])?;
            murm.execute(stmt).await?;
            return Ok(());
        }
        self.conn().execute(SQL, params![device, state, platform, reason, level, now])?;
        Ok(())
    }

    /// Sets a device's push token, taken from any other device that held it; refused for a device replaced since it
    /// authenticated.
    pub async fn set_push(&self, device: &DeviceId, platform: u8, token: &[u8]) -> rusqlite::Result<Write<()>> {
        if let Some(m) = &self.murm {
            let batch = vec![
                statement("UPDATE account_device SET push_platform=?2,push_token=?3 WHERE id=?1",params![device,platform,token])?,
                // A new token: its app is there (db/dormant.rs).
                statement("DELETE FROM device_push_gone WHERE device_id=?1 AND length(?2)>0",params![device,token])?,
                statement("UPDATE account_device SET push_platform=0,push_token=x'' WHERE push_platform=?2 AND push_token=?3 AND length(?3)>0 AND id!=?1 AND EXISTS(SELECT 1 FROM account_device WHERE id=?1)
                    AND user_id IN (SELECT id FROM account WHERE app=(SELECT a.app FROM account a JOIN account_device d ON d.user_id=a.id WHERE d.id=?1))",params![device,platform,token])?,
            ];
            let r = m.batch(batch).await?;
            return Ok(if r[0].changes == 0 { Write::Refused(Conflict::DeviceGone) } else { Write::Done(()) });
        }
        self.write(|tx| {
            let changed = tx
                .prepare_cached("UPDATE account_device SET push_platform = ?2, push_token = ?3 WHERE id = ?1")?
                .execute(params![device, platform, token])?
                == 1;
            if !changed {
                return Ok(Write::Refused(Conflict::DeviceGone));
            }
            if !token.is_empty() {
                tx.execute("DELETE FROM device_push_gone WHERE device_id = ?1", [device])?;
            }
            release_push_token(tx, device, platform, token)?;
            Ok(Write::Done(()))
        })
    }

    /// Clears a push token the push service refused, unless the device set another meanwhile. `deleted`: the service
    /// says the app was deleted (`device_push_gone`, db/dormant.rs: dormant at once beside a device in use).
    pub async fn clear_push(&self, device: &DeviceId, token: &[u8], deleted: bool, now: u64) -> rusqlite::Result<()> {
        const SQL: &str =
            "UPDATE account_device SET push_platform = 0, push_token = x'' WHERE id = ?1 AND push_token = ?2";
        const GONE: &str = "INSERT OR IGNORE INTO device_push_gone(device_id, at)
            SELECT id, ?2 FROM account_device WHERE id = ?1 AND push_platform = 0 AND length(push_token) = 0";
        if let Some(murm) = &self.murm {
            let mut batch = vec![statement(SQL, params![device, token])?];
            if deleted {
                batch.push(statement(GONE, params![device, now as i64])?);
            }
            murm.batch(batch).await?;
            return Ok(());
        }
        self.run(SQL, params![device, token])?;
        if deleted {
            self.run(GONE, params![device, now as i64])?;
        }
        Ok(())
    }

    /// Removes the devices dormant long enough beside one in use (db/dormant.rs), as their account would: gone
    /// (`account_device_gone`, 410 `inactive`), their keys, prekeys, push token and envelopes. At the mesh's leader
    /// (one decision for all), hourly. How many went.
    pub async fn remove_dormant(&self, now: u64) -> rusqlite::Result<usize> {
        if let Some(murm) = &self.murm {
            if murm.handle.leader() != Some(murm.handle.id()) {
                return Ok(0);
            }
        }
        // What the sweep changes: dormant from now, no longer dormant, found due, and due long enough.
        let (mut begun, mut woken, mut due, mut removing) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let dormancy = {
            let conn = self.conn();
            let dormancy = self.dormancy(&conn, now)?;
            let mut noted: std::collections::HashMap<DeviceId, (u64, Option<u64>)> = conn
                .prepare("SELECT device_id, since, due_at FROM device_dormant")?
                .query_map([], |r| {
                    Ok((array(r.get(0)?)?, (r.get::<_, i64>(1)? as u64, r.get::<_, Option<i64>>(2)?.map(|v| v as u64))))
                })?
                .collect::<rusqlite::Result<_>>()?;
            // Nobody is dormant while a member does not decide it: what was noted starts anew.
            let all = if dormancy.since.is_some() { dormant::all_devices(&conn)? } else { Vec::new() };
            for account in all.chunk_by(|a, b| a.0 == b.0) {
                let devices: Vec<dormant::DeviceState> = account.iter().map(|(_, d)| d.clone()).collect();
                for (d, _) in dormancy.split(&devices).1 {
                    match noted.remove(&d.id) {
                        None => begun.push(d.id),
                        Some((since, _)) if now < since.saturating_add(dormancy.removed_after(d)) => {}
                        Some((_, None)) => due.push(d.id),
                        Some((_, Some(at))) if now < at.saturating_add(dormant::DUE_HOURS * dormancy.hour) => {}
                        Some(_) => removing.push((account[0].0, d.id, d.number, d.last_fetch.unwrap_or(0))),
                    }
                }
            }
            woken.extend(noted.into_keys());
            dormancy
        };
        const BEGUN: &str =
            "INSERT OR IGNORE INTO device_dormant(device_id, since) SELECT id, ?2 FROM account_device WHERE id = ?1";
        const WOKEN: &str = "DELETE FROM device_dormant WHERE device_id = ?1";
        const DUE: &str = "UPDATE device_dormant SET due_at = ?2 WHERE device_id = ?1";
        // Not one that fetched since this was decided (it woke), nor without another device in use beside it.
        let target = |last: u64| {
            format!(
                "FROM account_device WHERE id=?1 AND NOT EXISTS
                 (SELECT 1 FROM device_fetched WHERE device_id=?1 AND last_at>{last}) AND EXISTS
                 (SELECT 1 FROM account_device o JOIN device_fetched f ON f.device_id=o.id
                  WHERE o.user_id=account_device.user_id AND o.id!=?1 AND f.last_at>{})",
                now.saturating_sub(dormant::IDLE_HOURS * dormancy.hour)
            )
        };
        if let Some(murm) = &self.murm {
            let mut notes = Vec::new();
            for id in &begun {
                notes.push(statement(BEGUN, params![id, now])?);
            }
            for id in &woken {
                notes.push(statement(WOKEN, params![id])?);
            }
            for id in &due {
                notes.push(statement(DUE, params![id, now])?);
            }
            for chunk in notes.chunks(100) {
                murm.batch(chunk.to_vec()).await?;
            }
            let mut removed = 0;
            for (_, id, _, last) in &removing {
                let target = target(*last);
                let batch = vec![
                    statement(
                        &format!(
                            "INSERT OR REPLACE INTO device_gone_reason SELECT id,'{}',?2 {target}",
                            dormant::GONE_INACTIVE
                        ),
                        params![id, now],
                    )?,
                    statement(
                        &format!("INSERT OR REPLACE INTO account_device_gone SELECT id,?2 {target}"),
                        params![id, now],
                    )?,
                    cleanup::note("device", &target, params![id, now])?,
                    statement(
                        &format!("INSERT OR REPLACE INTO account_slot_gone SELECT user_id,number,?2 {target}"),
                        params![id, now],
                    )?,
                    statement(&format!("DELETE {target} RETURNING id"), params![id])?,
                ];
                let r = murm.batch(batch).await?;
                self.settle(&cleanup::noted(&r[2].rows)?).await;
                removed += r[4].rows.len();
            }
            return Ok(removed);
        }
        self.write(|tx| {
            for id in &begun {
                tx.execute(BEGUN, params![id, now])?;
            }
            for id in &woken {
                tx.execute(WOKEN, params![id])?;
            }
            for id in &due {
                tx.execute(DUE, params![id, now])?;
            }
            let mut removed = 0;
            for (user, id, number, last) in &removing {
                if !tx.prepare(&format!("SELECT 1 {}", target(*last)))?.exists([id])? {
                    continue;
                }
                tx.execute(
                    "INSERT OR REPLACE INTO device_gone_reason(id, reason, at) VALUES (?1, ?2, ?3)",
                    params![id, dormant::GONE_INACTIVE, now],
                )?;
                retire_device(tx, user, *number, now)?;
                removed += 1;
            }
            Ok(removed)
        })
    }

    /// Why a gone device went, when not by its account: `Some("inactive")` removed as dormant (db/dormant.rs).
    pub fn gone_reason(&self, device: &DeviceId) -> rusqlite::Result<Option<String>> {
        row(&self.conn(), "SELECT reason FROM device_gone_reason WHERE id = ?1", [device], |r| r.get(0))
    }

    // ---- delivery ----

    /// Whether this hub's copy of the directory may lag behind another's (a mesh).
    pub(crate) fn may_lag(&self) -> bool {
        self.murm.is_some()
    }

    /// A device's push platform and token as this hub has them now; none: no such device, or no token.
    pub(crate) fn push_token(&self, device: &DeviceId) -> rusqlite::Result<Option<(u8, Vec<u8>)>> {
        row(
            &self.conn(),
            "SELECT push_platform, push_token FROM account_device WHERE id = ?1 AND length(push_token) > 0",
            [device],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    /// Whether an envelope for the device still waits at this hub, which keeps a copy of each it took until the device
    /// has it. Not one with a key of before (spec 3.3): it never gets a push. Nor one its app is not handed (`Store::waits`).
    pub(crate) fn still_waits(&self, device: &DeviceId) -> rusqlite::Result<bool> {
        let conn = self.conn();
        if let Some(murm) = &self.murm {
            return murm.waits(device, &conn);
        }
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM inbox_message WHERE device_id = ?1 AND substr(envelope, 1, 1) <> ?2)",
            params![device, &[oyip::seal::envelope::EARLIER][..]],
            |r| r.get(0),
        )
    }

    /// Before a delivery goes to the writer, to each user's devices with these numbers: asks where each fetches whether
    /// it has room, if this hub holds enough for it to matter. The limit is the mesh's, and only that hub holds a copy of
    /// all that waits. Asked by the request itself, so the writer waits for nobody, and just before, so a device that has
    /// fetched is not left out on an old word. Dormant devices get no copy: not asked about.
    pub(crate) async fn ask_room(self: &Arc<Self>, to: Vec<(UserId, Vec<u8>)>, most: u32, now: u64) {
        if self.murm.is_none() {
            return;
        }
        let db = self.clone();
        // All in one piece of work, however many accounts a message goes to.
        let near = tokio::task::spawn_blocking(move || -> Vec<RoomToAsk> {
            to.iter().flat_map(|(user, numbers)| db.rooms_to_ask(user, numbers, most, now)).collect()
        });
        self.ask_rooms(near.await.unwrap_or_default(), most).await;
    }

    /// The devices `ask_room` asks about, for a caller that reads already: with each its number, the hub it fetches at and
    /// the copies held here. Every delivery comes by, and mostly there is nothing to ask: where the devices fetch and what
    /// is held here say so first, who is dormant is read only for one that is left. A read that fails says nothing here: the
    /// delivery itself reads the same and answers for it.
    pub(crate) fn rooms_to_ask(&self, user: &UserId, numbers: &[u8], most: u32, now: u64) -> Vec<RoomToAsk> {
        let Some(murm) = &self.murm else { return Vec::new() };
        let conn = self.conn();
        let read = || -> rusqlite::Result<Vec<RoomToAsk>> {
            let mut near = murm.rooms_to_ask(user, numbers, most, &conn)?;
            if !near.is_empty() {
                let devices = dormant::devices(&conn, user)?;
                let dormancy = self.dormancy(&conn, now)?;
                let active = dormancy.split(&devices).0;
                near.retain(|ask| active.iter().any(|device| device.id == ask.device));
            }
            Ok(near)
        };
        read().unwrap_or_default()
    }

    /// Asks about the rooms of `near` (`rooms_to_ask`).
    pub(crate) async fn ask_rooms(&self, near: Vec<RoomToAsk>, most: u32) {
        if let Some(murm) = self.murm.as_ref().filter(|_| !near.is_empty()) {
            murm.ask_rooms(near, most).await;
        }
    }

    /// From when on messages are missing at a device that does not know yet; later than now, what waits for it is
    /// still here.
    pub(crate) fn left_out(&self, device: &DeviceId) -> rusqlite::Result<Option<u64>> {
        left_out_from(&self.conn(), device)
    }

    /// The device fetched before `at`, all that waited still there: nothing is missing (`left_out`).
    pub(crate) async fn not_left_out(&self, device: &DeviceId, now: u64) -> rusqlite::Result<()> {
        const SQL: &str = "DELETE FROM device_left_out WHERE device_id = ?1 AND at > ?2";
        if let Some(murm) = &self.murm {
            let clear = statement(SQL, params![device, now as i64])?;
            murm.execute(clear).await?;
            return Ok(());
        }
        self.run(SQL, params![device, now as i64])?;
        Ok(())
    }

    /// Whether devices left out of a delivery just now are still to be noted in the mesh.
    pub(crate) fn to_note_left_out(&self) -> bool {
        self.murm.as_ref().is_some_and(|m| !m.left_out.lock().unwrap_or_else(PoisonError::into_inner).is_empty())
    }

    /// Notes them, beside the writer, which waits for nobody: a write only for a device not noted yet. Failed, the next
    /// message it is left out of notes it.
    pub(crate) async fn note_left_out(&self) -> rusqlite::Result<()> {
        let Some(murm) = &self.murm else { return Ok(()) };
        let mut devices = std::mem::take(&mut *murm.left_out.lock().unwrap_or_else(PoisonError::into_inner));
        let mut known = Vec::new();
        for (device, at) in &devices {
            if self.left_out(device)?.is_some_and(|noted| noted <= *at) {
                known.push(*device);
            }
        }
        known.iter().for_each(|device| _ = devices.remove(device));
        let notes: Vec<_> = devices
            .iter()
            .map(|(device, at)| statement(LEFT_OUT, params![device, *at as i64]))
            .collect::<Result<_, _>>()?;
        if !notes.is_empty() {
            murm.batch(notes).await?;
        }
        Ok(())
    }

    /// The device knows (`DELETE /v1/inbox/missed`).
    pub(crate) async fn clear_left_out(&self, device: &DeviceId) -> rusqlite::Result<()> {
        const SQL: &str = "DELETE FROM device_left_out WHERE device_id = ?1";
        if let Some(murm) = &self.murm {
            let clear = statement(SQL, params![device])?;
            murm.execute(clear).await?;
            return Ok(());
        }
        self.run(SQL, params![device])?;
        Ok(())
    }

    /// Returns one outcome per delivery, in input order. Standalone SQLite group-commits the batch.
    ///
    /// In a mesh a copy named for a dormant device is stored as any (`Wake::asleep`): this hub may not have heard yet that
    /// it woke at another, and nobody waits to learn it, a round trip to the nearest other voter at best. Once one device
    /// has its copy nothing may answer "later" any more, or it would come twice. `settle_asleep` takes it back.
    pub async fn deliver(&self, items: &[Incoming<'_>], now: u64, most: u32) -> rusqlite::Result<Vec<Delivered>> {
        if let Some(murm) = &self.murm {
            // Read each recipient's roster locally, then put each envelope through the mesh.
            let mut to_put = Vec::new();
            let mut outcomes = Vec::with_capacity(items.len());
            let mut left_out_by_batch = Vec::with_capacity(items.len());
            // What to note of the devices a delivery does not reach (`missing`, and those without room), by delivery.
            let mut left_out = Vec::<(usize, DeviceId, u64)>::new();
            {
                let conn = self.conn();
                // Two copies (where it is taken, where the device fetches) once every member fetches from all; a
                // third at the device's home while one of a release before is in the mesh.
                let two_copies = self.all_fetch_all(&conn)?;
                // Which devices are dormant (db/dormant.rs): one decision for the batch.
                let dormancy = self.dormancy(&conn, now)?;
                // What this batch adds to its devices' inboxes, before it is stored; the devices this hub already
                // holds a full inbox for.
                let mut counts = std::collections::HashMap::<DeviceId, u32>::new();
                let mut full_here = std::collections::HashSet::<DeviceId>::new();
                for (index, item) in items.iter().enumerate() {
                    // A device left out for what an earlier delivery of the batch would store (`by_batch`).
                    let mut by_batch = false;
                    let mut prepare = || -> rusqlite::Result<Delivered> {
                        // The roster, its hash and its devices from one snapshot: not across a replacement that
                        // gives the old device's number to the new one.
                        let targets = {
                            let snapshot = conn.unchecked_transaction()?;
                            let targets = delivery_targets(&snapshot, item, &dormancy, true)?;
                            snapshot.commit()?;
                            targets
                        };
                        let devices = match targets {
                            Targets::Skip(outcome) => return Ok(outcome),
                            Targets::Devices(devices, missing) => {
                                left_out.extend(missing.into_iter().map(|(device, at)| (index, device, at)));
                                devices
                            }
                        };
                        // A device without room (one that never fetches: a phone thrown away) gets no copy; the
                        // others get theirs. `507` only when none of them has room: nothing stored is never `202`.
                        if most == 0 {
                            return Ok(Delivered::Full);
                        }
                        let mut room = Vec::with_capacity(devices.len());
                        let awake = devices.iter().any(|(_, device)| device.asleep.is_none());
                        for (number, mut device) in devices {
                            if full_here.contains(&device.device_id) {
                                left_out.push((index, device.device_id, now));
                                continue;
                            }
                            let waiting = match counts.get(&device.device_id) {
                                Some(&count) if count >= most => {
                                    by_batch = true;
                                    left_out.push((index, device.device_id, now));
                                    continue;
                                }
                                Some(&count) => count,
                                None => murm.held(&device.device_id, most, &conn)?,
                            };
                            let full = || {
                                let rooms = murm.rooms.lock().unwrap_or_else(PoisonError::into_inner);
                                rooms.full(&device.device_id, waiting, most)
                            };
                            if waiting < most && !full() {
                                device.waiting = waiting.saturating_add(1);
                                room.push((number, device));
                            } else {
                                full_here.insert(device.device_id);
                                left_out.push((index, device.device_id, now));
                            }
                        }
                        let mut devices = room;
                        // For dormant devices only, and full: as without a copy (noted above).
                        if devices.is_empty() && !awake {
                            return Ok(Delivered::Stored(Vec::new()));
                        }
                        // Nor `202` when only one that is dormant, and may lose its copy again, has room.
                        if !devices.iter().any(|(_, device)| device.asleep.is_none() == awake) {
                            return Ok(Delivered::Full);
                        }
                        // Its first copy here, the hub that takes it (Murmur confirms a stray row once its first
                        // holder has it), then where the recipient's device fetches (`Store::inbox_node`) and at
                        // its home (`Store::store_envelope`): not first at a signed sender's home, a round trip to
                        // another hub in the send.
                        let from_node = murm.node_id().to_owned();
                        let mut pending = Vec::new();
                        for (number, device) in &mut devices {
                            let id = murm.next_id(&conn)?;
                            device.asleep = device.asleep.map(|_| id);
                            let row = (
                                index,
                                (device.device_id, *number),
                                id,
                                {
                                    // YO_TEST_STALE_INBOX=1 (tests only, never on a hub): as a delivery reading where
                                    // the device fetches wrong, its only copy here.
                                    let inbox = match stale_inbox() {
                                        true => from_node.clone(),
                                        false => murm.inbox_node(&device.device_id, &conn)?,
                                    };
                                    let mut holders = vec![from_node.clone(), inbox];
                                    if !two_copies {
                                        holders.push(murm.home(&device.device_id, &conn)?);
                                    }
                                    holders
                                },
                                item.envelope_for(*number),
                            );
                            pending.push(row);
                        }
                        to_put.extend(pending);
                        for (_, device) in &devices {
                            counts.insert(device.device_id, device.waiting);
                        }
                        Ok(Delivered::Stored(devices.into_iter().map(|(_, w)| w).collect()))
                    };
                    outcomes.push(prepare().unwrap_or_else(Delivered::Failed));
                    left_out_by_batch.push(by_batch);
                }
            }
            let fail: Vec<u64> = match asleep_fails() {
                true => outcomes
                    .iter()
                    .flat_map(|outcome| match outcome {
                        Delivered::Stored(devices) => devices.iter().filter_map(|wake| wake.asleep).collect(),
                        _ => Vec::new(),
                    })
                    .collect(),
                false => Vec::new(),
            };
            let fail = &fail;
            let writes = to_put.into_iter().map(|(index, (device, number), id, holders, envelope)| async move {
                if fail.contains(&id) {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    let refused = std::io::Error::new(std::io::ErrorKind::NotConnected, "YO_TEST_ASLEEP_FAILS");
                    return (index, id, Err(crate::murmur::sql_err(refused)));
                }
                let put = match items[index].shared {
                    None => murm.store_envelope(id, &device, &holders, now, envelope).await,
                    Some(shared) => {
                        let least = shared.least(number);
                        murm.put_shared(id, &device, &holders[1], now, least, shared.body, envelope).await
                    }
                };
                (index, id, put)
            });
            let results = futures_util::future::join_all(writes).await;
            // A copy for a dormant device was not stored: on the mesh's word that it is dormant still, it is left out
            // as without one. "Later" would take back what the device in use may have fetched by now, and send it
            // again. One that woke at another hub, or no word to be had: "later", never a `202` without its copy.
            let asleep_id = |outcome: &Delivered, id: u64| match outcome {
                Delivered::Stored(devices) => devices.iter().position(|wake| wake.asleep == Some(id)),
                _ => None,
            };
            let mut unsure =
                results.iter().filter(|(index, id, put)| put.is_err() && asleep_id(&outcomes[*index], *id).is_some());
            let word = unsure.next().is_some() && murm.fresh().await.is_ok();
            let mut stored = Vec::new();
            let mut failed = false;
            for (index, id, result) in results {
                match result {
                    Ok(()) => stored.push((index, id)),
                    Err(error) => {
                        if let (true, Some(at)) = (word, asleep_id(&outcomes[index], id)) {
                            let asleep = self.asleep(&items[index].user, now).unwrap_or_default();
                            if let Delivered::Stored(devices) = &mut outcomes[index] {
                                if asleep.contains(&devices[at].device_id) {
                                    eprintln!("oy: a dormant device's copy was not stored: {error}");
                                    left_out.push((index, devices.remove(at).device_id, now));
                                    continue;
                                }
                            }
                        }
                        failed = true;
                        outcomes[index] = Delivered::Failed(error);
                    }
                }
            }
            if failed {
                // A delivery of this batch counted the failed ones as waiting: its "full", or a device it left out
                // for that, may be wrong. It is "later" too, sent again, rather than a device missing its copy.
                for (outcome, by_batch) in outcomes.iter_mut().zip(&left_out_by_batch) {
                    if matches!(outcome, Delivered::Full) || (*by_batch && matches!(outcome, Delivered::Stored(_))) {
                        *outcome = Delivered::Failed(crate::murmur::sql_err(std::io::Error::new(
                            std::io::ErrorKind::NotConnected,
                            "an earlier delivery of the batch was not stored",
                        )));
                    }
                }
                // A delivery answered "later" is sent again, perhaps through another hub: the copies it already
                // stored for some of its devices go, or those devices get it twice (best effort: one left is a
                // duplicate, not a loss).
                for (index, id) in &stored {
                    if matches!(outcomes[*index], Delivered::Failed(_)) {
                        let table = if items[*index].shared.is_some() { "group_message" } else { "message" };
                        if let Err(error) = murm.delete_found(table, &id.to_string()).await {
                            eprintln!("oy: taking back a partly stored delivery: {error}");
                        }
                    }
                }
            }
            // Only of what was taken: a `507` or "later" stays with its sender, and nothing is missing.
            left_out.retain(|(index, _, _)| {
                items[*index].shown.is_some() && matches!(outcomes[*index], Delivered::Stored(_))
            });
            if !left_out.is_empty() {
                let mut noted = murm.left_out.lock().unwrap_or_else(PoisonError::into_inner);
                for (_, device, at) in left_out {
                    noted.entry(device).and_modify(|first: &mut u64| *first = at.min(*first)).or_insert(at);
                }
            }
            return Ok(outcomes);
        }
        let mut conn = self.conn();
        let mut tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let dormancy = self.dormancy(&tx, now)?;
        let mut outcomes = Vec::with_capacity(items.len());
        for item in items {
            let savepoint = tx.savepoint()?;
            let outcome = match deliver_local(&savepoint, item, now, most, &dormancy) {
                Ok(outcome) => {
                    savepoint.commit()?;
                    outcome
                }
                Err(error) => {
                    savepoint.finish()?;
                    Delivered::Failed(error)
                }
            };
            outcomes.push(outcome);
        }
        tx.commit()?;
        Ok(outcomes)
    }

    /// The devices of `user` dormant at `at`, as this hub has them now.
    fn asleep(&self, user: &UserId, at: u64) -> rusqlite::Result<std::collections::HashSet<DeviceId>> {
        let conn = self.conn();
        let devices = dormant::devices(&conn, user)?;
        let dormancy = self.dormancy(&conn, at)?;
        let asleep = dormancy.split(&devices).1.iter().map(|(d, _)| d.id).collect();
        Ok(asleep)
    }

    /// Of `copies` stored at `at` for devices of `user` that were dormant as this hub knew it, on the mesh's word (a read
    /// barrier): those of devices dormant still, and those of devices that woke at another hub; all of these when there is
    /// no word to be had.
    pub(crate) async fn woken_since(&self, user: &UserId, copies: Vec<Wake>, at: u64) -> (Vec<Wake>, Vec<Wake>) {
        let Some(murm) = &self.murm else { return (Vec::new(), copies) };
        if murm.fresh().await.is_err() {
            return (Vec::new(), copies);
        }
        match self.asleep(user, at) {
            Ok(asleep) => copies.into_iter().partition(|wake| asleep.contains(&wake.device_id)),
            Err(_) => (Vec::new(), copies),
        }
    }

    /// What became of the copies stored at `at` for devices of `user` that were dormant as this hub knew it (`Wake::asleep`),
    /// on the mesh's word, a read barrier begun after they were stored: a device still dormant loses its copy again, and
    /// what its receiver would have been `shown` is noted as missing there, as every message while it sleeps. Returned
    /// are the others, that woke at another hub, to be told; all of them when there is no word to be had. A copy not
    /// taken back (the hub stopped, its holder is away) waits for its device as any, and ends with its time.
    pub(crate) async fn settle_asleep(
        &self,
        user: &UserId,
        copies: Vec<Wake>,
        at: u64,
        shown: bool,
        shared: bool,
    ) -> rusqlite::Result<Vec<Wake>> {
        let Some(murm) = &self.murm else { return Ok(copies) };
        if murm.fresh().await.is_err() {
            return Ok(copies);
        }
        // Noted in the mesh first: a copy goes only from a device that will hear that it misses something.
        if shown {
            let mut notes = Vec::new();
            for device in self.asleep(user, at)?.iter().filter(|id| copies.iter().any(|wake| wake.device_id == **id)) {
                if !self.left_out(device)?.is_some_and(|noted| noted <= at) {
                    notes.push(statement(LEFT_OUT, params![device, at as i64])?);
                }
            }
            if !notes.is_empty() {
                if let Err(error) = murm.batch(notes).await {
                    eprintln!("oy: a dormant device keeps its copy, not noted as left out: {error}");
                    return Ok(copies);
                }
            }
        }
        // Read again: it may have woken while that was written.
        let asleep = self.asleep(user, at)?;
        let (gone, woke): (Vec<_>, Vec<_>) = copies.into_iter().partition(|wake| asleep.contains(&wake.device_id));
        let table = if shared { "group_message" } else { "message" };
        let ids: Vec<String> = gone.iter().filter_map(|wake| wake.asleep).map(|id| id.to_string()).collect();
        for taken in futures_util::future::join_all(ids.iter().map(|id| murm.delete_found(table, id))).await {
            if let Err(error) = taken {
                eprintln!("oy: taking back a dormant device's copy: {error}");
            }
        }
        Ok(woke)
    }

    /// A device's envelopes, oldest first: id, envelope, when it came (ms).
    /// The device's envelopes wherever they are, oldest first: this hub's, then what the others add.
    pub async fn fetch(&self, device: &DeviceId, most: usize) -> rusqlite::Result<Vec<(u64, Vec<u8>, u64)>> {
        let mut items = self.fetch_here(device, most)?;
        let here = items.iter().map(|(id, _, _)| *id).collect();
        items.extend(self.fetch_elsewhere(device, shared::ALL, most, &here).await?.0);
        items.sort_by_key(|(id, _, _)| *id);
        items.truncate(most);
        Ok(items)
    }

    /// The number of the device's last coming here (`Arrivals`): 0 at a standalone hub.
    pub(crate) fn arrival(&self, device: &DeviceId) -> u64 {
        self.murm.as_ref().map_or(0, |murm| murm.arrivals.lock().unwrap_or_else(PoisonError::into_inner).number(device))
    }

    /// The others answered in full since the device came here (`Arrivals::caught_up`).
    pub(crate) fn caught_up(&self, device: &DeviceId, came: Fetching) {
        if let Some(murm) = &self.murm {
            murm.arrivals.lock().unwrap_or_else(PoisonError::into_inner).caught_up(device, came);
        }
    }

    /// Whether this hub's own envelopes are all of a device's: a standalone hub's. In a mesh no node holds them all
    /// (`Store::store_envelope`: where it was taken and where the device fetched then).
    pub fn holds_all(&self) -> bool {
        self.murm.is_none()
    }

    /// The device's envelopes this hub holds itself, oldest first (`Store::fetch_here`); the standalone hub's all.
    /// Notes that the device fetches here: its next envelopes get a copy here too (`Store::note_inbox`).
    pub fn fetch_here(&self, device: &DeviceId, most: usize) -> rusqlite::Result<Vec<(u64, Vec<u8>, u64)>> {
        Ok(self.fetch_noted(device, shared::ALL, most, std::time::Instant::now())?.0 .0)
    }

    /// `fetch_here` of what the device reads (`shared::Reads`), with the rows whose body is not here, and how the device
    /// came to fetch here, noted in the same step; `began`: when its request came.
    #[allow(clippy::type_complexity)]
    pub(crate) fn fetch_noted(
        &self,
        device: &DeviceId,
        reads: shared::Reads,
        most: usize,
        began: std::time::Instant,
    ) -> rusqlite::Result<((Vec<(u64, Vec<u8>, u64)>, Vec<shared::Lacking>), Fetching)> {
        self.note_fetched(device, crate::now_ms());
        match &self.murm {
            Some(murm) => {
                let conn = self.conn();
                let fetching = murm.note_inbox(*device, began, &conn)?;
                Ok((murm.fetch_here(device, reads, most, &conn)?, fetching))
            }
            None => {
                let came = Fetching { here: true, moved: false, arrival: 0 };
                Ok(((self.fetch_local(device, most)?, Vec::new()), came))
            }
        }
    }

    /// The device's envelopes the other members hold, but for those of `here` (`Store::fetch_elsewhere`): none for
    /// a standalone hub.
    pub async fn fetch_elsewhere(
        &self,
        device: &DeviceId,
        reads: shared::Reads,
        most: usize,
        here: &std::collections::HashSet<u64>,
    ) -> rusqlite::Result<(Vec<(u64, Vec<u8>, u64)>, bool)> {
        match &self.murm {
            Some(murm) => {
                let (mut found, whole) = murm.fetch_elsewhere(device, reads, most, here).await?;
                let gone = self.deleted_here(found.iter().map(|(id, _, _)| *id))?;
                if gone.is_empty() {
                    return Ok((found, whole));
                }
                found.retain(|(id, _, _)| !gone.contains(id));
                murm.delete_again("message", gone);
                // They may have taken the place of others in a full answer.
                Ok((found, false))
            }
            None => Ok((Vec::new(), true)),
        }
    }

    /// Those of `ids` this node knows to be deleted: acknowledged, or past their time. Another member may have a copy
    /// still, from before it was down. Read here only, and nothing where another node found nothing.
    pub(crate) fn deleted_here(&self, ids: impl Iterator<Item = u64>) -> rusqlite::Result<Vec<u64>> {
        let mut ids = ids.peekable();
        if self.murm.is_none() || ids.peek().is_none() {
            return Ok(Vec::new());
        }
        self.murm.as_ref().map_or(Ok(Vec::new()), |murm| murm.gone_here(ids))
    }

    pub(crate) fn fetch_local(&self, device: &DeviceId, most: usize) -> rusqlite::Result<Vec<(u64, Vec<u8>, u64)>> {
        self.conn()
            .prepare_cached(
                "SELECT id, envelope, received_at FROM inbox_message WHERE device_id = ?1 ORDER BY id LIMIT ?2",
            )?
            .query_map(params![device, most as i64], |row| {
                Ok((row.get::<_, i64>(0)? as u64, row.get(1)?, row.get::<_, i64>(2)? as u64))
            })?
            .collect()
    }

    /// A device's number among its user's devices (spec 3).
    pub fn device_number(&self, device: &DeviceId) -> rusqlite::Result<Option<u8>> {
        row(&self.conn(), "SELECT number FROM account_device WHERE id = ?1", [device], |row| row.get(0))
    }

    /// Deletes a device's envelopes by id (WAL NORMAL: one undone by a power loss comes again, spec 3.2).
    /// Returns how many there were.
    /// Deletes the device's envelopes of `ids`; when each one deleted was accepted (ms), for the latency counts.
    /// Deletes the acknowledged envelopes; returns when each was accepted, and whether the device is a bot's.
    pub async fn ack(&self, device: &DeviceId, ids: &[u64]) -> rusqlite::Result<(Vec<u64>, bool)> {
        if let Some(murm) = &self.murm {
            let (acked, bot) = {
                let acked = self.consume_messages(murm, device, ids).await?;
                let conn = self.conn();
                let bot: Option<bool> = conn.query_row(&Self::bot_device_sql(), [device], |r| r.get(0)).optional()?;
                (acked, bot.unwrap_or(false))
            };
            return Ok((acked, bot));
        }
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut acked = Vec::new();
        {
            let mut delete =
                tx.prepare_cached("DELETE FROM message WHERE device_id = ?1 AND id = ?2 RETURNING received_at")?;
            for id in ids {
                if let Some(at) = delete.query_row(params![device, *id as i64], |r| r.get::<_, i64>(0)).optional()? {
                    acked.push(at as u64);
                }
            }
        }
        let bot: Option<bool> = tx.query_row(&Self::bot_device_sql(), [device], |r| r.get(0)).optional()?;
        tx.commit()?;
        Ok((acked, bot.unwrap_or(false)))
    }

    /// SQL: whether the device `?1` is a bot's (`is_bot`).
    fn bot_device_sql() -> String {
        format!("SELECT {BOT_DEVICE} FROM account_device d LEFT JOIN account a ON a.id = d.user_id WHERE d.id = ?1")
    }

    // ---- upkeep and audit ----

    /// Deletes envelopes older than the TTL. Replaced devices stay in `gone` for good (about 40 bytes each): a
    /// registration carries no time, so its body played back after any while must still find its device id taken.
    /// Envelopes past their app's time (`ttls`: each app's name and ms; one of an app not named, or of a device gone,
    /// by the longest), and the operator's old diagnostics.
    pub fn prune(&self, now: u64, ttls: &[(&str, u64)]) -> rusqlite::Result<usize> {
        let cutoffs: Vec<(&str, u64)> = ttls.iter().map(|(app, ttl)| (*app, now.saturating_sub(*ttl))).collect();
        let earliest = cutoffs.iter().map(|(_, at)| *at).min().unwrap_or(0);
        if let Some(murm) = &self.murm {
            // Expired envelopes go through the mesh; a holder out of reach fails that part ("later", the next prune
            // goes on), never the local part below.
            let messages = murm.wait(murm.prune_local_messages(&cutoffs, earliest));
            if let Err(error) = self.prune_days(murm, now) {
                eprintln!("oy: counts of days past left for later: {error}");
            }
            let kept = now.saturating_sub(DIAGNOSTICS_KEPT_DAYS * DAY_MS);
            let refused = now.saturating_sub(short_names::REFUSED_KEPT_DAYS * DAY_MS) as i64;
            self.local_write(|tx| {
                tx.execute("DELETE FROM local.registration_refused WHERE at < ?1", [refused])?;
                tx.execute("DELETE FROM local.device_activity WHERE id IN (SELECT id FROM account_device_gone)", [])?;
                tx.execute("DELETE FROM diag WHERE last_seen < ?1", [kept as i64])?;
                tx.execute("DELETE FROM diag_build WHERE diagnostic_id NOT IN (SELECT id FROM diag)", [])?;
                tx.execute("DELETE FROM diag_seen WHERE diagnostic_id NOT IN (SELECT id FROM diag)", [])?;
                tx.execute(
                    "DELETE FROM diag_install WHERE day < ?1 OR diagnostic_id NOT IN (SELECT id FROM diag)",
                    [(kept / DAY_MS) as i64],
                )?;
                Ok(())
            })?;
            return messages;
        }
        let conn = self.conn();
        let mut messages = 0;
        for (app, cutoff) in &cutoffs {
            messages += conn.execute(
                "DELETE FROM message WHERE received_at<?1 AND device_id IN
                 (SELECT d.id FROM account_device d JOIN account a ON a.id=d.user_id WHERE a.app=?2)",
                params![*cutoff as i64, app],
            )?;
        }
        messages += conn.execute("DELETE FROM message WHERE received_at<?", [earliest as i64])?;
        // Attestation challenges past their time (on a mesh the leader clears them, `settle_cleanups`).
        conn.execute(challenge::CLEAR, [now as i64])?;
        // Refused registrations' notes past their days.
        let refused = now.saturating_sub(short_names::REFUSED_KEPT_DAYS * DAY_MS) as i64;
        conn.execute("DELETE FROM registration_refused WHERE at < ?1", [refused])?;
        // Crash and error groups not seen for 90 days go, with their uuids and installs (spec 4).
        let kept = now.saturating_sub(DIAGNOSTICS_KEPT_DAYS * DAY_MS);
        conn.execute("DELETE FROM diag WHERE last_seen < ?1", [kept as i64])?;
        conn.execute("DELETE FROM diag_install WHERE day < ?1", [(kept / DAY_MS) as i64])?;
        Ok(messages)
    }

    /// On the leader: the counts per address bucket and per short name of the days before yesterday. A new count takes
    /// them along too, but none may come for days.
    fn prune_days(&self, murm: &crate::murmur::Store, now: u64) -> rusqlite::Result<()> {
        if murm.handle.leader() != Some(murm.handle.id()) {
            return Ok(());
        }
        let yesterday = (now / DAY_MS) as i64 - 1;
        for table in ["account_ip_day", "name_short_day"] {
            let there = format!("SELECT 1 FROM {table} WHERE day < ?1");
            if self.conn().prepare_cached(&there)?.exists([yesterday])? {
                let clear = statement(&format!("DELETE FROM {table} WHERE day < ?1"), params![yesterday])?;
                murm.wait(murm.execute(clear))?;
            }
        }
        Ok(())
    }

    /// How many accounts an app has.
    pub fn accounts_of(&self, app: &str) -> rusqlite::Result<u64> {
        self.conn().query_row("SELECT count(*) FROM account WHERE app = ?1", [app], |r| r.get(0))
    }

    /// The bytes of an app's blobs waiting for their fetches (`[apps.NAME.totals] blob_bytes`).
    pub fn blob_bytes_of(&self, app: &str) -> rusqlite::Result<u64> {
        let sql = match self.murm {
            Some(_) => "SELECT coalesce(sum(b.size), 0) FROM stray.message_blob b JOIN account a ON a.id = unhex(b.user_id)
                        WHERE a.app = ?1",
            None => "SELECT coalesce(sum(b.size), 0) FROM message_blob b JOIN account a ON a.id = b.user_id WHERE a.app = ?1",
        };
        self.conn().query_row(sql, [app], |r| r.get(0))
    }

    /// The app of a blob's uploader (standalone; with Murmur its row names the uploader: `app_of_user`). None: no such
    /// blob, or its uploader is gone.
    pub fn blob_app(&self, id: &BlobId) -> rusqlite::Result<Option<String>> {
        row(
            &self.conn(),
            "SELECT a.app FROM message_blob b JOIN account a ON a.id = b.user_id WHERE b.id = ?1",
            [id],
            |r| r.get(0),
        )
    }

    /// The app an account belongs to, if it is one.
    pub fn app_of_user(&self, user: &UserId) -> rusqlite::Result<Option<String>> {
        row(&self.conn(), "SELECT app FROM account WHERE id = ?1", [user], |r| r.get(0))
    }

    /// The bucket of an address for `app` on UTC `day` (`account_ip_day`): 16 bits of a hash, never the address.
    pub fn account_ip_bucket(app: &str, day: u64, ip: &std::net::IpAddr) -> i64 {
        let hash = oyip::sha256(format!("oy accounts per address\0{app}\0{day}\0{ip}").as_bytes());
        i64::from(u16::from_be_bytes([hash[0], hash[1]]))
    }

    /// New accounts from `ip`'s bucket for `app` today, as this node's copy of the mesh has it; none without Murmur
    /// (the hub's own in-memory count is all of it then).
    pub fn accounts_from(&self, app: &str, ip: &std::net::IpAddr, now: u64) -> rusqlite::Result<u64> {
        if self.murm.is_none() {
            return Ok(0);
        }
        let day = now / DAY_MS;
        let n: Option<i64> = self
            .conn()
            .query_row(
                "SELECT n FROM account_ip_day WHERE app = ?1 AND day = ?2 AND bucket = ?3",
                params![app, day as i64, Self::account_ip_bucket(app, day, ip)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(n.unwrap_or(0).max(0) as u64)
    }

    /// One more new account from `ip`'s bucket today, mesh-wide (a synced write, never waited for: a registration's
    /// rate is low); the days before yesterday go with it.
    pub fn count_account_from(&self, app: &str, ip: &std::net::IpAddr, now: u64) {
        let Some(m) = &self.murm else { return };
        let day = now / DAY_MS;
        let bucket = Self::account_ip_bucket(app, day, ip);
        let add = (
            "INSERT INTO account_ip_day(app, day, bucket, n) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(app, day, bucket) DO UPDATE SET n = n + 1",
            vec![
                murmur::Value::Text(app.to_owned()),
                murmur::Value::Integer(day as i64),
                murmur::Value::Integer(bucket),
            ],
        );
        let old = ("DELETE FROM account_ip_day WHERE day < ?1", vec![murmur::Value::Integer(day as i64 - 1)]);
        let node = m.handle.clone();
        m.spawn(async move {
            for (sql, args) in [add, old] {
                if let Err(error) = node.execute_synced(sql, &args).await {
                    eprintln!("oy: new accounts per address: {error}");
                }
            }
        });
    }

    /// This node's apps and their digest, for the other nodes (`app_known_in_mesh`) and `oy status`. With Murmur only.
    pub fn note_apps(&self, names: &[&str], digest: &str) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        let stmt = statement(
            "INSERT OR REPLACE INTO node_app(node, names, digest, at) VALUES (?1, ?2, ?3, ?4)",
            params![m.node_id(), names.join(","), digest, crate::now_ms() as i64],
        )?;
        m.wait(m.execute(stmt))?;
        self.note_features()
    }

    /// What this release does that the others may count on (`node_feature`): written at the start and every hour, by
    /// this member. Its level (the `fetch_all` column, a release before writes 1): 1, its fetches ask every other node,
    /// so once every member's row is its own and recent, envelopes go without a home copy; 2, also its services answer a
    /// message that came in here first and claim it after (`LEVEL`, spec 4.5 "local first"). A node started
    /// again on a release before writes 1 over it at its start.
    pub fn note_features(&self) -> rusqlite::Result<()> {
        // YO_TEST_NOTE_FAILS=1 (tests only, never on a hub): the first try fails, as without a leader for a moment.
        static FAILED: std::sync::Once = std::sync::Once::new();
        let mut fails = false;
        FAILED.call_once(|| fails = std::env::var("YO_TEST_NOTE_FAILS").is_ok_and(|v| v == "1"));
        if fails {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let now = crate::now_ms();
        // YO_TEST_OLD_DORMANT=1 (tests only, never on a hub): as a node of a release before dormant devices.
        let dormant = !std::env::var("YO_TEST_OLD_DORMANT").is_ok_and(|v| v == "1");
        let fresh = now.saturating_sub(dormant::FRESH_MS) as i64;
        let Some(m) = &self.murm else {
            if dormant {
                self.run(dormant::NOTE, params![STANDALONE, STANDALONE, now as i64, fresh])?;
            }
            return Ok(());
        };
        let member = m.handle.members().into_iter().find(|x| x.name == m.node_id()).map(|x| x.id.to_string());
        let Some(member) = member else { return Ok(()) };
        if dormant {
            let note = statement(dormant::NOTE, params![m.node_id(), member, now as i64, fresh])?;
            m.wait(m.execute(note))?;
        }
        // YO_TEST_OLD_FETCH=1 (tests only, never on a hub): as a node of a release before, it does not say so.
        if std::env::var("YO_TEST_OLD_FETCH").is_ok_and(|v| v == "1") {
            return Ok(());
        }
        // YO_TEST_OLD_SERVICES=1 (tests only): as a node of the release before local first (0.6.x).
        // YO_TEST_OLD_GROUP_SEND=1 (tests only): as one of the release before messages to several accounts.
        let is = |name: &str| std::env::var(name).is_ok_and(|v| v == "1");
        // YO_TEST_OLD_WAY_BACK=1 (tests only): as one of an earlier build with them.
        let level = match (is("YO_TEST_OLD_SERVICES"), is("YO_TEST_OLD_GROUP_SEND")) {
            (true, _) => 1,
            (_, true) => LEVEL_GROUP_SEND - 1,
            _ if is("YO_TEST_OLD_WAY_BACK") => LEVEL_WAY_BACK - 1,
            _ => LEVEL,
        };
        let feature = statement(
            "INSERT OR REPLACE INTO node_feature(node, member, fetch_all, at) VALUES (?1, ?2, ?3, ?4)",
            params![m.node_id(), member, level, now as i64],
        )?;
        m.wait(m.execute(feature))?;
        Ok(())
    }

    /// Every number the mesh gave out (`node_number`), with the node and member that hold it: never given again.
    pub fn node_numbers(&self) -> rusqlite::Result<Vec<(i64, String, String)>> {
        if self.murm.is_none() {
            return Ok(Vec::new());
        }
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT number, node, member FROM node_number ORDER BY number")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect();
        rows
    }

    /// This node's number in the mesh (`node_number`, db/inbox.rs `node_tag`), claimed by this member: at the start,
    /// before the hub serves (`main`), and every hour (`Hub::tick`); either stops the hub on a refusal. `Some(why)`
    /// when another member holds it: two nodes would give the same inbox ids. `Ok(None)` only once the mesh confirmed
    /// it is this member's (a read barrier after the claim). A number once claimed stays its member's for good.
    pub fn claim_number(&self) -> rusqlite::Result<Option<String>> {
        let Some(m) = &self.murm else { return Ok(None) };
        let member = m.handle.id().to_string();
        let claim = statement(
            "INSERT INTO node_number(number, node, member, at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(number) DO NOTHING",
            params![m.node_tag as i64, m.node_id(), member, crate::now_ms() as i64],
        )?;
        m.wait(m.execute(claim))?;
        m.wait(m.fresh())?;
        let holder: Option<(String, String)> = m
            .read()?
            .query_row("SELECT node, member FROM node_number WHERE number = ?1", [m.node_tag as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        Ok(match holder {
            Some((_, holder)) if holder == member => None,
            Some((node, holder)) => Some(format!(
                "node number {} is {node}'s (member {holder}) in this mesh, not {}'s: give this node another node_number",
                m.node_tag,
                m.node_id()
            )),
            None => Some(format!("node number {}: not claimed (the mesh did not keep the claim)", m.node_tag)),
        })
    }

    /// Which devices are dormant now (db/dormant.rs): since when every member of the mesh decides it.
    pub(crate) fn dormancy(&self, conn: &Connection, now: u64) -> rusqlite::Result<dormant::Dormancy> {
        let members: Vec<(String, String)> = match &self.murm {
            Some(m) => {
                m.handle.members().into_iter().filter(|x| !x.retired).map(|x| (x.name, x.id.to_string())).collect()
            }
            None => vec![(STANDALONE.to_owned(), STANDALONE.to_owned())],
        };
        let mut since = dormant::since(conn, &members, now)?;
        // A member whose other notes are newer than its word on dormancy (this release writes them with one time, the word
        // before the rest) runs a release that does not give it (a
        // rollback): nobody is dormant from its start, not only once that word is old.
        if self.murm.is_some() && since.is_some() {
            let mut back = conn.prepare_cached(
                "SELECT 1 FROM node_dormant d WHERE d.node = ?1 AND
                 (EXISTS (SELECT 1 FROM node_app a WHERE a.node = d.node AND a.at > d.at)
                  OR EXISTS (SELECT 1 FROM node_feature f WHERE f.node = d.node AND f.at > d.at))",
            )?;
            for (node, _) in &members {
                if back.exists([node])? {
                    since = None;
                }
            }
        }
        Ok(dormant::Dormancy { since, now, hour: dormant::hour_ms() })
    }

    /// A fetch of the device (any: the app, its notification extension, a background fetch), in `device_fetched`:
    /// its first, and its last at most every `dormant::NOTE_EVERY_HOURS` (db/dormant.rs). A dormant device wakes.
    /// Never waited for in a mesh: the fetch goes on (but `waking`). Not taken, it is tried again (`Unnoted`).
    pub(crate) fn note_fetched(&self, device: &DeviceId, now: u64) {
        match &self.murm {
            Some(m) => {
                if !dormant::due(&self.conn(), device, now).unwrap_or(false) {
                    return;
                }
                {
                    let mut noted = m.fetch_noted.lock().unwrap_or_else(PoisonError::into_inner);
                    // Not again before the mesh has the last one (the read above is this node's copy).
                    let at = std::time::Instant::now();
                    // (A test's shorter hour shortens this too.)
                    let every = std::time::Duration::from_millis(dormant::NOTE_EVERY_HOURS * dormant::hour_ms());
                    if noted.get(device).is_some_and(|t| at.duration_since(*t) < FETCH_NOTED_AT_MOST.min(every)) {
                        return;
                    }
                    if noted.len() >= 4096 {
                        noted.retain(|_, t| at.duration_since(*t) < FETCH_NOTED_AT_MOST);
                    }
                    noted.insert(*device, at);
                }
                let (node, unnoted, device) = (m.handle.clone(), m.unnoted.clone(), *device);
                let args = [murmur::Value::Blob(device.to_vec()), murmur::Value::Integer(now as i64)];
                m.spawn(async move {
                    let Err(error) = node.execute_synced(dormant::FETCHED, &args).await else { return };
                    eprintln!("oy: noting a device's fetch: {error}");
                    {
                        let mut unnoted = unnoted.lock().unwrap_or_else(PoisonError::into_inner);
                        if unnoted.at.len() >= UNNOTED_MOST && !unnoted.at.contains_key(&device) {
                            return;
                        }
                        let at = unnoted.at.entry(device).or_insert(now);
                        *at = now.max(*at);
                        if std::mem::replace(&mut unnoted.trying, true) {
                            return;
                        }
                    }
                    note_again(node, unnoted).await;
                });
            }
            None => {
                if dormant::due(&self.conn(), device, now).unwrap_or(false) {
                    if let Err(error) = self.run(dormant::FETCHED, params![device, now as i64]) {
                        eprintln!("oy: noting a device's fetch: {error}");
                    }
                }
            }
        }
    }

    /// Whether a fetch of the device is in the mesh before it is answered (`dormant::waking`).
    pub(crate) fn waking(&self, device: &DeviceId, now: u64) -> rusqlite::Result<bool> {
        if self.murm.is_some() {
            dormant::waking(&self.conn(), device, now)
        } else {
            Ok(false)
        }
    }

    /// The device's fetch, in the mesh once this returns (`waking`).
    pub(crate) async fn wake(&self, device: &DeviceId, now: u64) -> rusqlite::Result<()> {
        if let Some(murm) = &self.murm {
            let fetched = statement(dormant::FETCHED, params![device, now as i64])?;
            murm.execute(fetched).await?;
        }
        Ok(())
    }

    /// Whether every member keeps the storage's pages (`node_feature` `LEVEL_PAGES`): until then a page taken here might
    /// reach a node that has no table for it, so none is taken (an old hub's `404`; the client keeps its pages dirty).
    pub fn pages_on(&self) -> rusqlite::Result<bool> {
        let conn = self.conn();
        self.all_at_level(&conn, LEVEL_PAGES)
    }

    /// Whether every member takes changes of groups past `GROUP_SIZE` (`Hub::group_size`).
    pub fn larger_groups_on(&self) -> rusqlite::Result<bool> {
        let conn = self.conn();
        self.all_at_level(&conn, LEVEL_LARGER_GROUPS)
    }

    /// Whether every member takes changes of groups past 50 (`Hub::group_size`).
    /// Whether every member takes changes of groups past 50 (`Hub::group_size`).
    pub fn groups_to_100_on(&self) -> rusqlite::Result<bool> {
        let conn = self.conn();
        self.all_at_level(&conn, LEVEL_WAY_BACK)
    }

    #[cfg(test)]
    pub(crate) fn note_feature_for_tests(&self, level: i64) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        let member = m.handle.members().into_iter().find(|x| x.name == m.node_id()).map(|x| x.id.to_string());
        let Some(member) = member else { return Ok(()) };
        let feature = statement(
            "INSERT OR REPLACE INTO node_feature(node, member, fetch_all, at) VALUES (?1, ?2, ?3, ?4)",
            params![m.node_id(), member, level, crate::now_ms() as i64],
        )?;
        m.wait(m.execute(feature)).map(drop)
    }

    /// Whether every member stores a first backup only as one (`put_first_backup`).
    pub fn first_backups_on(&self) -> rusqlite::Result<bool> {
        let conn = self.conn();
        self.all_at_level(&conn, LEVEL_FIRST_BACKUPS)
    }

    /// Whether every member has the tables of messages to several accounts (db/shared.rs) and looks into them
    /// (`group_look`), so that none taken comes late; never without a mesh, nor once this node is on its way back
    /// (`Hub::go_back`).
    pub fn group_send_on(&self) -> rusqlite::Result<bool> {
        self.group_send_on_at(&self.conn())
    }

    /// `group_send_on` where the connection is held.
    fn group_send_on_at(&self, conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
        if self.murm.as_ref().is_none_or(|m| m.sharing.going_back()) {
            return Ok(false);
        }
        Ok(self.all_at_level(conn, LEVEL_WAY_BACK)? && self.all_look(conn)?)
    }

    /// Whether every member runs a release whose way back asks who has envelopes in `append.db` (yo_store.rs).
    pub(crate) fn yo_store_known(&self) -> rusqlite::Result<bool> {
        self.all_at_level(&self.conn(), LEVEL_WAY_BACK)
    }

    /// Whether every member's fetches ask every other node (`node_feature` level 1 or more).
    /// Then no envelope needs a copy at the device's home; while one of a release before is in the mesh (a rolling
    /// update), it does.
    fn all_fetch_all(&self, conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
        self.all_at_level(conn, 1)
    }

    /// Whether every member (retired ones not) says this level (`node_feature`): a row of this member (not of one
    /// that had its name before) at most 3 hours old (a node started again on a release before stops counting by
    /// then, or at once as it writes its own level). Without Murmur: yes.
    pub(crate) fn all_at_level(&self, conn: &rusqlite::Connection, level: i64) -> rusqlite::Result<bool> {
        let Some(m) = &self.murm else { return Ok(true) };
        let since = crate::now_ms().saturating_sub(3 * 3_600_000) as i64;
        let mut stmt = conn.prepare_cached(
            "SELECT 1 FROM node_feature WHERE node = ?1 AND member = ?2 AND fetch_all >= ?3 AND at >= ?4",
        )?;
        for member in m.handle.members().into_iter().filter(|x| !x.retired) {
            if !stmt.exists(params![member.name, member.id.to_string(), level, since])? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether `node` says this level (`node_feature`, its row at most 3 hours old).
    pub(crate) fn node_at_level(&self, conn: &rusqlite::Connection, node: &str, level: i64) -> rusqlite::Result<bool> {
        let since = crate::now_ms().saturating_sub(3 * 3_600_000) as i64;
        conn.prepare_cached("SELECT 1 FROM node_feature WHERE node = ?1 AND fetch_all >= ?2 AND at >= ?3")?
            .exists(params![node, level, since])
    }

    /// Whether another node of the mesh serves an app this one does not know (its configuration newer).
    /// Only a member's row counts: a node removed from the mesh leaves its row behind, and that is no app anyone serves.
    pub fn app_known_in_mesh(&self, name: &str) -> rusqlite::Result<bool> {
        let Some(members) = self.mesh_members() else { return Ok(false) };
        Ok(served_in_mesh(&self.nodes_apps()?, &members, name))
    }

    /// The names of the mesh's members now (retired ones not); none without Murmur.
    pub fn mesh_members(&self) -> Option<Vec<String>> {
        let m = self.murm.as_ref()?;
        Some(m.handle.members().into_iter().filter(|m| !m.retired).map(|m| m.name).collect())
    }

    /// Each node's relay row written since `since` (ms): node, member id, host, data centre (spec 4.1 Relay). With
    /// Murmur only.
    pub(crate) fn relays(&self, since: u64) -> rusqlite::Result<Vec<(String, String, String, String)>> {
        if self.murm.is_none() {
            return Ok(Vec::new());
        }
        let conn = self.conn();
        let mut stmt = conn.prepare_cached("SELECT node, member, host, colo FROM node_relay WHERE at >= ?1")?;
        let rows = stmt.query_map([since as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect();
        rows
    }

    /// Each node's apps and their digest (`oy status`): equal digests, equal `[apps.*]`.
    pub fn nodes_apps(&self) -> rusqlite::Result<Vec<(String, String, String)>> {
        if self.murm.is_none() {
            return Ok(Vec::new());
        }
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT node, names, digest FROM node_app ORDER BY node")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect();
        rows
    }

    /// The apps the devices named last (`Yo-App`), with how many devices each. For the operator; reads only.
    pub fn apps(&self) -> rusqlite::Result<Vec<(String, i64)>> {
        let conn = self.conn();
        let mut statement =
            conn.prepare("SELECT coalesce(app, ''), count(*) FROM account_device GROUP BY 1 ORDER BY 1")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect()
    }

    /// Rows that belong to nobody, with how many fail each check; empty when consistent.
    pub fn audit(&self) -> rusqlite::Result<Vec<(&'static str, i64)>> {
        // Each: what fails, and the rows that fail it (`SELECT count(*) FROM …`).
        const CHECKS: &[(&str, &str)] = &[
            ("devices without their user", "account_device WHERE user_id NOT IN (SELECT id FROM account)"),
            ("users without a device", "account WHERE id NOT IN (SELECT user_id FROM account_device)"),
            ("users whose key is not theirs", "account u WHERE NOT EXISTS (SELECT 1 FROM account_key k WHERE k.key = u.account_key AND k.user_id = u.id)"),
            ("account keys without their user", "account_key WHERE user_id NOT IN (SELECT id FROM account)"),
            ("handles without their user", "account_name WHERE user_id NOT IN (SELECT id FROM account)"),
            ("backups without their user", "account_backup WHERE user_id NOT IN (SELECT id FROM account)"),
            ("reports about nobody", "support_report WHERE reported_id NOT IN (SELECT id FROM account)"),
            ("storage without its user", "account_storage WHERE user_id NOT IN (SELECT id FROM account)"),
            ("storage pages without their user", "account_storage_page WHERE user_id NOT IN (SELECT id FROM account)"),
            ("blobs without their user", "message_blob WHERE user_id NOT IN (SELECT id FROM account)"),
            ("blob quotas without their user", "message_blob_quota WHERE user_id NOT IN (SELECT id FROM account)"),
            ("prekeys without their device", "account_prekey WHERE device_id NOT IN (SELECT id FROM account_device)"),
            ("envelopes without their device", "inbox_message WHERE device_id NOT IN (SELECT id FROM account_device)"),
            ("devices both there and gone", "account_device WHERE id IN (SELECT id FROM account_device_gone)"),
        ];
        let conn = self.conn();
        let mut failed = Vec::new();
        for (what, sql) in CHECKS {
            if self.murm.is_some()
                && (sql.contains("message_blob ") || sql.contains("support_report") || sql.contains("inbox_message"))
            {
                continue;
            }
            let n: i64 = conn.query_row(&format!("SELECT count(*) FROM {sql}"), [], |row| row.get(0))?;
            if n > 0 {
                failed.push((*what, n));
            }
        }
        Ok(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestWait;

    const DAY: u64 = 24 * 3600 * 1000;

    #[test]
    fn startup_waits_past_busy_timeout_for_stray_writer() {
        use std::time::Duration;
        let path = std::env::temp_dir().join(format!("yo-startup-busy-{}.db", std::process::id()));
        let other = Connection::open(&path).unwrap();
        other.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE blob_limits(n); BEGIN IMMEDIATE").unwrap();
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute("ATTACH ? AS stray", [path.to_str().unwrap()]).unwrap();
        conn.busy_timeout(Duration::from_millis(5)).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            other.execute_batch("COMMIT").unwrap();
        });
        startup_write(&mut conn, |tx| tx.execute_batch("INSERT INTO stray.blob_limits VALUES(1)")).unwrap();
        assert_eq!(conn.query_row("SELECT sum(n) FROM stray.blob_limits", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        release.join().unwrap();
        drop(conn);
        std::fs::remove_file(path).unwrap();
    }

    fn device(n: u8) -> NewDevice {
        NewDevice {
            device_id: [n; 16],
            device_key: [n; 32],
            auth_key: [n; 32],
            registration_id: n as u32,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        }
    }

    fn signed(id: u32) -> api::SignedPrekey {
        api::SignedPrekey { id, key: vec![id as u8; 33].into(), signature: vec![1; 64].into() }
    }

    /// A device's first prekeys: its signed prekey and last resort, and `n` one-time ones of each kind.
    fn prekeys(n: u32) -> api::Prekeys {
        api::Prekeys {
            signed: Some(signed(1)),
            last_resort: Some(signed(2)),
            one_time: (10..10 + n).map(|id| api::Prekey { id, key: vec![id as u8; 33].into() }).collect(),
            kyber: (100..100 + n).map(signed).collect(),
        }
    }

    /// Registers device `n` for a username with account key `key`.
    fn register(db: &Db, name: &[u8], key: u8, n: u8, now: u64) -> Write<(UserId, Option<String>, u8)> {
        let spelling = std::str::from_utf8(name).unwrap();
        let skeleton = oyip::net::handle::skeleton(spelling);
        db.register("yo", skeleton.as_bytes(), spelling, &[n; 16], &[key; 32], &device(n), &prekeys(0), 100, None, now)
            .wait()
            .unwrap()
    }

    #[test]
    fn attestation_sticks_until_account_deletion() {
        let db = Db::open(":memory:").unwrap();
        register(&db, b"test", 1, 2, 1).done().unwrap();
        let id = [2; 16];
        let row = || {
            db.conn().query_row("SELECT platform,reason,level,at_ms FROM account_attestation", [], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, u64>(3)?,
                ))
            })
        };
        db.record_attestation(&id, "ios", Some("nonce"), None, 10).wait().unwrap();
        db.record_attestation(&id, "ios", Some("chain"), None, 11).wait().unwrap();
        assert_eq!(row().unwrap().1.as_deref(), Some("chain"));
        db.record_attestation(&id, "android", None, Some("device"), 12).wait().unwrap();
        db.record_attestation(&id, "ios", Some("format"), None, 13).wait().unwrap();
        assert_eq!(row().unwrap(), ("android".into(), None, Some("device".into()), 12));
        db.delete_account(&id, 14).wait().unwrap().done().unwrap();
        assert!(matches!(row(), Err(rusqlite::Error::QueryReturnedNoRows)));
    }

    /// A lookup hands out a bundle per device: its one-time prekeys once each, the last resort Kyber prekey when
    /// none is left; a device without prekeys (an app from before sessions) has no bundle. A repeated upload changes
    /// nothing, and one-time prekeys beyond the most are not kept.
    #[test]
    fn feedback_type_migration_and_writes() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE feedback (id INTEGER PRIMARY KEY, user_id BLOB NOT NULL,
            text TEXT NOT NULL, app_version TEXT NOT NULL, created_at INTEGER NOT NULL, auto INTEGER NOT NULL DEFAULT 0);
            INSERT INTO feedback VALUES (1, X'', 'plain', '1', 1, 0),
                (2, X'', 'crash', 'admin', 2, 1), (3, X'', 'todo', 'admin', 3, 0);").unwrap();
        with_feedback_type(&conn).unwrap();
        with_feedback_type(&conn).unwrap();
        let kinds: Vec<String> = conn
            .prepare("SELECT type FROM feedback ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(kinds, ["feedback", "crash", "todo"]);
        let db = Db::open(":memory:").unwrap();
        db.diagnostic("crash", &legacy_crash("trace", "1"), None, 7).unwrap();
        with_support(&conn, 0).unwrap();
        with_support(&conn, 0).unwrap();
        conn.execute("INSERT INTO support_messages(user_id,from_team,text,created_at) VALUES(X'',0,'new',4)", [])
            .unwrap();
        assert!(conn.last_insert_rowid() > 3, "new support IDs cannot reuse old crash or todo done flags");
        assert_eq!(
            conn.query_row("SELECT text FROM support_messages WHERE id=1", [], |r| r.get::<_, String>(0)).unwrap(),
            "plain"
        );
        assert_eq!(conn.query_row("SELECT text FROM todos WHERE id=3", [], |r| r.get::<_, String>(0)).unwrap(), "todo");
        assert_eq!(conn.query_row("SELECT count(*) FROM feedback", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        assert_eq!(db.conn().query_row("SELECT kind FROM diag", [], |r| r.get::<_, String>(0)).unwrap(), "crash");
    }

    #[test]
    fn schemas_3_and_4_reach_10_without_losing_support_or_diagnostics() {
        for version in [3, 4] {
            let path = std::env::temp_dir().join(format!("yo-support-{version}-{}.sqlite", std::process::id()));
            let _ = std::fs::remove_file(&path);
            {
                let db = Db::open(path.to_str().unwrap()).unwrap();
                let mut conn = db.conn();
                as_schema_10(&conn);
                conn.execute_batch(LEGACY_FEEDBACK).unwrap();
                conn.execute_batch(
                    "DROP TABLE support_messages;
                    DROP TABLE diagnostic_seen; DROP TABLE diagnostics;
                    INSERT INTO feedback(id,user_id,text,app_version,created_at,auto,type) VALUES
                    (10,zeroblob(16),'Help with notifications 🎨','ios/123',1700000000000,0,'feedback'),
                    (11,zeroblob(16),'ios/123 · 26 · iPhone\nSIGSEGV\nYo +0x10','ios/123',1700000001000,1,'crash'),
                    (12,zeroblob(16),'Fix notifications','admin',1700000002000,0,'todo'),
                    (13,zeroblob(16),'ios/123 · 26 · iPhone\nSIGSEGV\nYo +0x10','ios/123',1700000003000,1,'crash');
                    PRAGMA user_version=3;",
                )
                .unwrap();
                if version == 4 {
                    migrate_diagnostics(&mut conn).unwrap();
                    conn.execute_batch("UPDATE diagnostics SET done=1;
                        CREATE TABLE diagnostic_seen(uuid TEXT PRIMARY KEY, diagnostic_id INTEGER NOT NULL REFERENCES diagnostics(id));
                        INSERT INTO diagnostic_seen SELECT '550e8400-e29b-41d4-a716-446655440000',id FROM diagnostics;").unwrap();
                }
            }
            for _ in 0..2 {
                let db = Db::open(path.to_str().unwrap()).unwrap();
                let conn = db.conn();
                assert_eq!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), 12);
                let message: (String, String, i64) = conn
                    .query_row("SELECT text,app_version,created_at FROM support WHERE id=10", [], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })
                    .unwrap();
                assert_eq!(message, ("Help with notifications 🎨".into(), "ios/123".into(), 1700000000000));
                assert_eq!(
                    conn.query_row("SELECT text FROM todos", [], |r| r.get::<_, String>(0)).unwrap(),
                    "Fix notifications"
                );
                assert!(!conn.prepare("SELECT 1 FROM support WHERE install=X''").unwrap().exists([]).unwrap());
                assert!(!conn
                    .prepare("SELECT 1 FROM sqlite_master WHERE name='feedback'")
                    .unwrap()
                    .exists([])
                    .unwrap());
                let diagnostic: (i64, i64, i64, bool) = conn
                    .query_row("SELECT count,first_seen,last_seen,done FROM diag", [], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .unwrap();
                assert_eq!(diagnostic, (2, 1700000001000, 1700000003000, version == 4));
                if version == 3 {
                    assert!(
                        conn.query_row("SELECT seq FROM sqlite_sequence WHERE name='support'", [], |r| r
                            .get::<_, i64>(0))
                            .unwrap()
                            >= 13
                    );
                }
                if version == 4 {
                    assert_eq!(
                        conn.query_row("SELECT count(*) FROM diag_seen", [], |r| r.get::<_, i64>(0)).unwrap(),
                        1
                    );
                }
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn schema_5_done_migration_preserves_colliding_todos_and_receipts() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE support_messages(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id BLOB,from_team INTEGER,text TEXT,created_at INTEGER,read_at INTEGER);
            CREATE TABLE todos(id INTEGER PRIMARY KEY,text TEXT,created_at INTEGER,done_at INTEGER);
            INSERT INTO support_messages VALUES(1,zeroblob(16),0,'handled',100,200),
                (2,zeroblob(16),0,'open',101,NULL),(3,zeroblob(16),1,'reply',102,210);
            INSERT INTO todos VALUES(1,'open task 🎨',90,NULL),(3,'completed task',95,205);
            PRAGMA user_version=5;").unwrap();
        for _ in 0..2 {
            with_support_done(&mut conn).unwrap();
            assert_eq!(conn.query_row("SELECT count(*) FROM support_messages", [], |r| r.get::<_, i64>(0)).unwrap(), 5);
            assert_eq!(
                conn.query_row("SELECT done_at FROM support_messages WHERE id=1", [], |r| r.get::<_, i64>(0)).unwrap(),
                200
            );
            assert_eq!(conn.query_row("SELECT count(*) FROM support_messages WHERE user_id=X'' AND from_team=1 AND done_at IS NULL AND text='open task 🎨'", [], |r| r.get::<_,i64>(0)).unwrap(),1);
            assert_eq!(
                conn.query_row("SELECT done_at FROM support_messages WHERE text='completed task'", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                205
            );
            assert_eq!(
                conn.query_row("SELECT read_at FROM support_messages WHERE id=3", [], |r| r.get::<_, i64>(0)).unwrap(),
                210
            );
        }
        conn.execute("UPDATE support_messages SET done_at=NULL WHERE id=1", []).unwrap();
        with_support_done(&mut conn).unwrap();
        assert!(conn
            .query_row("SELECT done_at FROM support_messages WHERE id=1", [], |r| r.get::<_, Option<i64>>(0))
            .unwrap()
            .is_none());
    }

    #[test]
    fn support_cap_and_read_direction() {
        let db = Db::open(":memory:").unwrap();
        let phone = [7; 16];
        assert!(!db.support_reply("yo", &phone, "nobody wrote", 1).wait().unwrap(), "no thread, no answer");
        db.support_message("yo", &phone, "hi", "1", 1).wait().unwrap();
        assert!(!db.support_reply("alpha", &phone, "another app's", 2).wait().unwrap(), "no thread with alpha");
        assert!(db.support_reply("yo", &phone, "reply", 2).wait().unwrap());
        db.support_read(Some("yo"), &phone, false, 100, 3).wait().unwrap();
        assert_eq!(db.support_thread("yo", &phone).unwrap().unread, 1);
        assert!(db.support_thread("yo", &[8; 16]).unwrap().messages.is_empty(), "another install sees nothing of it");
        db.support_read(Some("yo"), &phone, true, 2, 4).wait().unwrap();
        assert_eq!(db.support_thread("yo", &phone).unwrap().unread, 0);
        for _ in 2..1000 {
            db.support_message("yo", &phone, "hi", "1", 5).wait().unwrap();
        }
        assert!(matches!(
            db.support_message("yo", &phone, "full", "1", 6).wait().unwrap(),
            Write::Refused(Conflict::SupportFull)
        ));
        assert!(!db.support_reply("yo", &phone, "full", 6).wait().unwrap());
        assert_eq!(db.support_thread("yo", &phone).unwrap().messages.len(), 1000);
        let threads = db.support_threads().unwrap();
        assert_eq!(threads[0]["install"], "07".repeat(16));
    }

    #[test]
    fn schema_7_moves_the_team_thread_into_todos_once() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE support_messages(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id BLOB,from_team INTEGER,
                text TEXT,created_at INTEGER,read_at INTEGER,app_version TEXT NOT NULL DEFAULT '',done_at INTEGER);
            INSERT INTO support_messages(user_id,from_team,text,created_at,done_at) VALUES
                (zeroblob(16),0,'hi',100,NULL),(X'',1,'open task 🎨',90,NULL),(X'',1,'done task',95,205);
            PRAGMA user_version=6;",
        )
        .unwrap();
        for _ in 0..2 {
            with_support_done(&mut conn).unwrap();
            with_todos(&mut conn).unwrap();
            let todos: Vec<(String, i64, Option<i64>)> = conn
                .prepare("SELECT text,created_at,done_at FROM todos ORDER BY id")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(todos, [("open task 🎨".into(), 90, None), ("done task".into(), 95, Some(205))]);
            assert_eq!(conn.query_row("SELECT count(*) FROM support_messages", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
            assert_eq!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), 7);
        }
    }

    #[test]
    fn expected_diagnostics_are_counts_not_open_problems() {
        let path = std::env::temp_dir().join(format!("yo-db-expected-{}.sqlite", std::process::id()));
        let path = path.to_str().unwrap();
        let expected = serde_json::json!({"domain": "HTTP", "code": "429", "place": "x", "app": "ios/1",
            "severity": "expected"});
        let error = serde_json::json!({"domain": "HTTP", "code": "500", "place": "x", "app": "ios/1"});
        {
            let db = Db::open(path).unwrap();
            db.diagnostic("error", &expected, None, 1).unwrap();
            db.diagnostic("error", &error, None, 1).unwrap();
            // As an older hub kept it: open.
            db.conn().execute("UPDATE diag SET done = 0", []).unwrap();
        }
        let db = Db::open(path).unwrap();
        let done = |code: &str| {
            db.diagnostics()
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["payload"].as_str().unwrap().contains(code))
                .unwrap()["done"]
                .clone()
        };
        assert_eq!((done("429"), done("500")), (true.into(), false.into()));
        db.diagnostic(
            "error",
            &serde_json::json!({"domain": "a", "code": "1", "place": "x", "app": "ios/1",
            "severity": "expected"}),
            None,
            2,
        )
        .unwrap();
        assert_eq!(done(r#""code":"1""#), true);
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    #[test]
    fn diagnostics_uuid_is_idempotent() {
        let db = Db::open(":memory:").unwrap();
        let mut payload = serde_json::json!({"uuid": "550e8400-e29b-41d4-a716-446655440000",
            "app": "ios/test", "domain": "test", "code": "1", "place": "test"});
        db.diagnostic("error", &payload, None, 1).unwrap();
        db.diagnostic("error", &payload, None, 2).unwrap();
        assert_eq!(db.diagnostics().unwrap()[0]["count"], 1);
        payload["uuid"] = "550e8400-e29b-41d4-a716-446655440001".into();
        db.diagnostic("error", &payload, None, 3).unwrap();
        assert_eq!(db.diagnostics().unwrap()[0]["count"], 2);
        payload.as_object_mut().unwrap().remove("uuid");
        db.diagnostic("error", &payload, None, 4).unwrap();
        db.diagnostic("error", &payload, None, 5).unwrap();
        assert_eq!(db.diagnostics().unwrap()[0]["count"], 4);
    }

    #[test]
    fn diagnostics_migrate_once_and_count_every_occurrence() {
        let db = Db::open(":memory:").unwrap();
        {
            let mut conn = db.conn();
            as_schema_10(&conn);
            conn.execute_batch("DROP TABLE diagnostics; PRAGMA user_version = 3").unwrap();
            conn.execute_batch(LEGACY_FEEDBACK).unwrap();
            conn.execute("INSERT INTO feedback(user_id,text,app_version,created_at,auto,type) VALUES(X'', 'trace','1',2,1,'crash'), (X'', 'trace','1',3,1,'crash')", []).unwrap();
            migrate_diagnostics(&mut conn).unwrap();
            migrate_diagnostics(&mut conn).unwrap();
            assert_eq!(conn.query_row("SELECT count(*) FROM feedback", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
            conn.execute_batch("PRAGMA user_version = 10").unwrap();
            schema::upgrade(&mut conn).unwrap();
        }
        let rows = db.diagnostics().unwrap();
        assert_eq!(rows[0]["count"], 2);
        assert_eq!(rows[0]["first_seen"], 2);
        assert_eq!(rows[0]["last_seen"], 3);
        db.diagnostic_done(rows[0]["id"].as_i64().unwrap(), true, 0).unwrap();
        db.diagnostic("crash", &legacy_crash("trace", "1"), None, 4).unwrap();
        assert_eq!(db.diagnostics().unwrap()[0]["done"], true);
        let mut error = serde_json::json!({"domain":"test", "code":"1", "place":"sync", "app":"ios/2", "os":"26", "model":"iPhone"});
        for at in 10..110 {
            db.diagnostic("error", &error, None, at).unwrap();
        }
        error["os"] = serde_json::json!("27");
        db.diagnostic("error", &error, None, 110).unwrap();
        let rows = db.diagnostics().unwrap();
        assert_eq!(rows[0]["count"], 101);
        assert_eq!(rows[0]["os"], "27");
        assert_eq!(rows[0]["first_seen"], 10);
        error["app"] = serde_json::json!("ios/3");
        db.diagnostic("error", &error, None, 111).unwrap();
        let rows = db.diagnostics().unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 2, "another build: the same problem");
        assert_eq!(rows[0]["count"], 102);
        assert_eq!(rows[0]["builds"], serde_json::json!([["ios/2", 101, 110], ["ios/3", 1, 111]]));
    }

    /// A problem marked done comes back with a report of a newer build than any it was marked done in (spec 4);
    /// the builds it had stay done, an expected one stays a count.
    #[test]
    fn a_done_problem_reopens_in_a_newer_build() {
        let db = Db::open(":memory:").unwrap();
        let report = |app: &str, at: u64| {
            let error = serde_json::json!({"domain":"d", "code":"1", "place":"p", "app":app, "os":"26", "model":"x"});
            db.diagnostic("error", &error, None, at).unwrap();
            let row = db.diagnostics().unwrap()[0].clone();
            (row["done"].as_bool().unwrap(), row["done_builds"].clone())
        };
        report("ios/200", 1);
        report("android/7", 2);
        report("ios/100", 3);
        db.diagnostic_done(1, true, 4).unwrap();
        assert_eq!(db.diagnostics().unwrap()[0]["done_builds"], "android/7,ios/200");
        assert_eq!(db.diagnostics().unwrap()[0]["done_at"], 4);
        assert!(report("ios/100", 5).0, "an older build still reporting: done, still counted");
        assert!(report("ios/200", 6).0);
        assert!(report("android/7", 7).0);
        assert_eq!(report("ios/201", 8), (false, serde_json::Value::Null), "a newer build: open again");
        db.diagnostic_done(1, true, 9).unwrap();
        assert!(!report("cli/1", 10).0, "a platform it was not seen on");
        assert_eq!(db.diagnostics().unwrap()[0]["hours"], serde_json::json!({}), "old hours stay out of the list");
        let hour = crate::now_ms() / HOUR_MS;
        report("ios/201", hour * HOUR_MS);
        assert_eq!(db.diagnostics().unwrap()[0]["hours"], serde_json::json!({(hour.to_string()): 1}));
        // Expected: a count, never an open problem, whatever the build.
        let expected = serde_json::json!({"domain":"e", "code":"1", "place":"p", "app":"ios/1", "os":"26", "model":"x",
            "severity":"expected"});
        db.diagnostic("error", &expected, None, hour * HOUR_MS + 1).unwrap();
        let mut newer = expected.clone();
        newer["app"] = serde_json::json!("ios/999");
        db.diagnostic("error", &newer, None, hour * HOUR_MS + 2).unwrap();
        assert_eq!(db.diagnostics().unwrap()[0]["done"], true);
    }

    /// Groups of one problem in several builds, from before its identity lost the build, become one (spec 4).
    #[test]
    fn the_groups_of_one_problem_in_several_builds_become_one() {
        let dir = std::env::temp_dir().join(format!("yo-problems-{}-{}", std::process::id(), crate::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hub.sqlite");
        let path = path.to_str().unwrap();
        {
            let db = Db::open(path).unwrap();
            let conn = db.conn();
            as_schema_10(&conn);
            conn.execute_batch(
                "ALTER TABLE diagnostics DROP COLUMN done_builds; ALTER TABLE diagnostics DROP COLUMN done_at;
                 INSERT INTO diagnostics(id, kind, signature, count, first_seen, last_seen, app, os, model, payload, done) VALUES
                 (1, 'error', 'old1', 3, 10, 20, 'ios/100', '26', 'x', '{\"domain\":\"d\",\"code\":\"1\",\"place\":\"p\",\"app\":\"ios/100\"}', 1),
                 (2, 'error', 'old2', 2, 15, 30, 'ios/200', '26', 'x', '{\"domain\":\"d\",\"code\":\"1\",\"place\":\"p\",\"app\":\"ios/200\"}', 1),
                 (3, 'error', 'old3', 1, 40, 40, 'ios/200', '26', 'x', '{\"domain\":\"other\",\"code\":\"1\",\"place\":\"p\",\"app\":\"ios/200\"}', 0);
                 INSERT INTO diagnostic_installs VALUES (1, X'01', 0, NULL), (2, X'01', 0, 5), (2, X'02', 0, NULL);
                 INSERT INTO diagnostic_seen VALUES ('u1', 1);",
            )
            .unwrap();
        }
        let db = Db::open(path).unwrap();
        let rows = db.diagnostics().unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let merged = rows.iter().find(|r| r["id"] == 2).unwrap();
        assert_eq!(
            (merged["count"].as_i64(), merged["first_seen"].as_i64(), merged["last_seen"].as_i64()),
            (Some(5), Some(10), Some(30))
        );
        assert_eq!((merged["done"].as_bool(), merged["done_builds"].as_str()), (Some(true), Some("ios/200")));
        assert_eq!(merged["installs"], 2);
        assert_eq!(merged["builds"], serde_json::json!([["ios/100", 3, 20], ["ios/200", 2, 30]]));
        let seen: i64 = db.conn().query_row("SELECT diagnostic_id FROM diag_seen", [], |r| r.get(0)).unwrap();
        assert_eq!(seen, 2);
        let open = rows.iter().find(|r| r["id"] == 3).unwrap();
        assert_eq!((open["done"].as_bool(), open["done_builds"].is_null()), (Some(false), true));
        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn diagnostics_count_installs_and_go_after_90_days_unseen() {
        let db = Db::open(":memory:").unwrap();
        let crash = serde_json::json!({"exception":"1/0/11", "frames":"Yo +0x1", "termination":"", "app":"ios/1", "os":"26", "model":"iPhone"});
        let day = 20_000 * DAY_MS + HOUR_MS;
        // The hub's own: no install.
        db.diagnostic("crash", &crash, None, day).unwrap();
        for (install, at) in [([1; 16], day), ([1; 16], day + 1), ([2; 16], day + 2), ([1; 16], day + DAY_MS)] {
            db.diagnostic("crash", &crash, Some(&install), at).unwrap();
        }
        let rows = db.diagnostics().unwrap();
        assert_eq!((rows[0]["count"].as_i64(), rows[0]["installs"].as_i64()), (Some(5), Some(2)));
        let left = |table: &str| -> i64 {
            db.conn().query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row.get(0)).unwrap()
        };
        let counts = |metric: &str| -> Vec<(i64, i64)> {
            db.conn()
                .prepare("SELECT hour, value FROM stat WHERE metric=?1 ORDER BY hour")
                .unwrap()
                .query_map([metric], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let h = (day / HOUR_MS) as i64;
        assert_eq!(counts("diag"), [(h, 4), (h + 24, 1)]);
        assert_eq!(left("diag_install"), 3, "one row per install and day");
        db.prune(day + 90 * DAY_MS, &[("yo", DAY_MS)]).unwrap();
        assert_eq!((left("diag"), left("diag_install")), (1, 3), "seen 90 days ago: kept");
        db.prune(day + 91 * DAY_MS, &[("yo", DAY_MS)]).unwrap();
        assert_eq!((left("diag"), left("diag_install")), (1, 1), "an install's day 90 days ago goes");
        db.prune(day + 92 * DAY_MS, &[("yo", DAY_MS)]).unwrap();
        assert_eq!((left("diag"), left("diag_install")), (0, 0));
        assert!(counts("diag").is_empty());
        assert_eq!(counts("diagnostics:crash"), [(h, 4), (h + 24, 1)]);
    }

    #[test]
    fn schema_9_moves_counts_once_and_keeps_recent_minutes() {
        let path = std::env::temp_dir().join(format!("yo-stats-{}-{}.sqlite", std::process::id(), crate::now_ms()));
        let minute = (crate::now_ms() / 60_000) as i64;
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "PRAGMA user_version=9;
                 CREATE TABLE levels(kind TEXT, hour INTEGER, value INTEGER);
                 INSERT INTO levels VALUES ('active-24h', 2, 7);
                 CREATE TABLE deliveries_hourly(hour INTEGER, n INTEGER);
                 INSERT INTO deliveries_hourly VALUES (3, 12);
                 CREATE TABLE diagnostic_hours(diagnostic_id INTEGER, hour INTEGER, count INTEGER);
                 INSERT INTO diagnostic_hours VALUES (42, 4, 9);
                 CREATE TABLE diagnostic_days(day INTEGER, kind TEXT, count INTEGER);
                 INSERT INTO diagnostic_days VALUES (5, 'error', 11);
                 CREATE TABLE settings(key TEXT PRIMARY KEY, value INTEGER);
                 INSERT INTO settings VALUES ('reserved_enabled', 0);
                 CREATE TABLE events(kind TEXT, minute INTEGER, n INTEGER, PRIMARY KEY(kind, minute)) WITHOUT ROWID;
                 INSERT INTO events VALUES ('deliveries', 180, 2), ('deliveries', 199, 3);",
            )
            .unwrap();
            conn.execute_batch(LEGACY_FEEDBACK).unwrap();
            conn.execute("INSERT INTO events VALUES ('yo-in', ?1, 4)", [minute]).unwrap();
        }
        for _ in 0..2 {
            let db = Db::open(path.to_str().unwrap()).unwrap();
            let conn = db.conn();
            assert_eq!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), 12);
            let rows: Vec<(String, String, i64, i64)> = conn
                .prepare("SELECT metric, key, hour, value FROM stat ORDER BY metric, key, hour")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let row = |metric: &str, key: &str, hour, value| (metric.to_owned(), key.to_owned(), hour, value);
            assert_eq!(
                rows,
                [
                    row("active-24h", "", 2, 7),
                    row("deliveries", "", 3, 17),
                    row("diag", "42", 4, 9),
                    row("diagnostics:error", "", 120, 11),
                    row("yo-in", "", minute / 60, 4),
                ]
            );
            assert_eq!(
                conn.query_row("SELECT count(*), min(minute) FROM stat_minute", [], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })
                .unwrap(),
                (1, minute)
            );
            assert!(!conn.prepare("SELECT 1 FROM sqlite_master WHERE name IN
                ('levels','deliveries_hourly','diagnostic_hours','diagnostic_days','settings','feedback','feedback_by_user')")
                .unwrap().exists([]).unwrap());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn schema_8_keeps_threads_and_reports_under_placeholder_installs() {
        let path = std::env::temp_dir().join(format!("oy-installs-{}.db", std::process::id()));
        let path = path.to_str().unwrap();
        {
            let db = Db::open(path).unwrap();
            let conn = db.conn();
            as_schema_10(&conn);
            conn.execute_batch(
                "DROP TABLE support_messages; DROP TABLE reports;
                CREATE TABLE support_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id BLOB NOT NULL,
                    from_team INTEGER NOT NULL, text TEXT NOT NULL, created_at INTEGER NOT NULL, read_at INTEGER,
                    app_version TEXT NOT NULL DEFAULT '', done_at INTEGER);
                CREATE INDEX support_by_user ON support_messages(user_id, created_at, id);
                INSERT INTO support_messages(user_id,from_team,text,created_at) VALUES
                    (X'01010101010101010101010101010101',0,'hi',1),(X'01010101010101010101010101010101',1,'yo',2),
                    (X'02020202020202020202020202020202',0,'other',3);
                CREATE TABLE reports (reporter_id BLOB NOT NULL, reported_id BLOB NOT NULL, reason INTEGER NOT NULL,
                    created_at INTEGER NOT NULL, PRIMARY KEY (reporter_id, reported_id)) WITHOUT ROWID;
                INSERT INTO reports VALUES (X'01010101010101010101010101010101', X'03', 1, 5);
                PRAGMA user_version=8;",
            )
            .unwrap();
        }
        for _ in 0..2 {
            let db = Db::open(path).unwrap();
            let conn = db.conn();
            assert_eq!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), 12);
            let threads: Vec<(Vec<u8>, i64)> = conn
                .prepare("SELECT install, count(*) FROM support GROUP BY install ORDER BY min(id)")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(threads.iter().map(|t| t.1).collect::<Vec<_>>(), [2, 1], "each thread stays one thread");
            assert!(threads.iter().all(|t| t.0.len() == 16 && t.0 != [1; 16] && t.0 != [2; 16]), "no account left");
            let reporter: Vec<u8> = conn.query_row("SELECT reporter FROM support_report", [], |r| r.get(0)).unwrap();
            assert!(reporter.len() == 16 && reporter != [1; 16]);
            assert!(conn
                .prepare("SELECT 1 FROM sqlite_master WHERE name='support_by_install'")
                .unwrap()
                .exists([])
                .unwrap());
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    #[test]
    fn prekeys_go_once_and_the_last_resort_after() {
        let db = Db::open(":memory:").unwrap();
        let leo = user(register(&db, b"LEO", 1, 1, 0));
        let mut more = prekeys(2);
        more.signed = None;
        more.last_resort = None;
        assert!(matches!(db.add_prekeys(&[1; 16], &more, 3).wait().unwrap(), Write::Done(())));
        assert!(matches!(db.add_prekeys(&[1; 16], &more, 3).wait().unwrap(), Write::Done(())));
        assert_eq!(db.prekeys_left(&[1; 16]).unwrap(), 2);
        let bundle = |db: &Db| db.lookup("yo", KIND_USER, &leo, true, &[]).wait().unwrap().unwrap().bundles.remove(0);
        let first = bundle(&db);
        assert_eq!((first.registration_id, first.signed.id, first.kyber.id), (1, 1, 100));
        assert_eq!(first.one_time.map(|p| p.id), Some(10));
        let second = bundle(&db);
        assert_eq!((second.kyber.id, second.one_time.map(|p| p.id)), (101, Some(11)));
        assert_eq!(db.prekeys_left(&[1; 16]).unwrap(), 0);
        assert!(matches!(db.add_prekeys(&[1; 16], &more, 3).wait().unwrap(), Write::Done(())));
        assert_eq!(db.prekeys_left(&[1; 16]).unwrap(), 0, "handed out once: a repeated upload brings none back");
        let last = bundle(&db);
        assert_eq!((last.kyber.id, last.one_time), (2, None), "the last resort, no one-time key left");
        // Of a device asked not to hand out, nothing; and nothing taken by a lookup without prekeys.
        assert!(db.lookup("yo", KIND_USER, &leo, true, &[[1; 32]]).wait().unwrap().unwrap().bundles.is_empty());
        db.conn().execute("DELETE FROM account_prekey", []).unwrap();
        let found = db.lookup("yo", KIND_USER, &leo, true, &[]).wait().unwrap().unwrap();
        assert_eq!((found.devices.len(), found.bundles.len()), (1, 0), "a device without prekeys: no bundle");
    }

    fn reserve(db: &Db, names: &[&str]) -> usize {
        let names: Vec<Reserved> = names.iter().map(|n| Reserved { spelling: n.to_string(), note: None }).collect();
        db.add_reserved("yo", &names, 0).wait().unwrap()
    }

    /// The spelling a lookup by any spelling of the name answers.
    fn spelling(db: &Db, name: &str) -> Option<String> {
        let skeleton = oyip::net::handle::skeleton(name);
        db.lookup("yo", KIND_USERNAME, skeleton.as_bytes(), false, &[]).wait().unwrap().and_then(|found| found.username)
    }

    #[test]
    fn a_username_keeps_its_spelling_and_is_one_name_in_any() {
        let db = Db::open(":memory:").unwrap();
        let gpt = user(register(&db, b"YoGPT", 1, 1, 0));
        for other in ["yogpt", "YOGPT", "Y0GPT", "yoGpt"] {
            assert!(matches!(register(&db, other.as_bytes(), 2, 2, 0), Write::Refused(Conflict::UsernameTaken)));
            assert_eq!(spelling(&db, other).as_deref(), Some("YoGPT"), "{other}");
            assert!(db.username_taken("yo", oyip::net::handle::skeleton(other).as_bytes()).unwrap());
        }
        assert_eq!(
            db.lookup("yo", KIND_USER, &gpt, false, &[]).wait().unwrap().unwrap().username.as_deref(),
            Some("YoGPT")
        );
        // A new phone registering the name in another spelling keeps the spelling the user has.
        assert_eq!(user(register(&db, b"yogpt", 1, 3, 0)), gpt);
        assert_eq!(spelling(&db, "YoGPT").as_deref(), Some("YoGPT"));
    }

    #[test]
    fn a_reserved_name_cannot_be_claimed() {
        let db = Db::open(":memory:").unwrap();
        reserve(&db, &["Admin", "Support"]);
        assert!(db.username_taken("yo", b"ADMIN").unwrap());
        assert!(matches!(register(&db, b"Admin", 2, 2, 0), Write::Refused(Conflict::UsernameTaken)));
        db.remove_reserved("yo", "Adm1n", None).wait().unwrap();
        assert!(!db.username_taken("yo", b"ADMIN").unwrap());
        assert_eq!(db.reserved_state("yo").unwrap()["names"], serde_json::json!(["Support"]));
    }

    /// Name rules are reserved names of another kind: the names reserved before stay `exact` (the column added with
    /// that default), a rule's key is never a name's skeleton (so a hub from before never takes it for one), and a
    /// rule goes by its kind and pattern.
    #[test]
    fn name_rules_live_beside_the_reserved_names() {
        use crate::names::{Kind, Rule};
        let path = std::env::temp_dir().join(format!("oy-rules-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let db = Db::open(path.to_str().unwrap()).unwrap();
            reserve(&db, &["Admin", "Porn"]);
            // The table as a hub from before rules has it.
            db.conn().execute_batch("ALTER TABLE name_reserved DROP COLUMN kind").unwrap();
        }
        let db = Db::open(path.to_str().unwrap()).unwrap();
        let kinds: Vec<String> = db
            .conn()
            .prepare("SELECT kind FROM name_reserved")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kinds, ["exact", "exact"]);
        let rules: Vec<Rule> =
            ["porn", "=ass", "+scunthorpe"].iter().map(|l| Rule::parse(l, Some("en".into())).unwrap()).collect();
        assert_eq!(db.add_name_rules("yo", &rules, false, 1).wait().unwrap(), 3);
        assert_eq!(db.add_name_rules("yo", &rules, false, 2).wait().unwrap(), 0, "there already");
        // The exact name and the rule of the same word are two rows; neither is a skeleton the other takes.
        assert_eq!(db.reserved_state("yo").unwrap()["names"], serde_json::json!(["Admin", "Porn"]));
        assert_eq!(db.name_rules("yo").unwrap().len(), 3);
        assert!(db.name_rules("other").unwrap().is_empty(), "an app's own");
        assert!(!db.username_taken("yo", oyip::net::handle::skeleton("ass").as_bytes()).unwrap());
        let before = db.name_rules_fingerprint("yo").unwrap();
        db.remove_reserved("yo", "ASS", Some(Kind::Word)).wait().unwrap();
        db.remove_reserved("yo", "porn", None).wait().unwrap();
        assert_ne!(db.name_rules_fingerprint("yo").unwrap(), before);
        let left: Vec<String> = db.name_rules("yo").unwrap().iter().map(Rule::line).collect();
        assert_eq!(left, ["+scunthorpe", "porn"], "the exact name went, the rule stayed");
        assert_eq!(db.reserved_state("yo").unwrap()["names"], serde_json::json!(["Admin"]));
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn events_keep_two_hours_of_minutes_and_every_hour() {
        let db = Db::open(":memory:").unwrap();
        let minute = 60_000u64;
        db.count_events(10 * minute + 5, &[("yo-in", 2), ("media-in", 1)]).unwrap();
        db.count_events(10 * minute + 59_999, &[("yo-in", 3)]).unwrap();
        db.count_events(11 * minute, &[("yo-out", 4)]).unwrap();
        let rows = |db: &Db| -> Vec<(String, i64, i64)> {
            db.conn()
                .prepare("SELECT kind, minute, n FROM stat_minute ORDER BY minute, kind")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let row = |kind: &str, minute, n| (kind.to_owned(), minute, n);
        assert_eq!(rows(&db), [row("media-in", 10, 1), row("yo-in", 10, 5), row("yo-out", 11, 4)]);
        let columns: Vec<String> = db
            .conn()
            .prepare("SELECT name FROM pragma_table_info('stat_minute')")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(columns, ["kind", "minute", "n"], "no identifier of anyone or anything");
        db.count_events(131 * minute, &[]).unwrap();
        assert_eq!(rows(&db), [row("yo-out", 11, 4)]);
        assert_eq!(
            db.conn()
                .query_row("SELECT value FROM stat WHERE metric='yo-in' AND key='' AND hour=0", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            5
        );
    }

    /// When a device or an install was last heard from is kept to the hour (spec 1), never to the millisecond; the
    /// hourly levels' 24-hour windows still count a phone seen 23 hours ago, and one seen 25 hours ago no more.
    #[test]
    fn last_seen_is_kept_to_the_hour_and_the_daily_windows_still_count() {
        let db = Db::open(":memory:").unwrap();
        let hour = HOUR_MS;
        let now = 1000 * DAY + 5 * hour + 1_234_567;
        let seen = |n: u8| db.device(&[n; 16]).unwrap().unwrap().last_seen_at;
        assert!(matches!(register(&db, b"alice", 1, 1, now - 23 * hour), Write::Done(_)));
        assert!(matches!(register(&db, b"bob", 2, 2, now - 25 * hour), Write::Done(_)));
        assert_eq!(seen(1), to_the_hour(now - 23 * hour));
        assert_eq!(seen(1) % hour, 0, "registered: to the hour");
        db.touch(&[2; 16], now - 25 * hour + 59_999, Some(("ios/1", None)), false).unwrap();
        assert_eq!(seen(2), to_the_hour(now - 25 * hour), "touched: to the hour");
        db.touch(&[1; 16], now - 23 * hour + 1, Some(("ios/1", None)), false).unwrap();
        let install = [7u8; 16];
        let payload =
            serde_json::json!({"app": "ios/1", "os": "26", "model": "x", "domain": "d", "code": "1", "place": "p"});
        db.diagnostic("error", &payload, Some(&install), now - 23 * hour).unwrap();
        let at: i64 = db.conn().query_row("SELECT at FROM diag_install", [], |r| r.get(0)).unwrap();
        assert_eq!(at as u64, to_the_hour(now - 23 * hour), "an install's report: to the hour");
        db.sample_levels(now, false).unwrap();
        let level = |kind: &str| -> i64 {
            db.conn()
                .query_row(
                    "SELECT value FROM stat WHERE key = '' AND metric = ?1 AND hour = ?2",
                    params![kind, (now / hour) as i64],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!((level("phones-24h"), level("phones-24h:ios"), level("build:ios/1")), (1, 1, 2), "build: 48 hours");
        assert_eq!((level("active-24h"), level("active-48h")), (1, 2));
        assert_eq!(level("problem-installs-24h"), 1);
    }

    #[test]
    fn waiting_envelopes_are_counted_by_age() {
        let db = Db::open(":memory:").unwrap();
        let hour = 3_600_000u64;
        let now = 1000 * DAY + 30_000;
        for age in [0, hour - 1, hour, 6 * hour - 1, 6 * hour, 24 * hour, 7 * DAY - 1, 7 * DAY, 30 * DAY] {
            db.conn()
                .execute(
                    "INSERT INTO message (device_id, envelope, received_at) VALUES (X'01', X'00', ?1)",
                    [(now - age) as i64],
                )
                .unwrap();
        }
        db.sample_levels(now, false).unwrap();
        let ages: Vec<i64> = QUEUE_AGES
            .iter()
            .map(|kind| {
                db.conn()
                    .query_row("SELECT value FROM stat WHERE key = '' AND metric = ?1", [kind], |r| r.get(0))
                    .unwrap()
            })
            .collect();
        assert_eq!(ages, [2, 2, 1, 2, 2]);
    }

    #[test]
    fn levels_keep_every_hour_for_good() {
        let db = Db::open(":memory:").unwrap();
        let hour = 3_600_000u64;
        let now = 1000 * DAY + 5 * hour + 30_000;
        assert!(matches!(register(&db, b"alice", 1, 1, now - 2 * DAY), Write::Done(_)));
        assert!(matches!(register(&db, b"bob", 2, 2, now - hour), Write::Done(_)));
        let conn = db.conn();
        for (kind, signature, count, done) in [("error", "a", 3, 0), ("error", "b", 4, 1), ("crash", "c", 2, 0)] {
            conn.execute(
                "INSERT INTO diag (kind, signature, count, first_seen, last_seen, app, os, model, payload, done)
                 VALUES (?1, ?2, ?3, 0, 0, '', '', '', '{}', ?4)",
                params![kind, signature, count, done],
            )
            .unwrap();
        }
        conn.execute("INSERT INTO message (device_id, envelope, received_at) VALUES (X'01', X'00', 0)", []).unwrap();
        conn.execute(
            "INSERT INTO message_blob (id, user_id, size, fetches_left, created_at) VALUES (X'01', X'01', 700, 1, 0)",
            [],
        )
        .unwrap();
        drop(conn);
        let rows = |db: &Db| -> Vec<(String, i64, i64)> {
            db.conn()
                .prepare("SELECT metric, hour, value FROM stat WHERE key = '' ORDER BY metric, hour")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let h = (now / hour) as i64;
        let row = |kind: &str, hour, value| (kind.to_owned(), hour, value);
        db.sample_levels(now, false).unwrap();
        assert_eq!(
            rows(&db),
            [
                row("active-24h", h, 1),
                row("active-30d", h, 2),
                row("active-48h", h, 1),
                row("build:unknown", h, 1),
                row("open-crashes", h, 2),
                row("open-errors", h, 3),
                row("phones-24h", h, 0),
                row("phones-24h:android", h, 0),
                row("phones-24h:ios", h, 0),
                row("problem-installs-24h", h, 0),
                row("problem-installs-24h:android", h, 0),
                row("problem-installs-24h:ios", h, 0),
                row("queue-age-1h", h, 0),
                row("queue-age-24h", h, 0),
                row("queue-age-6h", h, 0),
                row("queue-age-7d", h, 0),
                row("queue-age-older", h, 1),
                row("queue-envelopes", h, 1),
                row("queue-media-bytes", h, 700),
            ]
        );
        // The hourly sample keeps the hour's first; a problem marked done replaces the open problems of the hour.
        db.diagnostic_done(1, true, 0).unwrap();
        db.sample_levels(now + 60_000, false).unwrap();
        assert_eq!(rows(&db)[5], row("open-errors", h, 3));
        db.sample_levels(now + 60_000, true).unwrap();
        assert_eq!(rows(&db)[5], row("open-errors", h, 0));
        assert_eq!(rows(&db).len(), 19);
        let columns: Vec<String> = db
            .conn()
            .prepare("SELECT name FROM pragma_table_info('stat')")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(columns, ["metric", "key", "hour", "value"]);
        // A bot (marked, or YoGPT) is no active account: bob marked a bot leaves no one seen within 48 hours.
        db.conn()
            .execute(
                "UPDATE account SET bot = 1 WHERE id IN (SELECT user_id FROM account_device WHERE last_seen_at = ?1)",
                [to_the_hour(now - hour) as i64],
            )
            .unwrap();
        db.conn()
            .execute(
                "UPDATE account_device SET app = 'cli/1' WHERE last_seen_at = ?1",
                [to_the_hour(now - hour) as i64],
            )
            .unwrap();
        db.sample_levels(now + hour, false).unwrap();
        let bots: i64 = db
            .conn()
            .query_row("SELECT value FROM stat WHERE key = '' AND metric = 'active-48h' AND hour = ?1", [h + 1], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(bots, 0);
        // Devices per build seen within 48 hours, the apps' alone: bob on the CLI is no build, an iOS device is.
        let build = |db: &Db, hour: i64| -> Vec<(String, i64)> {
            db.conn()
                .prepare("SELECT metric, value FROM stat WHERE key = '' AND metric LIKE 'build:%' AND hour = ?1 ORDER BY metric")
                .unwrap()
                .query_map([hour], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(build(&db, h + 1), []);
        db.conn()
            .execute("UPDATE account_device SET app = 'ios/202611191626', last_seen_at = ?1", [now as i64])
            .unwrap();
        db.sample_levels(now + 2 * hour, false).unwrap();
        assert_eq!(build(&db, h + 2), [("build:ios/202611191626".to_owned(), 2)]);
        // The error-free share: an install with an error counts, one with only the network's (a timeout) does not.
        let report = |id: i64, install: u8, payload: &str| {
            db.conn()
                .execute(
                    "INSERT INTO diag(id, kind, signature, count, first_seen, last_seen, app, os, model, payload, done) \
                     VALUES (?1, 'error', ?1, 1, ?2, ?2, 'ios/202611191626', '26', 'iPhone', ?3, 0)",
                    params![id, now as i64, payload],
                )
                .unwrap();
            db.conn()
                .execute(
                    "INSERT INTO diag_install(diagnostic_id, install, day, at) VALUES (?1, ?2, ?3, ?4)",
                    params![id, [install], (now / DAY_MS) as i64, now as i64],
                )
                .unwrap();
        };
        report(91, 1, r#"{"domain":"NSURLErrorDomain","code":"-1001"}"#);
        report(92, 2, r#"{"domain":"YoCore.YoError","code":"bad"}"#);
        report(93, 3, r#"{"domain":"SharedAccess","code":"a slow request"}"#);
        // Expected ones neither: marked so by the app, a locked phone, a delivery refused for its key.
        report(94, 4, r#"{"domain":"Anything","code":"1","severity":"expected"}"#);
        report(95, 5, r#"{"domain":"Keychain","code":"-25308"}"#);
        report(96, 6, r#"{"domain":"HTTP","code":"403","place":"Hub.swift:273 POST v1/inbox"}"#);
        db.sample_levels(now + 3 * hour, false).unwrap();
        let level = |kind: &str| -> i64 {
            db.conn()
                .query_row(
                    "SELECT value FROM stat WHERE key = '' AND metric = ?1 AND hour = ?2",
                    params![kind, h + 3],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            (level("phones-24h:ios"), level("problem-installs-24h"), level("problem-installs-24h:ios")),
            (2, 1, 1)
        );
        // A `403` elsewhere is a problem, as is every crash.
        report(97, 7, r#"{"domain":"HTTP","code":"403","place":"Hub.swift:273 GET v1/vault"}"#);
        report(98, 8, r#"{"exception":"SIGSEGV"}"#);
        db.conn().execute("UPDATE diag SET kind = 'crash' WHERE id = 98", []).unwrap();
        db.sample_levels(now + 4 * hour, false).unwrap();
        let later: i64 = db
            .conn()
            .query_row(
                "SELECT value FROM stat WHERE key = '' AND metric = 'problem-installs-24h' AND hour = ?1",
                [h + 4],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(later, 3);
        assert_eq!((level("phones-24h:android"), level("problem-installs-24h:android")), (0, 0));
        let hourly = rows(&db);
        db.prune(now + 1000 * DAY, &[("yo", DAY)]).unwrap();
        assert_eq!(rows(&db), hourly);
    }

    #[test]
    fn installs_are_counted_by_source() {
        let db = Db::open(":memory:").unwrap();
        let hour = HOUR_MS;
        let now = 1000 * DAY + 5 * hour + 30_000;
        // Name, device number, last seen, and the build and version the device named.
        type Case<'a> = (&'a [u8], u8, u64, Option<(&'a str, Option<&'a str>)>);
        let cases: &[Case] = &[
            (b"alice", 1, now - hour, Some(("ios/202612061200", Some("1.0.3")))),
            (b"bob", 2, now - hour, Some(("android/202612061200", Some("1.0.3+play")))),
            (b"carol", 3, now - hour, Some(("android/202612061201", Some("1.0.3+fdroid")))),
            (b"dave", 4, now - hour, Some(("android/202612061202", Some("1.0.0-RC36+github")))),
            (b"erin", 5, now - hour, Some(("android/202612061203", Some("1.0.2")))),
            (b"frank", 6, now - hour, Some(("android/4", None))),
            (b"grace", 7, now - hour, Some(("android/202612061204", Some("1.0.3+other")))),
            (b"heidi", 8, now - hour, Some(("cli/202612061200", None))),
            (b"ivan", 9, now - hour, Some(("yogpt/202612061200", None))),
            (b"judy", 10, now - 49 * hour, Some(("android/202612061205", Some("1.0.3+play")))),
            (b"karl", 11, now - hour, None),
            (b"liam", 12, now - hour, Some(("watchos/202612061200", Some("1.0.3")))),
            (b"mona", 13, now - hour, Some(("wearos/202612061200", Some("1.0.3+play")))),
        ];
        for &(name, n, at, app) in cases {
            assert!(matches!(register(&db, name, n, n, at), Write::Done(_)));
            if app.is_some() {
                db.touch(&[n; 16], at, app, false).unwrap();
            }
        }
        db.sample_levels(now, false).unwrap();
        let got: Vec<(String, i64)> = db
            .conn()
            .prepare(
                "SELECT metric, value FROM stat WHERE key = '' AND metric LIKE 'source:%' AND hour = ?1 \
                 ORDER BY metric",
            )
            .unwrap()
            .query_map([(now / hour) as i64], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            got,
            [
                ("source:android".to_owned(), 3),
                ("source:cli".to_owned(), 1),
                ("source:fdroid".to_owned(), 1),
                ("source:github".to_owned(), 1),
                ("source:ios".to_owned(), 1),
                ("source:play".to_owned(), 1),
                ("source:watchos".to_owned(), 1),
                ("source:wearos".to_owned(), 1),
            ]
        );
    }

    /// A watch (`watchos/…`, `wearos/…`) is a person's device as a phone is: counted in the devices of 24 hours
    /// and per build; a bot or the CLI is not.
    #[test]
    fn watches_count_as_devices_in_the_levels() {
        let db = Db::open(":memory:").unwrap();
        let hour = HOUR_MS;
        let now = 1000 * DAY + 5 * hour + 30_000;
        let apps: [(&[u8], u8, &str); 4] = [
            (b"anna", 1, "ios/202612061200"),
            (b"ben", 2, "watchos/202612061200"),
            (b"cleo", 3, "wearos/202612061201"),
            (b"dan", 4, "cli/7"),
        ];
        for (name, n, app) in apps {
            assert!(matches!(register(&db, name, n, n, now - hour), Write::Done(_)));
            db.touch(&[n; 16], now - hour, Some((app, None)), false).unwrap();
        }
        db.sample_levels(now, false).unwrap();
        let level = |kind: &str| -> Option<i64> {
            db.conn()
                .query_row(
                    "SELECT value FROM stat WHERE key = '' AND metric = ?1 AND hour = ?2",
                    params![kind, (now / hour) as i64],
                    |r| r.get(0),
                )
                .ok()
        };
        assert_eq!(level("phones-24h"), Some(3), "the phone and both watches, not the CLI");
        assert_eq!((level("phones-24h:ios"), level("phones-24h:android")), (Some(1), Some(0)));
        assert_eq!((level("build:watchos/202612061200"), level("build:wearos/202612061201")), (Some(1), Some(1)));
        assert_eq!(level("build:cli/7"), None);
    }

    #[test]
    fn groups_made_before_created_at_keep_null() {
        let path = std::env::temp_dir().join(format!("yo-groups-created-{}.sqlite", std::process::id()));
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        {
            let db = Db::open(path).unwrap();
            as_schema_10(&db.conn());
            db.conn().execute_batch("ALTER TABLE zk_groups DROP COLUMN created_at").unwrap();
            db.conn()
                .execute(
                    "INSERT INTO zk_groups (id, params, revision, state, updated_at) VALUES (X'01', X'', 1, X'', 5)",
                    [],
                )
                .unwrap();
        }
        let db = Db::open(path).unwrap();
        assert!(db.create_group("yo", &[2], &[], &[], 7).wait().unwrap());
        let made: Vec<Option<i64>> = db
            .conn()
            .prepare("SELECT created_at FROM grp ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(made, [None, Some(7)]);
        drop(db);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn reserved_notes_are_set_replaced_and_cleared_without_touching_spelling() {
        let db = Db::open(":memory:").unwrap();
        let noted = |name: &str, note: Option<&str>| Reserved { spelling: name.into(), note: note.map(str::to_owned) };
        reserve(&db, &["Admin"]);
        assert_eq!(
            db.set_reserved_notes("yo", &[noted("ADM1N", Some("role")), noted("Open", Some("app"))], 0).wait().unwrap(),
            1
        );
        assert_eq!(db.reserved_state("yo").unwrap()["notes"], serde_json::json!({"Admin": "role", "Open": "app"}));
        assert_eq!(
            db.add_reserved("yo", &[noted("admin", Some("ignored"))], 0).wait().unwrap(),
            0,
            "plain adds keep notes"
        );
        db.set_reserved_notes("yo", &[noted("open", None)], 0).wait().unwrap();
        assert_eq!(db.reserved_state("yo").unwrap()["names"], serde_json::json!(["Admin", "Open"]));
        assert_eq!(db.reserved_state("yo").unwrap()["notes"], serde_json::json!({"Admin": "role"}));
        assert!(db.username_taken("yo", oyip::net::handle::skeleton("open").as_bytes()).unwrap());
    }

    #[test]
    fn reserved_names_are_taken_in_any_spelling_but_stay_their_holders() {
        let db = Db::open(":memory:").unwrap();
        let mod_user = user(register(&db, b"Moderator", 1, 1, 0));
        assert_eq!(reserve(&db, &["Admin", "Moderator", "Support"]), 3);
        assert_eq!(reserve(&db, &["ADMIN", "Admin", "Help"]), 1, "seeding again adds only what is new");
        let count: i64 = db.conn().query_row("SELECT count(*) FROM name_reserved", [], |row| row.get(0)).unwrap();
        assert_eq!(count, 4);
        for name in ["admin", "ADMIN", "Adm1n", "ÄDMIN", "help"] {
            assert!(
                matches!(register(&db, name.as_bytes(), 2, 2, 0), Write::Refused(Conflict::UsernameTaken)),
                "{name}"
            );
            assert!(db.username_taken("yo", oyip::net::handle::skeleton(name).as_bytes()).unwrap(), "{name}");
        }
        // Who had the name before it was reserved keeps it: found, registered again on a new phone.
        assert_eq!(spelling(&db, "moderator").as_deref(), Some("Moderator"));
        assert_eq!(user(register(&db, b"Moderator", 1, 4, 0)), mod_user);
    }

    /// A database of schema 1 (the hubs of MLS chats, also one from before spellings and the backups' auth keys):
    /// opened, its accounts stay (the user, its name shown as its skeleton, its device without prekeys), its MLS tables,
    /// the envelopes waiting and the backups of then go, the account key is its Curve25519 form (schema 3), and the
    /// user's own key registers it again.
    #[test]
    fn a_database_of_schema_1_keeps_its_accounts() {
        let path = std::env::temp_dir().join(format!("oy-schema-1-{}.sqlite", std::process::id()));
        let path = path.to_str().unwrap().to_owned();
        let _ = std::fs::remove_file(&path);
        let point = curve25519_dalek::constants::ED25519_BASEPOINT_POINT * curve25519_dalek::Scalar::from(7u64);
        let (ed, curve) = (point.compress(), point.to_montgomery().to_bytes());
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA user_version = 1").unwrap();
            let schema = SCHEMA_10
                .replace("    spelling TEXT,\n", "")
                .replace("    app TEXT,\n    registration_id INTEGER NOT NULL DEFAULT 0\n", "    app TEXT\n");
            conn.execute_batch(&schema).unwrap();
            conn.execute_batch(
                "DROP TABLE prekeys;
                 CREATE TABLE key_packages (id INTEGER PRIMARY KEY, device_id BLOB, data BLOB, last_resort INTEGER);
                 CREATE TABLE groups (id BLOB PRIMARY KEY, epoch INTEGER, token_hash BLOB, updated_at INTEGER);
                 CREATE TABLE commits (group_id BLOB, epoch INTEGER, envelope BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO users (id, account_key, created_at) VALUES (?1, ?2, 0)",
                params![[1u8; 16], ed.to_bytes()],
            )
            .unwrap();
            conn.execute("INSERT INTO account_keys (key, user_id) VALUES (?1, ?2)", params![ed.to_bytes(), [1u8; 16]])
                .unwrap();
            conn.execute(
                "INSERT INTO handles (kind, value, user_id) VALUES (?1, ?2, ?3)",
                params![KIND_USERNAME, b"CHRISTOPHER".to_vec(), [1u8; 16]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO devices (id, user_id, device_key, auth_key, push_platform, push_token, created_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, 0, x'', 0, 0)",
                params![[1u8; 16], [1u8; 16], [1u8; 32], [1u8; 32]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO backups (user_id, locator, record, updated_at) VALUES (?1, NULL, x'01', 0)",
                [[1u8; 16]],
            )
            .unwrap();
            conn.execute("INSERT INTO messages (device_id, envelope, received_at) VALUES (?1, x'02', 0)", [[1u8; 16]])
                .unwrap();
            conn.execute("INSERT INTO key_packages (device_id, data, last_resort) VALUES (?1, x'03', 1)", [[1u8; 16]])
                .unwrap();
        }
        let db = Db::open(&path).unwrap();
        assert!(db.backup(&[1; 16]).unwrap().is_none(), "the words' backups are gone");
        assert_eq!(db.account_key(&[1; 16]).unwrap(), Some(curve), "its Curve25519 form");
        assert_eq!(spelling(&db, "Christopher").as_deref(), Some("CHRISTOPHER"));
        let found = db.lookup("yo", KIND_USER, &[1; 16], true, &[]).wait().unwrap().unwrap();
        assert_eq!(found.devices, vec![api::Device { key: [1; 32], id: 1 }], "the device, number 1");
        assert!(found.bundles.is_empty(), "without prekeys");
        assert!(db.fetch(&[1; 16], 10).wait().unwrap().is_empty(), "the envelopes of then are gone");
        let tables: i64 = db
            .conn()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name IN ('key_packages', 'groups', 'commits')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
        assert!(matches!(register(&db, b"christopher", 2, 2, 0), Write::Refused(Conflict::UsernameTaken)));
        drop(db);
        // Opened again: schema 3 now. The user's own key registers it again (an app updated, a new phone).
        let db = Db::open(&path).unwrap();
        let skeleton = oyip::net::handle::skeleton("Christopher");
        let again = db
            .register("yo", skeleton.as_bytes(), "Christopher", &[9; 16], &curve, &device(9), &prekeys(0), 100, None, 0)
            .wait();
        assert_eq!(user(again.unwrap()), [1; 16]);
        assert_eq!(db.lookup("yo", KIND_USER, &[1; 16], true, &[]).wait().unwrap().unwrap().bundles.len(), 1);
        assert_eq!(db.audit().unwrap(), []);
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    fn user(written: Write<(UserId, Option<String>, u8)>) -> UserId {
        match written {
            Write::Done((user, _, _)) => user,
            Write::Refused(conflict) => panic!("{conflict:?}"),
        }
    }

    /// The same envelope for each of the devices `numbers`.
    fn copies(numbers: impl IntoIterator<Item = u8>, envelope: &[u8]) -> Vec<(u8, &[u8])> {
        numbers.into_iter().map(|n| (n, envelope)).collect()
    }

    #[test]
    fn add_devices_adds_up_to_sixteen_and_never_retires_one_by_itself() {
        let mut db = Db::open(":memory:").unwrap();
        db.add_devices = true;
        let add = |n, now| {
            db.register("yo", b"test", "Test", &[1; 16], &[2; 32], &device(n), &prekeys(0), 100, None, now)
                .wait()
                .unwrap()
        };
        for n in 1..=16 {
            assert!(matches!(add(n, 0), Write::Done((_, _, slot)) if slot == n));
        }
        let keys = (1..=16).map(|n| device(n).device_key).collect::<Vec<_>>();
        let devices_hash = oyip::net::devices::hash(&[2; 32], &keys);
        db.deliver(
            &[Incoming {
                user: [1; 16],
                devices_hash,
                from: None,
                copies: copies(1..=16, b"queued"),
                shown: None,
                shared: None,
            }],
            0,
            100,
        )
        .wait()
        .unwrap();
        // The 17th: refused, nothing retired, every device keeps its mail.
        assert!(matches!(add(17, 7_200_000), Write::Refused(Conflict::DeviceLimit)));
        assert!(matches!(add(2, 7_200_001), Write::Refused(Conflict::DeviceTaken)));
        let found = db.lookup("yo", KIND_USER, &[1; 16], true, &[]).wait().unwrap().unwrap();
        assert_eq!(found.devices.len(), 16);
        assert_eq!(found.bundles.len(), 16);
        for n in 1..=16 {
            assert!(!db.is_gone(&device(n).device_id).unwrap());
            assert_eq!(db.fetch(&device(n).device_id, 10).wait().unwrap().len(), 1);
        }
        assert!(db.device(&device(17).device_id).unwrap().is_none());
        assert_eq!(db.devices_of_user(&[1; 16]).unwrap().len(), 16);

        // The owner's choice: the 17th in place of number 5, which is gone (410) with its mail.
        let replacing = db
            .register("yo", b"test", "Test", &[1; 16], &[2; 32], &device(17), &prekeys(0), 100, Some(5), 7_200_002)
            .wait()
            .unwrap();
        assert!(matches!(replacing, Write::Done((_, _, 17))), "5 rests");
        assert!(db.is_gone(&device(5).device_id).unwrap());
        assert!(db.fetch(&device(5).device_id, 10).wait().unwrap().is_empty());
        assert_eq!(db.devices_of_user(&[1; 16]).unwrap().len(), 16);

        db.add_devices = false;
        let replaced = db
            .register("yo", b"test", "Test", &[1; 16], &[2; 32], &device(18), &prekeys(0), 100, None, 8_000_000)
            .wait()
            .unwrap();
        assert!(matches!(replaced, Write::Done((_, _, 18))));
        assert_eq!(db.lookup("yo", KIND_USER, &[1; 16], false, &[]).wait().unwrap().unwrap().devices.len(), 1);
    }

    /// A device that never fetches fills its inbox; the account's others still get every Yo, and only when none has
    /// room is the delivery `Full` (`507`): nothing stored is never "stored".
    #[test]
    fn a_full_device_gets_no_copy_and_holds_up_no_other() {
        let mut db = Db::open(":memory:").unwrap();
        db.add_devices = true;
        for n in 1..=3 {
            db.register("yo", b"test", "Test", &[1; 16], &[2; 32], &device(n), &prekeys(0), 100, None, 0)
                .wait()
                .unwrap();
        }
        let keys = (1..=3).map(|n| device(n).device_key).collect::<Vec<_>>();
        let devices_hash = oyip::net::devices::hash(&[2; 32], &keys);
        let deliver = || {
            let item = Incoming {
                user: [1; 16],
                devices_hash,
                from: None,
                copies: copies(1..=3, b"yo"),
                shown: None,
                shared: None,
            };
            db.deliver(&[item], 0, 2).wait().unwrap().remove(0)
        };
        let stored = |outcome: Delivered| match outcome {
            Delivered::Stored(woken) => woken.iter().map(|w| w.device_id).collect::<Vec<_>>(),
            _ => panic!("not stored"),
        };
        let alive = device(1).device_id;
        for _ in 0..2 {
            assert_eq!(stored(deliver()).len(), 3);
        }
        // Devices 2 and 3 never fetch: full. Device 1 fetches, and goes on getting each one.
        for _ in 0..3 {
            let ids: Vec<u64> = db.fetch(&alive, 10).wait().unwrap().iter().map(|(id, _, _)| *id).collect();
            assert!(!ids.is_empty());
            db.ack(&alive, &ids).wait().unwrap();
            assert_eq!(stored(deliver()), [alive], "only the device with room, and it");
        }
        for n in 2..=3 {
            assert_eq!(db.fetch(&device(n).device_id, 10).wait().unwrap().len(), 2, "no more than its room");
        }
        // A copy for a full device alone is `Full`, whoever else has room.
        let to_two =
            Incoming { user: [1; 16], devices_hash, from: None, copies: vec![(2, b"yo")], shown: None, shared: None };
        assert!(matches!(db.deliver(&[to_two], 0, 2).wait().unwrap()[0], Delivered::Full));
        // Device 1 stops fetching too: of two sent together one has room, the other none, and the sender hears it.
        let item = || Incoming {
            user: [1; 16],
            devices_hash,
            from: None,
            copies: copies(1..=3, b"yo"),
            shown: None,
            shared: None,
        };
        let both = db.deliver(&[item(), item()], 0, 2).wait().unwrap();
        assert!(matches!(&both[..], [Delivered::Stored(woken), Delivered::Full] if woken.len() == 1));
        assert!(matches!(deliver(), Delivered::Full));
    }

    #[test]
    fn one_failed_delivery_does_not_undo_other_items() {
        let db = Db::open(":memory:").unwrap();
        db.register("yo", b"test", "Test", &[1; 16], &[2; 32], &device(1), &prekeys(0), 100, None, 0).wait().unwrap();
        db.conn()
            .execute_batch(
                "CREATE TRIGGER refuse_envelope BEFORE INSERT ON message
            WHEN NEW.envelope=x'02' BEGIN SELECT RAISE(ABORT,'failed envelope'); END;",
            )
            .unwrap();
        let hash = oyip::net::devices::hash(&[2; 32], &[device(1).device_key]);
        let batch = [[1], [2], [3]];
        let items = batch
            .iter()
            .map(|envelope| Incoming {
                user: [1; 16],
                devices_hash: hash,
                from: None,
                copies: vec![(1, envelope)],
                shown: None,
                shared: None,
            })
            .collect::<Vec<_>>();
        let outcomes = db.deliver(&items, 0, 100).wait().unwrap();
        assert!(matches!(&outcomes[..], [Delivered::Stored(_), Delivered::Failed(_), Delivered::Stored(_)]));
        let rows = db.fetch_local(&device(1).device_id, 100).unwrap();
        assert_eq!(rows.into_iter().map(|(_, e, _)| e).collect::<Vec<_>>(), [[1], [3]]);
    }

    /// Each device stores only its own envelope (spec 3.2, Signal's per-device messages); to its own user the
    /// sending device is left out of the check and gets nothing; numbers that are not the roster's store nothing.
    #[test]
    fn each_device_gets_its_own_copy_and_the_sender_none_of_its_own() {
        let mut db = Db::open(":memory:").unwrap();
        db.add_devices = true;
        for n in 1..=3 {
            db.register("yo", b"test", "Test", &[1; 16], &[2; 32], &device(n), &prekeys(0), 100, None, 0)
                .wait()
                .unwrap();
        }
        let keys = |ns: &[u8]| ns.iter().map(|n| device(*n).device_key).collect::<Vec<_>>();
        let hash = |ns: &[u8]| oyip::net::devices::hash(&[2; 32], &keys(ns));
        let each = |ns: &[u8]| ns.iter().map(|n| (*n, &b"for each"[..*n as usize])).collect::<Vec<_>>();
        let deliver = |hash, from, copies| {
            db.deliver(
                &[Incoming { user: [1; 16], devices_hash: hash, from, copies, shown: None, shared: None }],
                0,
                100,
            )
            .wait()
            .unwrap()
            .remove(0)
        };
        assert!(matches!(deliver(hash(&[1, 2, 3]), None, each(&[1, 2, 3])), Delivered::Stored(d) if d.len() == 3));
        for n in 1..=3u8 {
            assert_eq!(db.fetch(&device(n).device_id, 10).wait().unwrap()[0].1, &b"for each"[..n as usize]);
        }
        // Device 2 to its others: checked and stored without it.
        let from = Some(device(2).device_id);
        assert!(matches!(deliver(hash(&[1, 2, 3]), from, each(&[1, 3])), Delivered::Mismatch(_)));
        assert!(matches!(deliver(hash(&[1, 3]), from, each(&[1, 2, 3])), Delivered::Mismatch(_)));
        assert!(matches!(deliver(hash(&[1, 3]), from, each(&[1, 3])), Delivered::Stored(d) if d.len() == 2));
        assert_eq!(db.fetch(&device(2).device_id, 10).wait().unwrap().len(), 1);
        assert_eq!(db.fetch(&device(3).device_id, 10).wait().unwrap().len(), 2);
        // Some devices only (an answer to one device's decryption error): the roster known, stored for those.
        assert!(matches!(deliver(hash(&[1, 2, 3]), None, each(&[2])), Delivered::Stored(d) if d.len() == 1));
        assert_eq!(db.fetch(&device(2).device_id, 10).wait().unwrap().len(), 2);
        assert!(matches!(deliver(hash(&[1, 2, 3]), None, each(&[4])), Delivered::Mismatch(_)));
        assert!(matches!(deliver(hash(&[1, 2]), None, each(&[1, 2])), Delivered::Mismatch(_)));
    }

    /// A registration has no time or nonce (spec 4.2): an old one played back (a TLS proxy's log, years later) must
    /// never register its long-replaced device again and so retire the current one. `gone` is kept for good.
    #[test]
    fn an_old_registration_played_back_years_later_is_still_refused() {
        let db = Db::open(":memory:").unwrap();
        let leo = user(register(&db, b"LEO", 1, 1, 0));
        assert_eq!(user(register(&db, b"LEO", 1, 3, 10)), leo, "a new phone: device 1 replaced");
        assert!(matches!(register(&db, b"LEO", 1, 1, 20), Write::Refused(Conflict::DeviceTaken)));
        let years = 5 * 365 * DAY_MS;
        for now in [365 * DAY_MS + DAY_MS + 10, years] {
            db.prune(now, &[("yo", 30 * DAY_MS)]).unwrap();
            assert!(matches!(register(&db, b"LEO", 1, 1, now + 1), Write::Refused(Conflict::DeviceTaken)));
            assert_eq!(db.device(&[3; 16]).unwrap().unwrap().user_id, leo, "the current device stays");
            assert!(db.is_gone(&[1; 16]).unwrap(), "the old one still answers 410");
        }
        // A deleted account's devices too: its old registration cannot come back as a new account.
        assert!(db.delete_account(&[3; 16], years).wait().is_ok());
        db.prune(years + 2 * 365 * DAY_MS, &[("yo", 30 * DAY_MS)]).unwrap();
        for n in [1, 3] {
            assert!(matches!(
                register(&db, b"LEO", 1, n, years + 2 * 365 * DAY_MS),
                Write::Refused(Conflict::DeviceTaken)
            ));
        }
    }

    #[test]
    fn a_username_is_its_users_again_only_with_the_current_key() {
        let db = Db::open(":memory:").unwrap();
        let first = user(register(&db, b"LEO", 1, 1, 0));
        assert!(matches!(register(&db, b"LEO", 2, 2, 0), Write::Refused(Conflict::UsernameTaken)));
        // A new phone with the account key from the backup: the same user, the old device gone.
        assert_eq!(user(register(&db, b"LEO", 1, 3, 0)), first);
        assert!(db.device(&[1; 16]).unwrap().is_none());
        assert!(db.is_gone(&[1; 16]).unwrap());
        assert_eq!(db.device(&[3; 16]).unwrap().unwrap().user_id, first);
        // The key cannot take a free name as another user: it registers its own user, with the name it has.
        assert!(
            matches!(register(&db, b"MIA", 1, 4, 0), Write::Done((user, Some(name), _)) if user == first && name == "LEO")
        );
        assert!(db.username_taken("yo", b"LEO").unwrap() && !db.username_taken("yo", b"MIA").unwrap());
    }

    /// U1: a name kept under the skeleton of before (with U+200D or tags in it) gets today's at the next start and is
    /// found again; one whose new skeleton another name has keeps its old one.
    #[test]
    fn names_get_todays_skeleton_at_start() {
        let db = Db::open(":memory:").unwrap();
        let (joined, apart) = ("Leo\u{1F468}\u{200D}\u{1F469}", "LEO\u{1F468}\u{1F469}");
        let old_skeleton = |name: &str| name.to_uppercase().into_bytes();
        let leo = user(register(&db, b"MIA", 1, 1, 0));
        let taken = user(register(&db, b"TOM", 2, 2, 0));
        db.conn()
            .execute(
                "UPDATE account_name SET value = ?1, spelling = ?2 WHERE user_id = ?3",
                params![old_skeleton(joined), joined, leo],
            )
            .unwrap();
        db.conn()
            .execute(
                "UPDATE account_name SET value = ?1, spelling = ?2 WHERE user_id = ?3",
                params![oyip::net::handle::skeleton(apart).into_bytes(), apart, taken],
            )
            .unwrap();
        let other = user(register(&db, b"ZOE", 3, 3, 0));
        let second = "Zoe\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        db.conn()
            .execute(
                "UPDATE account_name SET value = ?1, spelling = ?2 WHERE user_id = ?3",
                params![old_skeleton(second), second, other],
            )
            .unwrap();
        schema::upgrade(&mut db.conn()).unwrap();
        let owner = |name: &str| db.username_owner("yo", oyip::net::handle::skeleton(name).as_bytes()).unwrap();
        assert_eq!(owner(second), Some(other), "today's skeleton: found");
        assert_eq!(owner(apart), Some(taken), "the name that had it keeps it");
        assert_eq!(owner(joined), Some(taken), "one skeleton, one name");
        let kept: Vec<u8> =
            db.conn().query_row("SELECT value FROM account_name WHERE user_id = ?1", [leo], |r| r.get(0)).unwrap();
        assert_eq!(kept, old_skeleton(joined), "the later one keeps its old skeleton");
        schema::upgrade(&mut db.conn()).unwrap();
    }

    /// A backup knows the name the account had when it was made. Renamed since, its name taken by someone else or
    /// free again: the account key brings back the same user, with the name it has now (spec 4.2, 2.4).
    #[test]
    fn a_restore_finds_its_user_by_the_account_key_whatever_name_it_had() {
        let db = Db::open(":memory:").unwrap();
        let leo = user(register(&db, b"Leon", 1, 1, 0));
        // The old name free: the restore does not take it back.
        assert!(
            matches!(register(&db, b"LEO", 1, 2, 0), Write::Done((user, Some(name), _)) if user == leo && name == "Leon")
        );
        assert!(!db.username_taken("yo", b"LEO").unwrap());
        // The old name someone else's now: still Leon.
        let mia = user(register(&db, b"LEO", 3, 3, 0));
        assert_ne!(mia, leo);
        assert!(
            matches!(register(&db, b"LEO", 1, 4, 0), Write::Done((user, Some(name), _)) if user == leo && name == "Leon")
        );
        assert_eq!(db.device(&[3; 16]).unwrap().unwrap().user_id, mia, "the stranger keeps the name and the device");
        assert!(db.is_gone(&[2; 16]).unwrap());
        // No name at all: the same user, without one.
        db.conn().execute("DELETE FROM account_name WHERE user_id = ?1", [leo]).unwrap();
        assert!(matches!(register(&db, b"LEON", 1, 5, 0), Write::Done((user, None, _)) if user == leo));
    }

    #[test]
    fn a_first_backup_replaces_no_other() {
        let db = Db::open(":memory:").unwrap();
        let ana = user(register(&db, b"ANA", 1, 1, 0));
        user(register(&db, b"BEN", 2, 2, 0));
        let auth = BackupAuth::default();
        let first = |device: &[u8; 16], locator: &[u8; 16], record: &[u8]| {
            db.put_first_backup(device, Some(locator), record, &auth, 0).wait().unwrap()
        };
        let there = |w: Write<()>| matches!(w, Write::Refused(Conflict::BackupThere));
        assert!(!db.has_backup(&ana).unwrap());
        assert!(matches!(first(&[1; 16], &[9; 16], b"one"), Write::Done(())));
        assert!(db.has_backup(&ana).unwrap());
        // A passkey added under the same key, then the first write sent again (its answer was lost): done, and the row as
        // it was, its passkey too.
        let passkey = BackupAuth { passkey: Some([5; 32]), code: Some([6; 32]) };
        db.put_backup(&[1; 16], Some(&[9; 16]), b"with a passkey", &passkey, 0).wait().unwrap();
        assert!(matches!(first(&[1; 16], &[9; 16], b"one"), Write::Done(())));
        let kept = || db.backup(&[9; 16]).unwrap().map(|(record, auth)| (record, auth.passkey));
        assert_eq!(kept(), Some((b"with a passkey".to_vec(), Some([5; 32]))));
        // Another key: refused, the one before still opens.
        assert!(there(first(&[1; 16], &[8; 16], b"two")));
        assert_eq!(kept(), Some((b"with a passkey".to_vec(), Some([5; 32]))));
        // One without a locator is another one too.
        db.put_backup(&[1; 16], None, b"three", &auth, 0).wait().unwrap();
        assert!(there(first(&[1; 16], &[8; 16], b"four")));
        // Another account's locator, and a device that is gone.
        db.put_backup(&[1; 16], Some(&[9; 16]), b"five", &auth, 0).wait().unwrap();
        assert!(there(first(&[2; 16], &[9; 16], b"six")));
        assert!(matches!(first(&[7; 16], &[7; 16], b"seven"), Write::Refused(Conflict::DeviceGone)));
    }

    #[test]
    fn backups_are_found_by_user_id_or_current_locator() {
        let db = Db::open(":memory:").unwrap();
        // The test's users get the ids of their first devices: ANA [1; 16], device [1; 16]; BEN [2; 16], device [2; 16].
        let (ana, ben) = (&[1; 16], &[2; 16]);
        let a = user(register(&db, b"ANA", 1, 1, 0));
        user(register(&db, b"BEN", 2, 2, 0));
        let found = |id: &[u8]| db.backup(id).unwrap();
        let refused = |w: Write<()>, want: Conflict| matches!(w, Write::Refused(c) if c == want);
        assert!(found(&a).is_none());
        assert!(matches!(
            db.put_backup(ana, Some(&[9; 16]), b"one", &BackupAuth::default(), 0).wait().unwrap(),
            Write::Done(())
        ));
        assert_eq!(found(&a).map(|f| f.0).as_deref(), Some(&b"one"[..]));
        assert_eq!(found(&[9; 16]).map(|f| f.0).as_deref(), Some(&b"one"[..]));
        // Another user cannot take the locator.
        assert!(refused(
            db.put_backup(ben, Some(&[9; 16]), b"two", &BackupAuth::default(), 0).wait().unwrap(),
            Conflict::LocatorTaken
        ));
        // A new record with a new locator: the old one finds nothing.
        db.put_backup(ana, Some(&[8; 16]), b"three", &BackupAuth::default(), 0).wait().unwrap();
        assert!(found(&[9; 16]).is_none());
        assert_eq!(found(&[8; 16]).map(|f| f.0).as_deref(), Some(&b"three"[..]));
        // No locator may be a user's id.
        assert!(refused(
            db.put_backup(ben, Some(&a), b"four", &BackupAuth::default(), 0).wait().unwrap(),
            Conflict::LocatorTaken
        ));
        // Without a locator: by the user id only. With its auth keys.
        let auth = BackupAuth { passkey: None, code: Some([5; 32]) };
        db.put_backup(ana, None, b"five", &auth, 0).wait().unwrap();
        assert!(found(&[8; 16]).is_none());
        assert_eq!(found(&a), Some((b"five".to_vec(), auth)));
    }

    #[test]
    fn a_user_id_never_finds_another_users_record_by_locator() {
        let db = Db::open(":memory:").unwrap();
        user(register(&db, b"BEN", 2, 2, 0));
        // BEN's locator is [7; 16]; then a user comes to have that id. Asked by its id, the hub has no record for it.
        db.put_backup(&[2; 16], Some(&[7; 16]), b"ben", &BackupAuth::default(), 0).wait().unwrap();
        assert_eq!(user(register(&db, b"SEVEN", 7, 7, 0)), [7; 16]);
        assert!(db.backup(&[7; 16]).unwrap().is_none());
    }

    #[test]
    fn a_replaced_device_cannot_store_a_backup() {
        let db = Db::open(":memory:").unwrap();
        let first = user(register(&db, b"LEO", 1, 1, 0));
        // A new phone restores the account and stores its record; the old phone's late request must not replace it.
        user(register(&db, b"LEO", 1, 3, 0));
        db.put_backup(&[3; 16], None, b"new", &BackupAuth::default(), 0).wait().unwrap();
        assert!(matches!(
            db.put_backup(&[1; 16], None, b"old", &BackupAuth::default(), 0).wait().unwrap(),
            Write::Refused(Conflict::DeviceGone)
        ));
        assert_eq!(db.backup(&first).unwrap().map(|f| f.0).as_deref(), Some(&b"new"[..]));
    }

    /// A phone signed out of one account and into another (or the same app's token set again) keeps one device woken
    /// by its token: the device left behind is not pushed to with it any more. Another platform's same bytes, and an
    /// empty token, are left alone.
    #[test]
    fn a_push_token_wakes_one_device() {
        let db = Db::open(":memory:").unwrap();
        let token = |n: u8| -> (u8, Vec<u8>) {
            db.conn()
                .query_row("SELECT push_platform, push_token FROM account_device WHERE id = ?1", [[n; 16]], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap()
        };
        user(register(&db, b"ANA", 1, 1, 0));
        user(register(&db, b"BEN", 2, 2, 0));
        user(register(&db, b"CAT", 3, 3, 0));
        assert!(matches!(db.set_push(&[1; 16], 1, b"phone").wait().unwrap(), Write::Done(())));
        assert!(matches!(db.set_push(&[3; 16], 2, b"phone").wait().unwrap(), Write::Done(())));
        // Ben on the same phone: Ana's device no longer holds its token; Cat's (another platform) keeps hers.
        assert!(matches!(db.set_push(&[2; 16], 1, b"phone").wait().unwrap(), Write::Done(())));
        assert_eq!(token(1), (0, Vec::new()));
        assert_eq!(token(2), (1, b"phone".to_vec()));
        assert_eq!(token(3), (2, b"phone".to_vec()));
        // A registration that brings the token takes it as well.
        let mut dan = device(4);
        (dan.push_platform, dan.push_token) = (1, b"phone".to_vec());
        let skeleton = oyip::net::handle::skeleton("DAN");
        db.register("yo", skeleton.as_bytes(), "DAN", &[4; 16], &[4; 32], &dan, &prekeys(0), 100, None, 0)
            .wait()
            .unwrap();
        assert_eq!(token(2), (0, Vec::new()));
        assert_eq!(token(4), (1, b"phone".to_vec()));
        // Signing out sets no token: nobody else's is cleared.
        assert!(matches!(db.set_push(&[2; 16], 0, b"").wait().unwrap(), Write::Done(())));
        assert_eq!(token(4), (1, b"phone".to_vec()));
    }

    /// What a device writes for its user is checked against the device in the write's own transaction: one replaced
    /// after it authenticated (a new phone restored the account, or the account was deleted) changes nothing.
    #[test]
    fn a_replaced_device_writes_nothing_for_its_user() {
        let db = Db::open(":memory:").unwrap();
        let leo = user(register(&db, b"LEO", 1, 1, 0));
        user(register(&db, b"LEO", 1, 2, 0));
        let gone = |w: Write<()>| matches!(w, Write::Refused(Conflict::DeviceGone));
        assert_eq!(spelling(&db, "LEO").as_deref(), Some("LEO"), "the name stays the new phone's");
        assert!(gone(db.add_prekeys(&[1; 16], &prekeys(1), 100).wait().unwrap()));
        assert!(gone(db.set_push(&[1; 16], 1, b"ab").wait().unwrap()));
        // Deleted: nothing is written for a user that is no more.
        assert!(matches!(db.delete_account(&[2; 16], 1).wait().unwrap(), Write::Done(())));
        assert!(gone(db.add_prekeys(&[2; 16], &prekeys(1), 100).wait().unwrap()));
        assert!(db.lookup("yo", KIND_USER, &leo, false, &[]).wait().unwrap().is_none());
        assert!(!db.username_taken("yo", b"LEO").unwrap());
        assert_eq!(db.audit().unwrap(), []);
    }

    #[test]
    fn existing_blob_rows_gain_a_persisted_get_budget() {
        let path = std::env::temp_dir().join(format!("yo-blob-ack-migration-{}.sqlite", std::process::id()));
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        {
            let db = Db::open(path).unwrap();
            user(register(&db, b"LEO", 1, 1, 0));
            let quota = BlobQuota { per_day: 10, bytes_per_day: 1 << 20, stored: 1 << 20 };
            db.put_blob(&[1; 16], &[9; 16], 100, 2, 5, &quota).unwrap();
            db.blob_ready(&[9; 16], 5).unwrap();
            as_schema_10(&db.conn());
            db.conn().execute_batch("ALTER TABLE blobs DROP COLUMN gets_left").unwrap();
        }
        {
            let db = Db::open(path).unwrap();
            for _ in 0..5 {
                assert_eq!(db.take_blob_get(&[9; 16], 5, 100).unwrap(), Some((100, 5)));
            }
        }
        {
            let db = Db::open(path).unwrap();
            assert_eq!(db.take_blob_get(&[9; 16], 5, 100).unwrap(), Some((100, 5)));
            assert_eq!(db.take_blob_get(&[9; 16], 5, 100).unwrap(), None);
            assert!(!db.blob_ready(&[9; 16], 5).unwrap(), "cannot reset an existing budget");
            assert_eq!(db.ack_blob(&[9; 16], None, 5, 100).unwrap(), None);
            assert_eq!(db.ack_blob(&[9; 16], None, 5, 100).unwrap(), Some(5));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn blob_gets_are_bounded_across_recovery_and_acks_expire() {
        let db = Db::open(":memory:").unwrap();
        user(register(&db, b"LEO", 1, 1, 0));
        let quota = BlobQuota { per_day: 10, bytes_per_day: 1 << 20, stored: 1 << 20 };
        let id = [9; 16];
        db.put_blob(&[1; 16], &id, 100, 2, 5, &quota).unwrap();
        assert_eq!(db.take_blob_get(&id, 5, 100).unwrap(), None);
        assert_eq!(db.ack_blob(&id, None, 5, 100).unwrap(), None, "not ready");
        db.blob_ready(&id, 5).unwrap();
        // Its two fetches and three more (spec 4.3).
        for _ in 0..5 {
            assert_eq!(db.take_blob_get(&id, 5, 100).unwrap(), Some((100, 5)));
        }
        assert_eq!(db.take_blob_get(&id, 5, 100).unwrap(), None);
        db.recover_blobs().unwrap();
        assert_eq!(db.take_blob_get(&id, 5, 100).unwrap(), None, "recovery never resets budget");
        db.return_blob_get(&id, 5).unwrap();
        assert_eq!(db.take_blob_get(&id, 5, 100).unwrap(), Some((100, 5)), "cut-off slot returned");
        assert_eq!(db.ack_blob(&id, None, 5, 100).unwrap(), None, "one fetch remains despite five GETs");
        assert_eq!(db.ack_blob(&id, None, 106, 100).unwrap(), None, "expired ack never consumes");
        assert_eq!(db.take_blob_get(&id, 106, 100).unwrap(), None);
        assert_eq!(db.ack_blob(&id, None, 5, 100).unwrap(), Some(5), "last ack deletes immediately");
        assert!(!db.blob_exists(&id).wait().unwrap());
        assert_eq!(db.ack_blob(&id, None, 5, 100).unwrap(), None);
    }

    #[test]
    fn blob_get_budget_returns_on_cutoff_and_only_ack_deletes() {
        let db = Db::open(":memory:").unwrap();
        user(register(&db, b"LEO", 1, 1, 0));
        let quota = BlobQuota { per_day: 10, bytes_per_day: 1 << 20, stored: 1 << 20 };
        let (id, ttl) = ([9; 16], 30 * DAY);
        assert_eq!(db.put_blob(&[1; 16], &id, 100, 2, 5, &quota).unwrap(), BlobPut::Stored);
        assert_eq!(db.take_blob_get(&id, 5, ttl).unwrap(), None, "not ready: its file is not in place");
        assert_eq!(db.put_blob(&[1; 16], &id, 100, 2, 5, &quota).unwrap(), BlobPut::Unfinished, "another try: later");
        assert_eq!(db.blob_ready_state(&id).wait().unwrap(), Some(false));
        assert!(db.blob_ready(&id, 5).unwrap());
        assert_eq!(db.put_blob(&[1; 16], &id, 100, 2, 5, &quota).unwrap(), BlobPut::Taken, "done: it is there");
        for _ in 0..5 {
            assert_eq!(db.take_blob_get(&id, 5, ttl).unwrap(), Some((100, 5)));
        }
        assert_eq!(db.take_blob_get(&id, 5, ttl).unwrap(), None);
        db.return_blob_get(&id, 5).unwrap();
        assert_eq!(db.take_blob_get(&id, 5, ttl).unwrap(), Some((100, 5)));
        assert!(db.recover_blobs().unwrap().is_empty());
        assert_eq!(db.ack_blob(&id, None, 5, ttl).unwrap(), None);
        assert_eq!(db.ack_blob(&id, None, 5, ttl).unwrap(), Some(5));
        assert!(!db.blob_exists(&id).wait().unwrap());
        // Stored, never ready (a crash before its file was in place): gone at the next start, its id free again.
        assert_eq!(db.put_blob(&[1; 16], &id, 100, 1, 6, &quota).unwrap(), BlobPut::Stored);
        assert_eq!(db.recover_blobs().unwrap(), [(id, 6)]);
        assert_eq!(db.put_blob(&[1; 16], &id, 100, 1, 7, &quota).unwrap(), BlobPut::Stored);
        // Or within the hour, without a restart.
        assert!(db.prune_blobs(7 + NOT_READY_KEPT_MS - 1, &[("yo", ttl)]).unwrap().is_empty());
        assert_eq!(db.prune_blobs(7 + NOT_READY_KEPT_MS + 1, &[("yo", ttl)]).unwrap(), [(id, 7)]);
    }

    /// NORMAL (1) avoids fsync per commit; an inbox ack must not restore FULL for subsequent deliveries.
    #[test]
    fn deliveries_and_acks_keep_normal_synchronization() {
        let db = Db::open(":memory:").unwrap();
        let leo = user(register(&db, b"LEO", 1, 1, 0));
        let devices_hash = oyip::net::devices::hash(&[1; 32], &[[1; 32]]);
        db.deliver(
            &[Incoming {
                user: leo,
                devices_hash,
                from: None,
                copies: copies([1], b"envelope"),
                shown: None,
                shared: None,
            }],
            0,
            10,
        )
        .wait()
        .unwrap();
        let synchronous = || -> i64 { db.conn().query_row("PRAGMA synchronous", [], |row| row.get(0)).unwrap() };
        assert_eq!(synchronous(), 1);
        assert_eq!(db.conn().query_row("PRAGMA wal_autocheckpoint", [], |row| row.get::<_, i64>(0)).unwrap(), 16384);
        let (id, _, _) = db.fetch(&[1; 16], 10).wait().unwrap().remove(0);
        assert_eq!(db.ack(&[1; 16], &[id]).wait().unwrap(), (vec![0], false), "when it was accepted");
        assert!(db.fetch(&[1; 16], 10).wait().unwrap().is_empty());
        assert_eq!(synchronous(), 1);
    }

    /// Another connection (litestream's) commits while a delivery or an ack waits for the lock: it waits and goes
    /// through, never "database is locked" for a snapshot read before that commit.
    #[test]
    fn deliveries_and_acks_wait_out_another_connections_commit() {
        let path = std::env::temp_dir().join(format!("yo-db-busy-{}.sqlite", std::process::id()));
        let path = path.to_str().unwrap().to_owned();
        let db = Db::open(&path).unwrap();
        let leo = user(register(&db, b"LEO", 1, 1, 0));
        let devices_hash = oyip::net::devices::hash(&[1; 32], &[[1; 32]]);
        let other = Connection::open(&path).unwrap();
        other.execute_batch("CREATE TABLE other (n INTEGER)").unwrap();
        let commit_later = |other: Connection| {
            other.execute_batch("BEGIN IMMEDIATE; INSERT INTO other VALUES (1);").unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(300));
                other.execute_batch("COMMIT").unwrap();
                other
            })
        };
        let committer = commit_later(other);
        let delivered = db
            .deliver(
                &[Incoming {
                    user: leo,
                    devices_hash,
                    from: None,
                    copies: copies([1], b"envelope"),
                    shown: None,
                    shared: None,
                }],
                0,
                10,
            )
            .wait()
            .unwrap();
        assert!(matches!(&delivered[..], [Delivered::Stored(_)]));
        let ids: Vec<u64> = db.fetch(&[1; 16], 10).wait().unwrap().into_iter().map(|(id, _, _)| id).collect();
        let committer = commit_later(committer.join().unwrap());
        assert_eq!(db.ack(&[1; 16], &ids).wait().unwrap().0.len(), 1);
        drop(committer.join().unwrap());
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    #[test]
    fn a_bots_devices_are_marked_for_the_counts() {
        assert!(is_bot(false, Some("yogpt/202611190000")) && is_bot(true, Some("cli/7")) && is_bot(true, None));
        assert!(!is_bot(false, Some("cli/7")), "a person on the CLI is a person");
        assert!(!is_bot(false, Some("ios/202611191257")) && !is_bot(false, Some("android/3")) && !is_bot(false, None));
        let db = Db::open(":memory:").unwrap();
        let cli = user(register(&db, b"BOT", 1, 1, 0));
        db.touch(&[1; 16], 0, Some(("cli/7", Some("1.0.4"))), false).unwrap();
        let devices_hash = oyip::net::devices::hash(&[1; 32], &[[1; 32]]);
        let deliver = || {
            let item = Incoming {
                user: cli,
                devices_hash,
                from: None,
                copies: copies([1], b"envelope"),
                shown: None,
                shared: None,
            };
            db.deliver(&[item], 0, 10).wait().unwrap()
        };
        assert!(matches!(&deliver()[..], [Delivered::Stored(devices)] if devices.iter().all(|w| !w.bot)));
        let ids: Vec<u64> = db.fetch(&[1; 16], 10).wait().unwrap().into_iter().map(|(id, _, _)| id).collect();
        assert!(!db.ack(&[1; 16], &ids).wait().unwrap().1, "a person's ack");
        // Marked a bot (`PUT /v1/bot`): its Yos and acks count apart, the header the same.
        assert!(db.set_bot(&[1; 16], true).wait().unwrap().done().unwrap());
        assert!(matches!(&deliver()[..], [Delivered::Stored(devices)] if devices.iter().all(|w| w.bot)));
        let ids: Vec<u64> = db.fetch(&[1; 16], 10).wait().unwrap().into_iter().map(|(id, _, _)| id).collect();
        assert!(db.ack(&[1; 16], &ids).wait().unwrap().1, "a bot's ack");
    }

    #[test]
    fn the_bot_mark_is_one_way() {
        let db = Db::open(":memory:").unwrap();
        register(&db, b"BOT", 1, 1, 0);
        assert!(db.set_bot(&[1; 16], false).wait().unwrap().done().unwrap(), "0 on a non-bot is fine");
        assert!(db.set_bot(&[1; 16], true).wait().unwrap().done().unwrap());
        assert!(!db.set_bot(&[1; 16], false).wait().unwrap().done().unwrap(), "0 on a bot is refused");
        assert!(db.set_bot(&[1; 16], true).wait().unwrap().done().unwrap(), "1 again stays fine");
    }

    #[test]
    fn a_devices_version_follows_its_app() {
        let db = Db::open(":memory:").unwrap();
        register(&db, b"ANN", 1, 1, 0);
        let version = || db.device(&[1; 16]).unwrap().map(|d| (d.app, d.version)).unwrap();
        db.touch(&[1; 16], 0, Some(("ios/202611241344", Some("1.0.0-RC36"))), false).unwrap();
        assert_eq!(version(), (Some("ios/202611241344".into()), Some("1.0.0-RC36".into())));
        db.touch(&[1; 16], 0, None, false).unwrap();
        assert_eq!(version().1.as_deref(), Some("1.0.0-RC36"), "no app named: both stay");
        db.touch(&[1; 16], 0, Some(("ios/202611250000", None)), false).unwrap();
        assert_eq!(version(), (Some("ios/202611250000".into()), None), "a build without one has none");
    }

    /// Exit without dropping SQLite (no close-time checkpoint): the committed WAL survives a process crash.
    #[test]
    fn committed_delivery_survives_process_exit() {
        const CHILD_DB: &str = "YO_DB_CRASH_TEST";
        if let Ok(path) = std::env::var(CHILD_DB) {
            let db = Db::open(&path).unwrap();
            let leo = user(register(&db, b"LEO", 1, 1, 0));
            let devices_hash = oyip::net::devices::hash(&[1; 32], &[[1; 32]]);
            db.deliver(
                &[Incoming {
                    user: leo,
                    devices_hash,
                    from: None,
                    copies: copies([1], b"committed"),
                    shown: None,
                    shared: None,
                }],
                0,
                10,
            )
            .wait()
            .unwrap();
            std::process::exit(0);
        }
        let path = std::env::temp_dir().join(format!("yo-db-crash-{}.sqlite", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "db::tests::committed_delivery_survives_process_exit", "--test-threads=4"])
            .env(CHILD_DB, &path)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(std::fs::metadata(format!("{}-wal", path.display())).unwrap().len() > 0);
        let db = Db::open(path.to_str().unwrap()).unwrap();
        let messages = db.fetch(&[1; 16], 10).wait().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].1, b"committed");
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// Schema 10 to 11: every table under its area's name, its rows, indexes and trigger with it (`migrations::before_the_mesh::RENAMED`).
    #[test]
    fn schema_10_reaches_11_with_every_row_under_the_new_names() {
        let path = std::env::temp_dir().join(format!("oy-schema-11-{}.sqlite", std::process::id()));
        let path = path.to_str().unwrap().to_owned();
        let _ = std::fs::remove_file(&path);
        let count = |conn: &Connection, table: &str| -> i64 {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
        };
        let before: Vec<i64> = {
            let db = Db::open(&path).unwrap();
            let leo = user(register(&db, b"LEO", 1, 1, 0));
            user(register(&db, b"MIA", 2, 2, 0));
            db.put_backup(&leo, Some(&[9; 16]), b"record", &BackupAuth::default(), 0).wait().unwrap();
            let incoming = Incoming {
                user: leo,
                devices_hash: oyip::net::devices::hash(&[1; 32], &[[1; 32]]),
                from: None,
                copies: copies([1], b"envelope"),
                shown: None,
                shared: None,
            };
            db.deliver(&[incoming], 0, 10).wait().unwrap();
            db.report(&[5; 16], &leo, 1, 0).wait().unwrap();
            db.support_message("yo", &[5; 16], "hi", "1", 0).wait().unwrap();
            db.diagnostic("crash", &legacy_crash("trace", "1"), Some(&[5; 16]), 7).unwrap();
            reserve(&db, &["Admin"]);
            db.count_events(crate::now_ms(), &[("yo-in", 1)]).unwrap();
            let quota = BlobQuota { per_day: 10, bytes_per_day: 1 << 20, stored: 1 << 20 };
            db.put_blob(&leo, &[9; 16], 100, 2, 5, &quota).unwrap();
            assert!(db.create_group("yo", &[2], &[], &[], 7).wait().unwrap());
            let conn = db.conn();
            conn.execute_batch(
                "INSERT INTO account_device_gone VALUES (X'02', 1);
                 INSERT INTO grp_gone VALUES (X'03', 1);
                 INSERT INTO diag_seen VALUES ('u1', 1);
                 INSERT INTO stat_request VALUES (X'01', 1, 1);",
            )
            .unwrap();
            conn.execute("INSERT INTO account_attestation VALUES (?1, 'attested', 'ios', NULL, NULL, 1)", [leo])
                .unwrap();
            conn.execute("INSERT INTO account_storage VALUES (?1, 1, X'00', 1)", [leo]).unwrap();
            conn.execute("INSERT OR IGNORE INTO account_contact_key VALUES (?1, X'00', 1)", [leo]).unwrap();
            conn.execute("INSERT OR IGNORE INTO account_profile VALUES (?1, X'00')", [leo]).unwrap();
            let before = migrations::before_the_mesh::RENAMED.iter().map(|(_, new)| count(&conn, new)).collect();
            as_schema_10(&conn);
            before
        };
        for (n, (old, _)) in before.iter().zip(migrations::before_the_mesh::RENAMED) {
            assert!(*n > 0, "{old}: a row to move");
        }
        for _ in 0..2 {
            let db = Db::open(&path).unwrap();
            let conn = db.conn();
            assert_eq!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), 12);
            for (n, (old, new)) in before.iter().zip(migrations::before_the_mesh::RENAMED) {
                assert_eq!(count(&conn, new), *n, "{new}");
                assert!(!conn.prepare("SELECT 1 FROM sqlite_master WHERE name = ?1").unwrap().exists([old]).unwrap());
            }
            let names: Vec<String> = conn
                .prepare("SELECT name FROM sqlite_master WHERE type IN ('index', 'trigger') AND sql IS NOT NULL ORDER BY name")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(
                names,
                [
                    "account_by_app",
                    "account_device_by_user",
                    "account_device_removed_by_time",
                    "account_key_by_user",
                    "account_mailbox_by_id",
                    "account_name_by_user",
                    "account_numbers_gone",
                    "account_storage_page_by_change",
                    "attest_challenge_by_device",
                    "attest_challenge_by_expiry",
                    "device_link_by_expiry",
                    "device_removed",
                    "diag_install_by_day",
                    "diag_recent",
                    "diag_stat_deleted",
                    "message_blob_by_age",
                    "message_blob_by_user",
                    "message_blob_gone",
                    "message_by_age",
                    "message_by_device",
                    "support_by_install",
                    "support_report_by_reported",
                ]
            );
            let seq: Vec<String> = conn
                .prepare("SELECT name FROM sqlite_sequence ORDER BY name")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(seq, ["message", "support"]);
            let fresh = Db::open(":memory:").unwrap();
            let columns = |conn: &Connection, table: &str| -> Vec<String> {
                let mut names: Vec<String> = conn
                    .prepare("SELECT name FROM pragma_table_info(?1)")
                    .unwrap()
                    .query_map([table], |r| r.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                names.sort();
                names
            };
            for (_, new) in migrations::before_the_mesh::RENAMED {
                assert_eq!(columns(&conn, new), columns(&fresh.conn(), new), "{new}: as a new hub makes it");
            }
            drop(conn);
            assert_eq!(db.audit().unwrap(), []);
            assert_eq!(db.support_thread("yo", &[5; 16]).unwrap().messages.len(), 1);
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    #[test]
    fn a_deleted_account_leaves_nothing_behind() {
        for admin in [false, true] {
            let db = Db::open(":memory:").unwrap();
            let leo = user(register(&db, b"LEO", 1, 1, 0));
            let mia = user(register(&db, b"MIA", 2, 2, 0));
            db.put_backup(&[1; 16], Some(&[9; 16]), b"record", &BackupAuth::default(), 0).wait().unwrap();
            let incoming = Incoming {
                user: leo,
                devices_hash: oyip::net::devices::hash(&[1; 32], &[[1; 32]]),
                from: None,
                copies: copies([1], b"envelope"),
                shown: None,
                shared: None,
            };
            db.deliver(&[incoming], 0, 10).wait().unwrap();
            let reported = |install: &Install, whom: &UserId| db.report(install, whom, 1, 0).wait().unwrap();
            assert_eq!((reported(&[5; 16], &mia), reported(&[6; 16], &leo)), (true, true));
            assert!(matches!(
                db.support_message("yo", &[5; 16], "more colors", "1.0 (1)", 0).wait().unwrap(),
                Write::Done(())
            ));
            if admin {
                assert_eq!(db.admin_delete_user(&leo, 1).wait().unwrap(), Some(Vec::new()));
                assert_eq!(db.admin_delete_user(&leo, 1).wait().unwrap(), None);
            } else {
                assert!(matches!(db.delete_account(&[1; 16], 1).wait().unwrap(), Write::Done(())));
            }
            assert!(db.is_gone(&[1; 16]).unwrap(), "its device learns that the account is gone");
            assert!(db.lookup("yo", KIND_USER, &leo, false, &[]).wait().unwrap().is_none());
            assert!(db.backup(&leo).unwrap().is_none() && db.backup(&[9; 16]).unwrap().is_none());
            assert!(db.fetch(&[1; 16], 10).wait().unwrap().is_empty());
            let left = |table: &str| -> i64 {
                db.conn().query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row.get(0)).unwrap()
            };
            assert_eq!(
                (left("support_report"), left("account_prekey"), left("account_key")),
                (1, 2, 1),
                "only MIA's are left"
            );
            assert_eq!(left("support"), 1, "help by install id names no account and stays");
            assert_eq!(db.audit().unwrap(), [], "nothing of LEO's is left behind");
            assert!(matches!(db.delete_account(&[1; 16], 1).wait().unwrap(), Write::Refused(Conflict::DeviceGone)));
            // The name and the key are free again.
            user(register(&db, b"LEO", 1, 3, 2));
            assert!(!reported(&[6; 16], &leo), "no such user any more");
        }
    }

    #[test]
    fn support_is_kept_as_written_with_install_and_when() {
        let db = Db::open(":memory:").unwrap();
        let phone = [3; 16];
        assert!(matches!(
            db.support_message("yo", &phone, "Mehr Farben, bitte 🎨", "1.2 (34)", 5).wait().unwrap(),
            Write::Done(())
        ));
        assert!(matches!(db.support_message("yo", &phone, "again", "1.2 (35)", 6).wait().unwrap(), Write::Done(())));
        let rows: Vec<(i64, Vec<u8>, String, String, i64)> = db
            .conn()
            .prepare("SELECT id, install, text, app_version, created_at FROM support ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                (1, phone.to_vec(), "Mehr Farben, bitte 🎨".to_owned(), "1.2 (34)".to_owned(), 5),
                (2, phone.to_vec(), "again".to_owned(), "1.2 (35)".to_owned(), 6),
            ]
        );
    }

    #[test]
    fn schema_7_with_feedback_reaches_10_with_its_rows_moved_and_the_table_gone() {
        let path = std::env::temp_dir().join(format!("oy-feedback-{}.db", std::process::id()));
        let path = path.to_str().unwrap();
        let leo = {
            let db = Db::open(path).unwrap();
            let leo = user(register(&db, b"LEO", 1, 1, 0));
            let conn = db.conn();
            as_schema_10(&conn);
            conn.execute_batch(LEGACY_FEEDBACK).unwrap();
            conn.execute(
                "INSERT INTO feedback(user_id,text,app_version,created_at,auto,type) VALUES
                (?1,'Mehr Farben 🎨','ios/7',100,0,'feedback'),(X'','trace','ios/7',101,1,'crash'),
                (X'','a task','admin',102,0,'todo')",
                [leo],
            )
            .unwrap();
            // Schema 7 had help by account.
            conn.execute_batch(
                "ALTER TABLE support_messages RENAME COLUMN install TO user_id;
                ALTER TABLE reports RENAME COLUMN reporter TO reporter_id; PRAGMA user_version=7",
            )
            .unwrap();
            leo
        };
        for _ in 0..2 {
            let db = Db::open(path).unwrap();
            let conn = db.conn();
            assert_eq!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), 12);
            assert!(!conn
                .prepare("SELECT 1 FROM sqlite_master WHERE name LIKE 'feedback%'")
                .unwrap()
                .exists([])
                .unwrap());
            let message: (Vec<u8>, String, String, i64) = conn
                .query_row("SELECT install,text,app_version,created_at FROM support", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .unwrap();
            // Schema 9: kept under a random placeholder install id, no longer the account's.
            assert_eq!(
                (message.0.len(), &message.1[..], &message.2[..], message.3),
                (16, "Mehr Farben 🎨", "ios/7", 100)
            );
            assert_ne!(message.0, leo.to_vec());
            assert_eq!(conn.query_row("SELECT text FROM todos", [], |r| r.get::<_, String>(0)).unwrap(), "a task");
            assert_eq!(conn.query_row("SELECT first_seen FROM diag", [], |r| r.get::<_, i64>(0)).unwrap(), 101);
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    /// Profile keys of before signed requests (spec 3.3): the check before a change and the count per recipient go;
    /// the current check stays and counts alone.
    #[test]
    fn a_database_with_the_old_contact_keys_loses_the_grace() {
        let path = std::env::temp_dir().join(format!("oy-grace-{}.db", std::process::id()));
        let path = path.to_str().unwrap();
        let leo = {
            let db = Db::open(path).unwrap();
            let leo = user(register(&db, b"LEO", 1, 1, 0));
            as_schema_10(&db.conn());
            db.conn()
                .execute_batch(
                    "DROP TABLE contact_keys;
                     CREATE TABLE requests (sender BLOB, recipient BLOB, day INTEGER, n INTEGER);
                     CREATE TABLE contact_keys (user_id BLOB PRIMARY KEY REFERENCES users(id), current BLOB NOT NULL,
                       previous BLOB, previous_until INTEGER NOT NULL DEFAULT 0,
                       requests_open INTEGER NOT NULL DEFAULT 1) WITHOUT ROWID;
                     CREATE TABLE requests_day (user_id BLOB NOT NULL, day INTEGER NOT NULL, n INTEGER NOT NULL,
                       PRIMARY KEY (user_id, day)) WITHOUT ROWID;",
                )
                .unwrap();
            db.conn()
                .execute(
                    "INSERT INTO contact_keys VALUES (?1, ?2, ?3, ?4, 1)",
                    params![leo, [2u8; 32].as_slice(), [1u8; 32].as_slice(), i64::MAX],
                )
                .unwrap();
            leo
        };
        let db = Db::open(path).unwrap();
        assert_eq!(db.admit(&leo, Some([2; 32]), None).unwrap(), Admission::Contact);
        assert_eq!(db.admit(&leo, Some([1; 32]), None).unwrap(), Admission::Closed, "no grace");
        let gone: i64 = db
            .conn()
            .query_row("SELECT count(*) FROM sqlite_master WHERE name IN ('requests_day', 'requests')", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(gone, 0);
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    /// A delivery without the key is a request when signed, whatever the recipient's switch (its limits are the
    /// hub's buckets, `limiter::Requests`); unsigned, closed.
    #[test]
    fn a_signed_delivery_without_the_key_is_a_request() {
        let db = Db::open(":memory:").unwrap();
        let users: Vec<UserId> = (1..=2u8).map(|i| user(register(&db, &[b'A' + i; 3], i, i, 0))).collect();
        let (spam, leo) = (&users[0], &users[1]);
        db.set_access_key(&[2; 16], &[9; 32], true, &[1]).wait().unwrap().done().unwrap();
        assert_eq!(db.admit(leo, None, Some(spam)).unwrap(), Admission::Request);
        assert_eq!(db.admit(leo, None, None).unwrap(), Admission::Closed, "unsigned");
        db.set_access_key(&[2; 16], &[9; 32], false, &[1]).wait().unwrap().done().unwrap();
        assert_eq!(db.admit(leo, None, Some(spam)).unwrap(), Admission::Request, "the switch is the device's");
    }

    /// The keys a user had before (spec 3.3): only their checks, the latest `RETIRED_KEYS`, never the present one, none
    /// twice, also when a key is told again.
    #[test]
    fn the_keys_of_before_are_kept_as_checks_and_bounded() {
        let db = Db::open(":memory:").unwrap();
        let leo = user(register(&db, b"LEO", 1, 1, 0));
        let tell = |n: u8| db.set_access_key(&[1; 16], &[n; 32], true, &[1]).wait().unwrap().done().unwrap();
        let admit = |n: u8| db.admit(&leo, Some([n; 32]), None).unwrap();
        let kept = || -> usize {
            let conn = db.conn();
            conn.query_row("SELECT count(*) FROM account_retired_key WHERE user_id = ?1", [leo], |r| r.get(0)).unwrap()
        };
        tell(1);
        tell(1);
        assert_eq!((admit(1), kept()), (Admission::Contact, 0), "told again: nothing left");
        tell(2);
        assert_eq!(
            (admit(1), admit(2), admit(3), kept()),
            (Admission::Retired, Admission::Contact, Admission::Closed, 1)
        );
        // Theirs again (two devices, each with a key of its own).
        tell(1);
        assert_eq!((admit(1), admit(2), kept()), (Admission::Contact, Admission::Retired, 1));
        for n in 3..=60 {
            tell(n);
        }
        assert_eq!(kept(), RETIRED_KEYS);
        let oldest = 60 - RETIRED_KEYS as u8;
        assert_eq!((admit(oldest), admit(oldest - 1)), (Admission::Retired, Admission::Closed));
        // Each is good for `RETIRED_MS` only, and gone with the next change after that.
        let old = (crate::now_ms() - RETIRED_MS) as i64;
        db.run("UPDATE account_retired_key SET at = ?1 WHERE key = ?2", params![old, [58u8; 32]]).unwrap();
        assert_eq!((admit(58), admit(59), admit(57)), (Admission::Closed, Admission::Retired, Admission::Retired));
        // Signed, it is a request whatever it shows.
        assert_eq!(db.admit(&leo, Some([59; 32]), Some(&[7; 16])).unwrap(), Admission::Request);
        tell(61);
        let there = db.conn().prepare("SELECT 1 FROM account_retired_key WHERE key = ?1").unwrap().exists([[58u8; 32]]);
        assert!(!there.unwrap());
    }

    /// A key of before told late is one of before, never the present one; told again it lasts no longer, and there are
    /// never more than `RETIRED_KEYS`. Only the account's own device names it.
    #[test]
    fn a_key_of_before_told_late_is_only_that() {
        let db = Db::open(":memory:").unwrap();
        let device = register(&db, b"LEO", 1, 1, 0);
        let leo = user(device);
        let admit = |n: u8| db.admit(&leo, Some([n; 32]), None).unwrap();
        let kept = || -> usize {
            let sql = "SELECT count(*) FROM account_retired_key WHERE user_id = ?1";
            db.conn().query_row(sql, [leo], |r| r.get(0)).unwrap()
        };
        let note = |n: u8| assert!(matches!(db.note_retired_key(&[1; 16], &[n; 32]).wait().unwrap(), Write::Done(())));
        assert!(matches!(db.set_access_key(&[1; 16], &[9; 32], false, &[1]).wait().unwrap(), Write::Done(())));
        assert_eq!(admit(5), Admission::Closed);
        note(5);
        note(9);
        assert_eq!((admit(5), admit(9), kept()), (Admission::Retired, Admission::Contact, 1));
        let old = (crate::now_ms() - RETIRED_MS + 60_000) as i64;
        db.run("UPDATE account_retired_key SET at = ?1", params![old]).unwrap();
        note(5);
        let at: i64 = db.conn().query_row("SELECT at FROM account_retired_key", [], |r| r.get(0)).unwrap();
        assert_eq!((at, kept()), (old, 1), "no longer than before");
        (20..60).for_each(note);
        assert_eq!((kept(), admit(9), admit(5)), (RETIRED_KEYS, Admission::Contact, Admission::Closed));
        assert!(matches!(
            db.note_retired_key(&[0xEE; 16], &[7; 32]).wait().unwrap(),
            Write::Refused(Conflict::DeviceGone)
        ));
    }

    /// A delivery to a user that does not exist is answered before anything is counted for it.
    #[test]
    fn a_delivery_to_no_user_is_unknown() {
        let db = Db::open(":memory:").unwrap();
        let leo = user(register(&db, b"LEO", 1, 1, 0));
        assert_eq!(db.admit(&leo, None, None).unwrap(), Admission::Contact, "no key set: a contact's");
        assert_eq!(db.admit(&[0xEE; 16], None, None).unwrap(), Admission::Unknown);
        assert!(matches!(
            db.set_access_key(&[0xEE; 16], &[9; 32], true, &[1]).wait().unwrap(),
            Write::Refused(Conflict::DeviceGone)
        ));
    }

    #[test]
    fn an_offline_recipient_keeps_a_hundred_mib_full_across_midnight() {
        let db = Db::open(":memory:").unwrap();
        register(&db, b"ANN", 1, 1, 0);
        let quota = crate::config::Limits { storage_per_user: 100 << 20, ..Default::default() }.blob_quota();
        for n in 1..=10 {
            let id = [n; 16];
            assert_eq!(db.put_blob(&[1; 16], &id, 10 << 20, 2, 5, &quota).unwrap(), BlobPut::Stored);
            assert!(db.blob_ready(&id, 5).unwrap());
        }
        let next = |at| db.put_blob(&[1; 16], &[11; 16], 64, 1, at, &quota).unwrap();
        assert_eq!(db.blobs_stored().unwrap(), 100 << 20);
        assert_eq!(next(5), BlobPut::Quota);
        assert_eq!(next(DAY_MS), BlobPut::Quota);
        for n in 1..=2 {
            assert!(db.take_blob_get(&[1; 16], DAY_MS, DAY_MS).unwrap().is_some());
            assert_eq!(next(DAY_MS), BlobPut::Quota);
            db.ack_blob(&[1; 16], Some(&[n; 16]), DAY_MS, DAY_MS).unwrap();
        }
        assert_eq!(next(DAY_MS), BlobPut::Stored);
    }

    /// Last acknowledgements release storage, never the UTC day's upload count or bytes.
    #[test]
    fn a_hundred_mib_waiting_still_allows_two_thousand_files_or_two_gib_a_day() {
        let mib = 1 << 20;
        let quota = crate::config::Limits { storage_per_user: 100 * mib, ..Default::default() }.blob_quota();
        assert_eq!((quota.stored, quota.bytes_per_day, quota.per_day), (100 * mib, 2048 * mib, 2000));
        for (count, size) in [(2000u128, 64), (256, 8 * mib)] {
            let db = Db::open(":memory:").unwrap();
            register(&db, b"ANN", 1, 1, 0);
            let put = |n: u128, bytes, now| db.put_blob(&[1; 16], &n.to_be_bytes(), bytes, 1, now, &quota).unwrap();
            for n in 1..=count {
                let id = n.to_be_bytes();
                if n == 256 && count == 256 {
                    assert_eq!(put(n, size + 1, 5), BlobPut::Quota, "one byte over 2 GiB");
                }
                assert_eq!(put(n, size, 5), BlobPut::Stored);
                assert!(db.blob_ready(&id, 5).unwrap());
                assert_eq!(db.take_blob_get(&id, 5, DAY_MS).unwrap(), Some((size, 5)));
                assert_eq!(db.ack_blob(&id, None, 5, DAY_MS).unwrap(), Some(5));
            }
            assert_eq!(db.blobs_stored().unwrap(), 0);
            assert_eq!(put(count + 1, 64, DAY_MS - 1), BlobPut::Quota);
            assert_eq!(put(count + 1, 64, DAY_MS), BlobPut::Stored);
        }
    }

    /// An upload whose row went while it came (its account deleted meanwhile) is not marked done: its file is removed
    /// and it is no 201.
    #[test]
    fn an_upload_whose_row_went_is_not_done() {
        let db = Db::open(":memory:").unwrap();
        register(&db, b"GONE", 1, 1, 0);
        let quota = BlobQuota { per_day: 10, bytes_per_day: 1 << 20, stored: 1 << 20 };
        assert_eq!(db.put_blob(&[1; 16], &[7; 16], 100, 2, 5, &quota).unwrap(), BlobPut::Stored);
        db.delete_blob(&[7; 16]).unwrap();
        assert!(!db.blob_ready(&[7; 16], 5).unwrap());
    }

    /// An open blob (spec 4.3): no number of acknowledgements takes it before the uploader names the final one, once.
    /// What came before counts, a tag counts once, and who is still to fetch it can, however often the others did.
    #[test]
    fn an_open_blob_stays_until_its_number_is_named_and_reached() {
        let db = Db::open(":memory:").unwrap();
        let (leo, mia) = (user(register(&db, b"LEO", 1, 1, 0)), user(register(&db, b"MIA", 2, 2, 0)));
        let quota = BlobQuota { per_day: 10, bytes_per_day: 1 << 20, stored: 1 << 20 };
        let (id, ttl) = ([7; 16], 100);
        let open = || {
            assert_eq!(db.put_blob(&[1; 16], &id, 100, OPEN_BLOB, 5, &quota).unwrap(), BlobPut::Stored);
            assert!(db.blob_ready(&id, 5).unwrap());
        };
        let ack = |tag: u8| db.ack_blob(&id, Some(&[tag; 16]), 5, ttl).unwrap();
        open();
        // The first contact fetches three times and acknowledges twice (an answer lost) before the second is sent it.
        for _ in 0..3 {
            assert!(db.take_blob_get(&id, 5, ttl).unwrap().is_some());
        }
        assert_eq!((ack(1), ack(1)), (None, None));
        assert_eq!(db.close_blob(&id, &mia, 2, 5, ttl).unwrap(), BlobClose::Unknown, "not hers");
        assert_eq!(db.close_blob(&id, &leo, 2, 5, ttl).unwrap(), BlobClose::Closed);
        assert_eq!(db.close_blob(&id, &leo, 1, 5, ttl).unwrap(), BlobClose::NotOpen, "once");
        assert_eq!(ack(1), None, "again, after: still one");
        assert!(db.take_blob_get(&id, 5, ttl).unwrap().is_some(), "the second still can");
        assert_eq!(ack(2), Some(5), "the last");
        assert_eq!(db.close_blob(&id, &leo, 2, 5, ttl).unwrap(), BlobClose::Unknown, "gone");
        // All there before the number: gone with it. The tags of the blob before went with that one.
        open();
        assert_eq!((ack(1), ack(2)), (None, None));
        assert_eq!(db.close_blob(&id, &leo, 2, 5, ttl).unwrap(), BlobClose::Gone(5));
        // Nobody got it (every Yo undone).
        open();
        assert_eq!(db.close_blob(&id, &leo, 0, 5, ttl).unwrap(), BlobClose::Gone(5));
        // Never named: until its time.
        open();
        assert_eq!(db.close_blob(&id, &leo, 1, 106, ttl).unwrap(), BlobClose::Unknown);
        assert_eq!(db.prune_blobs(106, &[("yo", ttl)]).unwrap(), [(id, 5)]);
        // Stored for a number at once: nothing to name.
        db.put_blob(&[1; 16], &id, 100, 2, 5, &quota).unwrap();
        assert!(db.blob_ready(&id, 5).unwrap());
        assert_eq!(db.close_blob(&id, &leo, 1, 5, ttl).unwrap(), BlobClose::NotOpen);
    }

    // ---- dormant devices (db/dormant.rs, spec 2.1) ----

    const D_HOUR: u64 = 3_600_000;
    const D_DAY: u64 = 24 * D_HOUR;

    /// A hub whose every member decides dormant devices since `since` (its own row, recent whenever asked).
    fn dormant_hub(since: u64, _now: u64) -> Db {
        let mut db = Db::open(":memory:").unwrap();
        db.add_devices = true;
        db.run(
            "INSERT OR REPLACE INTO node_dormant(node, member, since, at) VALUES ('standalone', 'standalone', ?1, ?2)",
            params![since as i64, i64::MAX / 4],
        )
        .unwrap();
        db
    }

    fn pushed(n: u8) -> NewDevice {
        NewDevice { push_platform: 1, push_token: vec![n; 8], ..device(n) }
    }

    /// Devices of one account (user [1; 16], account key [2; 32]), each registered at its time.
    fn account_of(db: &Db, devices: &[(NewDevice, u64)]) {
        for (d, at) in devices {
            let written =
                db.register("yo", b"test", "Test", &[1; 16], &[2; 32], d, &prekeys(4), 100, None, *at).wait().unwrap();
            assert!(matches!(written, Write::Done(_)), "device {} not registered", d.device_id[0]);
        }
    }

    fn fetched_at(db: &Db, n: u8, at: u64) {
        db.run(
            "INSERT INTO device_fetched(device_id, first_at, last_at) VALUES (?1, ?2, ?2)
             ON CONFLICT(device_id) DO UPDATE SET last_at = excluded.last_at",
            params![[n; 16], at as i64],
        )
        .unwrap();
    }

    fn hash_of(ns: &[u8]) -> [u8; 32] {
        oyip::net::devices::hash(&[2; 32], &ns.iter().map(|n| [*n; 32]).collect::<Vec<_>>())
    }

    /// Delivers one Yo to the account as a contact (`hash` over `ns`), at `now`: the devices it was stored for.
    fn yo_to(db: &Db, ns: &[u8], now: u64) -> Result<Vec<DeviceId>, String> {
        let item = Incoming {
            user: [1; 16],
            devices_hash: hash_of(ns),
            from: None,
            copies: copies(ns.iter().copied(), b"yo"),
            shown: None,
            shared: None,
        };
        match db.deliver(&[item], now, 100).wait().unwrap().remove(0) {
            Delivered::Stored(wakes) => Ok(wakes.into_iter().map(|w| w.device_id).collect()),
            Delivered::Mismatch(roster) => {
                Err(format!("mismatch {:?}", roster.devices.iter().map(|d| d.id).collect::<Vec<_>>()))
            }
            Delivered::Full => Err("full".into()),
            Delivered::Unknown => Err("unknown".into()),
            Delivered::Failed(error) => Err(error.to_string()),
        }
    }

    /// As `yo_to`, one the receiver is shown and that is kept 14 days, or none such (a receipt), with room for `most`.
    fn shown_to(db: &Db, ns: &[u8], of: &[u8], shown: bool, now: u64, most: u32) {
        let shown = shown.then_some(14 * 24);
        let copies = copies(ns.iter().copied(), b"yo");
        let item = Incoming { user: [1; 16], devices_hash: hash_of(of), from: None, copies, shown, shared: None };
        assert!(matches!(db.deliver(&[item], now, most).wait().unwrap()[0], Delivered::Stored(_)));
    }

    /// A Yo that a device away for long did not fetch while it was kept is noted from then on, once; not a receipt, not
    /// what waits for one that fetches, and nothing once it fetched in time.
    #[test]
    fn a_yo_not_fetched_while_it_was_kept_is_missing_and_only_that() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0)]);
        fetched_at(&db, 1, D_DAY);
        let noted = || db.left_out(&[1; 16]).unwrap();
        shown_to(&db, &[1], &[1], true, D_DAY + 12 * D_HOUR, 100);
        assert_eq!(noted(), None, "it may have fetched since");
        shown_to(&db, &[1], &[1], false, 3 * D_DAY, 100);
        assert_eq!(noted(), None, "a receipt");
        shown_to(&db, &[1], &[1], true, 4 * D_DAY, 100);
        let gone = 18 * D_DAY + 3 * D_HOUR;
        assert_eq!(noted(), Some(gone));
        // No write more per Yo than the Yo.
        let before = db.conn().total_changes();
        shown_to(&db, &[1], &[1], true, 5 * D_DAY, 100);
        assert_eq!((noted(), db.conn().total_changes() - before), (Some(gone), 1));
        // Back in time: all of it is there, nothing is missing, however long it is off from then on without a Yo.
        db.not_left_out(&[1; 16], gone - 1).wait().unwrap();
        fetched_at(&db, 1, gone - 1);
        assert_eq!(noted(), None);
        db.prune(60 * D_DAY, &[("yo", 14 * D_DAY)]).unwrap();
        assert_eq!(noted(), None, "nothing came: nothing is missing");
        // Not back in time.
        shown_to(&db, &[1], &[1], true, 60 * D_DAY, 100);
        let now = 74 * D_DAY + 3 * D_HOUR;
        db.prune(now, &[("yo", 14 * D_DAY)]).unwrap();
        assert!(db.fetch_local(&[1; 16], 10).unwrap().is_empty(), "gone");
        db.not_left_out(&[1; 16], now).wait().unwrap();
        assert_eq!(noted(), Some(now), "told");
        db.clear_left_out(&[1; 16]).wait().unwrap();
        assert_eq!(noted(), None);
    }

    /// A dormant device gets no copy: noted at once with the first Yo the others get, not with a receipt, nor with
    /// what goes to others of the account alone. A full one the same.
    #[test]
    fn a_yo_a_dormant_or_full_device_gets_no_copy_of_is_missing_there() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
        fetched_at(&db, 2, 0);
        let noted = |n: u8| db.left_out(&[n; 16]).unwrap();
        let now = 20 * D_DAY;
        fetched_at(&db, 1, now);
        shown_to(&db, &[1], &[1], false, now, 100);
        assert_eq!(noted(2), None, "a receipt");
        shown_to(&db, &[1], &[1], true, now, 100);
        assert_eq!((noted(1), noted(2)), (None, Some(now)));
        let before = db.conn().total_changes();
        shown_to(&db, &[1], &[1], true, now + 1, 100);
        assert_eq!((noted(2), db.conn().total_changes() - before), (Some(now), 1), "once");
        db.clear_left_out(&[2; 16]).wait().unwrap();
        // Awake again, its inbox full, the other's not.
        fetched_at(&db, 2, now);
        for _ in 0..3 {
            shown_to(&db, &[2], &[1, 2], true, now, 3);
        }
        db.run("DELETE FROM message WHERE device_id = ?1", params![[1u8; 16]]).unwrap();
        shown_to(&db, &[1, 2], &[1, 2], false, now, 3);
        assert_eq!(noted(2), None, "a receipt");
        shown_to(&db, &[1, 2], &[1, 2], true, now + 5, 3);
        assert_eq!((noted(1), noted(2)), (None, Some(now + 5)));
        db.run("DELETE FROM message WHERE device_id = ?1", params![[1u8; 16]]).unwrap();
        let before = db.conn().total_changes();
        shown_to(&db, &[1, 2], &[1, 2], true, now + 6, 3);
        assert_eq!((noted(2), db.conn().total_changes() - before), (Some(now + 5), 1), "once");
    }

    /// The account's devices as a contact sees them, at `now`.
    fn seen_by_contact(db: &Db, now: u64) -> Vec<u8> {
        let dormancy = db.dormancy(&db.conn(), now).unwrap();
        roster_devices(&db.conn(), &[1; 16], Some(&dormancy)).unwrap().into_iter().map(|d| d.id).collect()
    }

    #[test]
    fn the_only_device_unopened_for_30_days_keeps_its_place_and_its_yos() {
        let now = 40 * D_DAY;
        let db = dormant_hub(0, now);
        account_of(&db, &[(pushed(1), 0)]);
        fetched_at(&db, 1, 10 * D_DAY);
        for day in [17, 25, 39] {
            assert_eq!(seen_by_contact(&db, day * D_DAY), [1], "day {day}");
            assert_eq!(yo_to(&db, &[1], day * D_DAY).unwrap(), [[1; 16]], "day {day}: stored for it");
        }
        assert_eq!(db.fetch_local(&[1; 16], 10).unwrap().len(), 3, "every Yo waits for it");
        assert_eq!(db.remove_dormant(now + 200 * D_DAY).wait().unwrap(), 0, "never removed");
    }

    #[test]
    fn beside_a_device_in_use_the_other_is_dormant_after_a_week_and_removed_after_90_days() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
        fetched_at(&db, 2, D_DAY);
        let used = |at: u64| fetched_at(&db, 1, at);
        used(6 * D_DAY);
        let day10 = 10 * D_DAY + D_HOUR;
        // Phone 2 last fetched on day 1, as far as the mesh knows: idle nine days later (`IDLE_HOURS`), phone 1 in use.
        assert_eq!(seen_by_contact(&db, 10 * D_DAY - 1), [1, 2]);
        assert_eq!(seen_by_contact(&db, day10), [1]);
        assert_eq!(yo_to(&db, &[1], day10).unwrap(), [[1; 16]], "senders write only to phone 1");
        assert_eq!(
            yo_to(&db, &[1, 2], day10).unwrap(),
            [[1; 16]],
            "an old sender's copy for phone 2 is dropped, not refused"
        );
        assert!(db.fetch_local(&[2; 16], 10).unwrap().is_empty(), "nothing stored for the dormant one");
        // Its own account's devices see both (the own lookup), a contact only phone 1.
        let own = db.lookup_for("yo", KIND_USER, &[1; 16], false, &[], Some(&[1; 16]), None).wait().unwrap().unwrap();
        assert_eq!(own.devices.len(), 2);
        // 90 days dormant from the first sweep that saw it, phone 1 in use all along: due, and hours later it goes.
        let due = day10 + dormant::REMOVED_HOURS * D_HOUR;
        used(day10);
        assert_eq!(db.remove_dormant(day10).wait().unwrap(), 0, "its sweep begins");
        used(due);
        assert_eq!(db.remove_dormant(due - 1).wait().unwrap(), 0);
        assert_eq!(db.remove_dormant(due).wait().unwrap(), 0, "due: it has some hours more");
        let removal = due + dormant::DUE_HOURS * D_HOUR;
        assert_eq!(db.remove_dormant(removal - 1).wait().unwrap(), 0);
        assert_eq!(db.remove_dormant(removal).wait().unwrap(), 1);
        assert!(db.is_gone(&[2; 16]).unwrap());
        assert_eq!(db.gone_reason(&[2; 16]).unwrap().as_deref(), Some(dormant::GONE_INACTIVE));
        assert!(db.device(&[1; 16]).unwrap().is_some());
        assert_eq!(seen_by_contact(&db, removal), [1]);
    }

    #[test]
    fn neither_of_two_unused_devices_is_dormant_and_one_wakes_when_the_other_stops() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
        fetched_at(&db, 1, D_DAY);
        fetched_at(&db, 2, 2 * D_DAY);
        // Both unused for weeks: none dormant, both get every Yo.
        let day30 = 30 * D_DAY;
        assert_eq!(seen_by_contact(&db, day30), [1, 2]);
        assert_eq!(yo_to(&db, &[1, 2], day30).unwrap(), [[1; 16], [2; 16]]);
        // Phone 1 used again: phone 2 is dormant beside it; phone 1 left unused a week more: phone 2 is back.
        fetched_at(&db, 1, day30);
        assert_eq!(seen_by_contact(&db, day30 + D_HOUR), [1]);
        let later = day30 + dormant::IDLE_HOURS * D_HOUR + D_HOUR;
        assert_eq!(seen_by_contact(&db, later), [1, 2], "the account keeps all its devices listed");
        assert_eq!(yo_to(&db, &[1, 2], later).unwrap(), [[1; 16], [2; 16]]);
        assert_eq!(db.remove_dormant(later + 1000 * D_DAY).wait().unwrap(), 0, "nothing removed without one in use");
    }

    #[test]
    fn a_fetch_of_any_kind_counts_and_wakes_a_dormant_device() {
        let db = dormant_hub(0, 0);
        let now = crate::now_ms();
        account_of(&db, &[(pushed(1), now - 30 * D_DAY), (pushed(2), now - 30 * D_DAY)]);
        fetched_at(&db, 1, now - D_HOUR);
        fetched_at(&db, 2, now - 20 * D_DAY);
        assert_eq!(seen_by_contact(&db, now), [1]);
        // Its notification extension's fetch on a push is a fetch like the app's (GET /v1/inbox): it wakes.
        db.fetch(&[2; 16], 10).wait().unwrap();
        let last: i64 = db
            .conn()
            .query_row("SELECT last_at FROM device_fetched WHERE device_id = ?1", [[2u8; 16]], |r| r.get(0))
            .unwrap();
        assert!(last as u64 >= now, "the fetch noted");
        assert_eq!(seen_by_contact(&db, now + 1), [1, 2]);
        assert_eq!(yo_to(&db, &[1, 2], now + 1).unwrap(), [[1; 16], [2; 16]], "new Yos for it again");
    }

    #[test]
    fn a_registration_left_behind_without_push_is_dormant_after_48_hours_one_with_push_is_not() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (device(2), D_HOUR), (pushed(3), D_HOUR)]);
        fetched_at(&db, 1, 49 * D_HOUR);
        assert_eq!(seen_by_contact(&db, 48 * D_HOUR), [1, 2, 3]);
        assert_eq!(seen_by_contact(&db, 49 * D_HOUR), [1, 3], "never fetched, no push: dormant beside phone 1");
        // The same left behind before every member noted fetches: not "never fetched" (a release before may have
        // served its fetches), only an idle week from then.
        let early = dormant_hub(10 * D_HOUR, 0);
        account_of(&early, &[(pushed(1), 0), (device(2), D_HOUR)]);
        fetched_at(&early, 1, 60 * D_HOUR);
        assert_eq!(seen_by_contact(&early, 60 * D_HOUR), [1, 2]);
    }

    #[test]
    fn a_bots_devices_are_never_dormant() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (NewDevice { app: Some("yogpt/1".into()), ..device(2) }, 0)]);
        fetched_at(&db, 1, 100 * D_DAY);
        assert_eq!(seen_by_contact(&db, 100 * D_DAY), [1, 2]);
    }

    #[test]
    fn nobody_is_dormant_while_a_member_does_not_decide_it() {
        // No row (a release before in the mesh), or one not written for 3 hours (a node back on one): none.
        let db = Db::open(":memory:").unwrap();
        let mut db = db;
        db.add_devices = true;
        account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
        fetched_at(&db, 1, 100 * D_DAY);
        assert_eq!(seen_by_contact(&db, 100 * D_DAY), [1, 2]);
        db.run(
            "INSERT INTO node_dormant VALUES ('standalone', 'standalone', 0, ?1)",
            [100 * D_DAY as i64 - 4 * D_HOUR as i64],
        )
        .unwrap();
        assert_eq!(seen_by_contact(&db, 100 * D_DAY), [1, 2], "a stale row counts for nothing");
        db.run("UPDATE node_dormant SET at = ?1", [100 * D_DAY as i64]).unwrap();
        assert_eq!(seen_by_contact(&db, 100 * D_DAY), [1]);
    }

    #[test]
    fn a_dormant_devices_full_inbox_is_no_507_and_copies_only_for_it_are_dropped() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
        fetched_at(&db, 2, 0);
        // Phone 2 full before it went dormant.
        let full = Incoming {
            user: [1; 16],
            devices_hash: hash_of(&[1, 2]),
            from: None,
            copies: vec![(2, b"old")],
            shown: None,
            shared: None,
        };
        for _ in 0..3 {
            db.deliver(&[full_clone(&full)], 0, 3).wait().unwrap();
        }
        let now = 10 * D_DAY;
        fetched_at(&db, 1, now);
        let item = Incoming {
            user: [1; 16],
            devices_hash: hash_of(&[1, 2]),
            from: None,
            copies: copies([1, 2], b"yo"),
            shown: None,
            shared: None,
        };
        assert!(matches!(db.deliver(&[item], now, 3).wait().unwrap().remove(0), Delivered::Stored(w) if w.len() == 1));
        // A copy for the dormant one alone: done, nothing stored, no 507.
        let only = Incoming {
            user: [1; 16],
            devices_hash: hash_of(&[1, 2]),
            from: None,
            copies: vec![(2, b"x")],
            shown: None,
            shared: None,
        };
        assert!(matches!(db.deliver(&[only], now, 3).wait().unwrap().remove(0), Delivered::Stored(w) if w.is_empty()));
    }

    fn full_clone<'a>(item: &Incoming<'a>) -> Incoming<'a> {
        Incoming {
            user: item.user,
            devices_hash: item.devices_hash,
            from: item.from,
            copies: item.copies.clone(),
            shown: None,
            shared: None,
        }
    }

    #[test]
    fn a_contacts_lookup_takes_no_bundle_of_a_dormant_device() {
        let db = dormant_hub(0, 0);
        let now = crate::now_ms();
        account_of(&db, &[(pushed(1), now - 30 * D_DAY), (pushed(2), now - 30 * D_DAY)]);
        fetched_at(&db, 1, now - D_HOUR);
        let found = db.lookup_for("yo", KIND_USER, &[1; 16], true, &[], Some(&[9; 16]), None).wait().unwrap().unwrap();
        assert_eq!(found.devices.iter().map(|d| d.id).collect::<Vec<_>>(), [1]);
        assert_eq!(found.bundles.iter().map(|b| b.device_key).collect::<Vec<_>>(), [[1; 32]]);
        let own = db.lookup_for("yo", KIND_USER, &[1; 16], true, &[], Some(&[1; 16]), None).wait().unwrap().unwrap();
        assert_eq!(own.devices.len(), 2);
    }

    /// Asked after by its key, a dormant device is named: it wrote just now. No other dormant one with it, none that is
    /// removed, and it gets no copy and no bundle for that.
    #[test]
    fn a_dormant_device_asked_after_is_named_and_only_that() {
        let db = dormant_hub(0, 0);
        let now = crate::now_ms();
        account_of(&db, &[1, 2, 3].map(|n| (pushed(n), now - 30 * D_DAY)));
        fetched_at(&db, 1, now - D_HOUR);
        let named = |take: bool, after: Option<&Key>| {
            let found = db.lookup_for("yo", KIND_USER, &[1; 16], take, &[], Some(&[9; 16]), after);
            let found = found.wait().unwrap().unwrap();
            assert!(found.bundles.iter().all(|b| b.device_key == [1; 32]), "a dormant one's bundle");
            found.devices.iter().map(|d| d.id).collect::<Vec<_>>()
        };
        assert_eq!(named(false, None), [1]);
        assert_eq!(named(false, Some(&[2; 32])), [1, 2]);
        assert_eq!(named(false, Some(&[8; 32])), [1], "no device of theirs");
        assert_eq!(named(true, Some(&[2; 32])), [1], "bundles: as senders see them");
        assert_eq!(yo_to(&db, &[1, 2, 3], now).unwrap(), [[1; 16]], "no copy for it");
        assert!(matches!(db.leave(&[2; 16], now).wait().unwrap(), Write::Done(true)));
        assert_eq!(named(false, Some(&[2; 32])), [1], "removed");
    }

    #[test]
    fn an_app_deleted_beside_a_device_in_use_is_dormant_at_once_and_removed_after_a_week() {
        // APNs 410 Unregistered, FCM UNREGISTERED, UnifiedPush 404/410: `clear_push(.., deleted)` (push.rs, mail.rs).
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
        let gone = 3 * D_DAY;
        fetched_at(&db, 1, gone);
        fetched_at(&db, 2, gone - D_HOUR);
        db.clear_push(&[2; 16], &[2; 8], true, gone).wait().unwrap();
        assert_eq!(seen_by_contact(&db, gone), [1], "dormant at once");
        assert_eq!(db.remove_dormant(gone).wait().unwrap(), 0);
        fetched_at(&db, 1, gone + 7 * D_DAY);
        assert_eq!(db.remove_dormant(gone + 7 * D_DAY).wait().unwrap(), 0, "due a week after");
        assert_eq!(db.remove_dormant(gone + 7 * D_DAY + dormant::DUE_HOURS * D_HOUR).wait().unwrap(), 1, "removed");
        // The only device: its token goes, nothing else.
        let alone = dormant_hub(0, 0);
        account_of(&alone, &[(pushed(1), 0)]);
        fetched_at(&alone, 1, gone - D_HOUR);
        alone.clear_push(&[1; 16], &[1; 8], true, gone).wait().unwrap();
        assert_eq!(seen_by_contact(&alone, gone + D_DAY), [1]);
        assert_eq!(alone.remove_dormant(gone + 100 * D_DAY).wait().unwrap(), 0);
        // It fetches again and sets a new token: in use again.
        let back = dormant_hub(0, 0);
        account_of(&back, &[(pushed(1), 0), (pushed(2), 0)]);
        fetched_at(&back, 1, gone);
        back.clear_push(&[2; 16], &[2; 8], true, gone).wait().unwrap();
        fetched_at(&back, 2, gone + D_HOUR);
        assert_eq!(seen_by_contact(&back, gone + D_HOUR), [1, 2]);
        assert!(matches!(back.set_push(&[2; 16], 1, &[7; 8]).wait().unwrap(), Write::Done(())));
        assert_eq!(
            back.conn().query_row("SELECT count(*) FROM device_push_gone", [], |r| r.get::<_, i64>(0)).unwrap(),
            0
        );
        // A malformed token only goes: not dormant.
        let bad = dormant_hub(0, 0);
        account_of(&bad, &[(pushed(1), 0), (pushed(2), 0)]);
        fetched_at(&bad, 1, gone);
        fetched_at(&bad, 2, gone - D_HOUR);
        bad.clear_push(&[2; 16], &[2; 8], false, gone).wait().unwrap();
        assert_eq!(seen_by_contact(&bad, gone), [1, 2]);
    }

    #[test]
    fn a_device_whose_app_is_not_deleted_after_all_wakes_at_its_next_fetch() {
        let db = dormant_hub(0, 0);
        let now = crate::now_ms();
        account_of(&db, &[(pushed(1), now - D_DAY), (pushed(2), now - D_DAY)]);
        fetched_at(&db, 1, now - D_HOUR);
        // It fetched an hour ago (noted; not again for half a day), then its push service said "unregistered".
        fetched_at(&db, 2, now - D_HOUR);
        db.clear_push(&[2; 16], &[2; 8], true, now - 1000).wait().unwrap();
        assert_eq!(seen_by_contact(&db, now), [1]);
        db.fetch(&[2; 16], 10).wait().unwrap();
        assert_eq!(seen_by_contact(&db, now + 1000), [1, 2], "its fetch wakes it at once");
    }

    #[test]
    fn devices_of_accounts_that_interleave_are_removed_by_their_own_account() {
        let db = dormant_hub(0, 0);
        // Two accounts' devices whose ids alternate: 1 and 3 one account's, 2 and 4 the other's.
        for (n, user, key) in [(1, 1, 2), (2, 5, 6), (3, 1, 2), (4, 5, 6)] {
            let name = format!("user{user}");
            let w = db
                .register("yo", name.as_bytes(), &name, &[user; 16], &[key; 32], &pushed(n), &prekeys(1), 100, None, 0)
                .wait()
                .unwrap();
            assert!(matches!(w, Write::Done(_)));
            fetched_at(&db, n, 0);
        }
        let begin = dormant::IDLE_HOURS * D_HOUR;
        let due = begin + dormant::REMOVED_HOURS * D_HOUR;
        let end = due + dormant::DUE_HOURS * D_HOUR;
        for (at, removed) in [(begin, 0), (due, 0), (end, 2)] {
            fetched_at(&db, 1, at);
            fetched_at(&db, 2, at);
            assert_eq!(db.remove_dormant(at).wait().unwrap(), removed);
        }
        for (n, gone) in [(1, false), (2, false), (3, true), (4, true)] {
            assert_eq!(db.is_gone(&[n; 16]).unwrap(), gone, "device {n}");
        }
    }

    #[test]
    fn the_90_days_count_only_dormant_time_and_a_due_device_that_fetches_or_is_the_last_stays() {
        let begin = 100 * D_DAY;
        let due = begin + dormant::REMOVED_HOURS * D_HOUR;
        let end = due + dormant::DUE_HOURS * D_HOUR;
        let to_due = || {
            let db = dormant_hub(0, 0);
            account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
            // Both unused for 100 days (none dormant), then phone 1 is back: phone 2 is dormant from now.
            assert_eq!(db.remove_dormant(begin - 1).wait().unwrap(), 0);
            for at in [begin, due] {
                fetched_at(&db, 1, at);
                assert_eq!(db.remove_dormant(at).wait().unwrap(), 0, "its days idle beside an idle phone do not count");
            }
            db
        };
        // Due, it fetches: it stays, and its 90 days begin anew.
        let db = to_due();
        fetched_at(&db, 2, due + D_HOUR);
        assert_eq!(db.remove_dormant(end).wait().unwrap(), 0);
        assert_eq!(db.conn().query_row("SELECT count(*) FROM device_dormant", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        // Due, and phone 1 signs out: the last one stays.
        let db = to_due();
        assert!(matches!(db.leave(&[1; 16], due).wait().unwrap(), Write::Done(true)));
        assert_eq!(db.remove_dormant(end).wait().unwrap(), 0);
        // Due, and a member of a release before is back: nobody is dormant, the days begin anew.
        let db = to_due();
        db.run("DELETE FROM node_dormant", []).unwrap();
        assert_eq!(db.remove_dormant(end).wait().unwrap(), 0);
        assert_eq!(db.conn().query_row("SELECT count(*) FROM device_dormant", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        // Else it goes.
        assert_eq!(to_due().remove_dormant(end).wait().unwrap(), 1);
    }

    #[test]
    fn a_removal_by_key_leaves_another_device_with_its_number() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (pushed(2), 0)]);
        assert!(matches!(db.remove_own_device(&[1; 16], 2, Some(&[9; 32]), 1).wait().unwrap(), Write::Done(None)));
        assert!(db.device(&[2; 16]).unwrap().is_some());
        assert!(matches!(
            db.remove_own_device(&[1; 16], 2, Some(&[2; 32]), 1).wait().unwrap(),
            Write::Done(Some(true))
        ));
        assert!(db.is_gone(&[2; 16]).unwrap());
    }

    #[test]
    fn a_device_signing_out_leaves_its_account_but_not_as_the_last_one() {
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (device(2), 0)]);
        assert!(matches!(db.leave(&[2; 16], D_HOUR).wait().unwrap(), Write::Done(true)));
        assert!(db.is_gone(&[2; 16]).unwrap());
        assert!(matches!(db.leave(&[2; 16], D_HOUR).wait().unwrap(), Write::Refused(Conflict::DeviceGone)));
        assert!(matches!(db.leave(&[1; 16], D_HOUR).wait().unwrap(), Write::Done(false)), "the last one stays");
        assert!(db.device(&[1; 16]).unwrap().is_some());
    }

    #[test]
    fn a_cli_device_beside_a_phone_is_dormant_and_removed_a_cli_only_account_never() {
        let cli = |n| NewDevice { app: Some("cli/1".into()), ..device(n) };
        let db = dormant_hub(0, 0);
        account_of(&db, &[(pushed(1), 0), (cli(2), 0)]);
        fetched_at(&db, 2, D_HOUR);
        let week = D_HOUR + dormant::IDLE_HOURS * D_HOUR;
        fetched_at(&db, 1, week);
        assert_eq!(seen_by_contact(&db, week), [1]);
        let only = dormant_hub(0, 0);
        account_of(&only, &[(cli(1), 0), (cli(2), 0)]);
        fetched_at(&only, 1, D_HOUR);
        fetched_at(&only, 2, 2 * D_HOUR);
        assert_eq!(seen_by_contact(&only, 200 * D_DAY), [1, 2]);
        assert_eq!(only.remove_dormant(200 * D_DAY).wait().unwrap(), 0);
    }
}

#[cfg(test)]
mod node_number_tests {
    use super::Db;

    fn tag_of(db: &Db) -> u64 {
        let m = db.murm.as_ref().unwrap();
        let conn = m.read().unwrap();
        m.next_id(&conn).unwrap() & 1023
    }

    /// A node named other than hub-N gives its inbox ids its configured number, claims it in the mesh at its start
    /// and keeps it (again is no change); a hub-N node claims N.
    #[test]
    fn a_named_node_claims_its_number_and_its_ids_carry_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::test_mesh_named(dir.path(), "hub-fra", Some(8));
        assert_eq!(tag_of(&db), 8);
        assert_eq!(db.claim_number().unwrap(), None);
        assert_eq!(db.claim_number().unwrap(), None, "again: its own already");
        let row: (i64, String) =
            db.conn().query_row("SELECT number, node FROM node_number", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(row, (8, "hub-fra".to_owned()));
        let dir = tempfile::tempdir().unwrap();
        let old = Db::test_mesh_named(dir.path(), "hub-5", None);
        assert_eq!(tag_of(&old), 5);
        assert_eq!(old.claim_number().unwrap(), None);
    }

    /// A number another member holds (given twice, or once held by a node since gone) is refused: never two nodes
    /// with the same inbox ids, and never a number again.
    #[test]
    fn a_number_another_member_holds_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::test_mesh_named(dir.path(), "hub-nrt", Some(6));
        let m = db.murm.as_ref().unwrap();
        let held = crate::murmur::statement(
            "INSERT INTO node_number(number, node, member, at) VALUES (6, 'hub-6', '12345', 1)",
            &[],
        )
        .unwrap();
        m.wait(m.execute(held)).unwrap();
        let refused = db.claim_number().unwrap().expect("refused");
        assert!(refused.contains("node number 6 is hub-6's"), "{refused}");
    }

    #[test]
    fn names_and_numbers_are_checked() {
        use crate::murmur::Store;
        assert_eq!(Store::node_tag("hub-7", None).unwrap(), 7);
        assert_eq!(Store::node_tag("hub-7", Some(7)).unwrap(), 7);
        assert_eq!(Store::node_tag("hub-fra", Some(8)).unwrap(), 8);
        assert!(Store::node_tag("hub-7", Some(8)).unwrap_err().to_string().contains("its name says 7"));
        assert!(Store::node_tag("hub-fra", None).unwrap_err().to_string().contains("needs its node_number"));
        assert!(Store::node_tag("hub-fra", Some(1024)).unwrap_err().to_string().contains("0 through 1023"));
        assert!(Store::node_tag("hub-07", None).is_err());
    }
}
