//! The Oy server (spec 4): it holds no content key, and the route that carries messages never learns a sender. One
//! network serves several apps, each with accounts of its own, told apart by configuration only (`apps`).
//!
//! `router` is the map of every route; each module serves one part of the spec: `account` (4.1, 4.2, 4.3, 2.4),
//! `mail` (3.2, 4.2), `groups` (3.4), `blobs` (4.3), `support` and `admin` (the operator). `request` holds what all
//! routes share: signatures (4.1) and limits (4.1).

mod account;
mod admin;
mod answer_time;
pub mod apps;
mod attest;
pub mod backup;
pub mod blobs;
pub mod certificate;
mod colo;
pub mod config;
pub mod db;
mod diag;
pub mod error;
mod group_send;
pub mod groups;
pub mod killswitch;
pub mod limiter;
mod link;
mod mail;
pub mod migration;
mod murmur;
pub mod names;
pub mod ohttp;
pub mod ops;
pub mod push;
mod relay;
mod request;
pub mod runner;
pub mod service_keys;
pub mod services;
mod support;
mod vault;
pub mod webpush;
mod yo_store;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::HeaderMap;
use axum::middleware::from_fn_with_state;
use axum::response::IntoResponse;
use axum::routing::{any, delete, get, post, put};
use axum::Router;
use config::Config;
use db::Db;
use limiter::{Limiter, Places, ReplayCache};
use mail::Delivery;
use oyip::{net::api, net::limits, DeviceId, UserId};
use request::{admit, off_workers, too_old, Hubs, DAY, DAY_MS, MINUTE};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

pub use mail::INBOX_AT_ONCE;
pub use request::READING_AT_ONCE;

// The in-file tests use these through `super::*`.
#[cfg(test)]
use {
    axum::http::StatusCode,
    bytes::Bytes,
    db::Delivered,
    db::{NewDevice, Write},
    request::{held, Signed},
    std::time::Duration,
};

const RTT_KINDS: [&str; 20] = [
    "rtt-eu-0",
    "rtt-eu-1",
    "rtt-eu-2",
    "rtt-eu-3",
    "rtt-eu-4",
    "rtt-am-0",
    "rtt-am-1",
    "rtt-am-2",
    "rtt-am-3",
    "rtt-am-4",
    "rtt-as-0",
    "rtt-as-1",
    "rtt-as-2",
    "rtt-as-3",
    "rtt-as-4",
    "rtt-other-0",
    "rtt-other-1",
    "rtt-other-2",
    "rtt-other-3",
    "rtt-other-4",
];

/// What the hub counts per minute, without any identifier (`events`, spec 1).
#[derive(Clone, Copy)]
pub(crate) enum Event {
    /// A Yo accepted into an inbox.
    YoIn,
    /// A Yo a person's device fetched and acknowledged (one per device).
    YoOut,
    /// A blob uploaded.
    MediaIn,
    /// A blob fetched, each fetch handed on to its end.
    MediaOut,
    /// A group created.
    GroupCreate,
    /// A Yo accepted into a bot's inbox (every device of the recipient a bot's, `db::is_bot`). Who sent it the
    /// hub does not know (sealed), so a bot's Yo to a person is a `yo-in`.
    YoInBot,
    /// The bytes of the blobs uploaded (counted with each `MediaIn`).
    MediaInBytes,
    /// A Yo acknowledged by a device within a second of its being accepted (`latency`).
    Latency1s,
    /// Within five seconds.
    Latency5s,
    /// Within a minute.
    Latency60s,
    /// Later than a day (before the finer buckets, `Latency10m` to `Latency24h`: later than a minute).
    LatencySlow,
    /// A push the service took (APNs or FCM answered 200).
    PushOk,
    /// A push that failed (an error answer, or none); a dead token is `PushTokenRejected`, not this.
    PushFail,
    /// Every answer to a request, and those of a class: 4xx but 429, 429 apart, 5xx.
    Http,
    Http4xx,
    Http429,
    Http5xx,
    /// An account deleted (by its device, or by the operator).
    AccountGone,
    /// A Yo from the server's own services (loopback, `Hub::own_service`) or a bot account (`Config::bots`): the
    /// operator's bots, out of `yo-in` and the live strip (a stopgap).
    BotYo,
    /// A blob a bot account uploaded, out of `media-in` (also counted per bot, `bot-media:LABEL`).
    BotMedia,
    /// A push folded into a later one by a device's window (1 s, 10 s): not sent of its own.
    PushFolded,
    /// A push folded into a later one by the backlog pacing (a device with more than `push_backlog` waiting).
    PushPaced,
    /// An app's crash report (each report's `count`), per minute as the other events.
    Crash,
    /// An app's error report (each report's `count`), counted like `Crash`.
    Error,
    /// A Yo a bot's device (`db::is_bot`) fetched and acknowledged, out of `yo-out` (like `yo-in-bot` of `yo-in`).
    YoOutBot,
    /// Acknowledged within ten minutes (later than a minute), within an hour, six hours, a day; later is `LatencySlow`.
    Latency10m,
    Latency1h,
    Latency6h,
    Latency24h,
    /// A request served inside OHTTP (each also in `Http`): their share of all.
    Ohttp,
    /// A device asked for the vault (spec 2.6) and was not shown it: its build before `vault_min_build`.
    VaultNotOffered,
    /// A device reported its vault migration done (`POST /v1/vault/report`): the vault made, checked to open.
    VaultMigrated,
    /// A device reported its vault migration failed (each reason in the diagnostics, domain `vault`).
    VaultFailed,
    /// A push token the service called dead (410, `Unregistered`, `BadDeviceToken`, `DeviceTokenNotForTopic`, …) or
    /// one malformed here: forgotten (each service and reason in the diagnostics, domain `push`, as expected).
    PushTokenRejected,
    /// A request through the proxy whose data centre (`CF-Ray`) is missing or not in `colo`'s list: no `Oy-Relay`, no
    /// distance (spec 4.1 Relay). Its code is in the `colo` counts; `dev/colos.py` adds it.
    RelayColoUnknown,
    /// A message to several accounts taken (`POST /v1/group-send`), and the accounts it named.
    GroupSend,
    GroupSendAccounts,
    /// Accounts of one given back, by why: other devices, a build that does not read the form, no room or too much
    /// lately, no such account, not stored this time.
    GroupBackDevices,
    GroupBackOld,
    GroupBackFull,
    GroupBackUnknown,
    GroupBackLater,
    /// Envelopes nobody fetched in time, deleted: those of `message`, and rows of `group_message`.
    Expired,
    GroupExpired,
    /// A delivery to one account on a group send token, said to be shown: a group's message gone the way of before. An
    /// indication, no share of all.
    GroupAlone,
}

impl Event {
    /// The kinds as stored, in the order of the variants.
    const KINDS: [&str; 45] = [
        "yo-in",
        "yo-out",
        "media-in",
        "media-out",
        "group-create",
        "yo-in-bot",
        "media-in-bytes",
        "latency-1s",
        "latency-5s",
        "latency-60s",
        "latency-slow",
        "push-ok",
        "push-fail",
        "http",
        "http-4xx",
        "http-429",
        "http-5xx",
        "account-gone",
        "bot-yo",
        "bot-media",
        "push-folded",
        "push-paced",
        "crash",
        "error",
        "yo-out-bot",
        "latency-10m",
        "latency-1h",
        "latency-6h",
        "latency-24h",
        "ohttp",
        "vault-not-offered",
        "vault-migrated",
        "vault-failed",
        "push-token-rejected",
        "relay-colo-unknown",
        "group-send",
        "group-send-accounts",
        "group-back-devices",
        "group-back-old",
        "group-back-full",
        "group-back-unknown",
        "group-back-later",
        "expired",
        "group-expired",
        "group-alone",
    ];

    /// The latency bucket of a Yo acknowledged `ms` after it was accepted.
    pub(crate) fn latency(ms: u64) -> Event {
        match ms {
            0..1_000 => Event::Latency1s,
            1_000..5_000 => Event::Latency5s,
            5_000..60_000 => Event::Latency60s,
            60_000..600_000 => Event::Latency10m,
            600_000..3_600_000 => Event::Latency1h,
            3_600_000..21_600_000 => Event::Latency6h,
            21_600_000..86_400_000 => Event::Latency24h,
            _ => Event::LatencySlow,
        }
    }

    /// The class of an answer's status, beside `Http` (which counts them all).
    pub(crate) fn http(status: u16) -> Option<Event> {
        match status {
            429 => Some(Event::Http429),
            400..=428 | 430..=499 => Some(Event::Http4xx),
            500..=599 => Some(Event::Http5xx),
            _ => None,
        }
    }
}

/// Reads the apps' configuration again (`Hub::set_reloader`).
type Reloader = Box<dyn Fn() -> Result<Vec<config::AppConfig>, String> + Send + Sync>;

pub struct Hub {
    config: Config,
    /// Oblivious HTTP (spec 4.1), with its keys configured.
    ohttp: Option<ohttp::Gateway>,
    db: Arc<Db>,
    blobs: Arc<blobs::Blobs>,
    /// The apps it serves (`apps`): swapped whole by a reload, never changed in place.
    apps: std::sync::RwLock<Arc<apps::Apps>>,
    /// Their push requests go through this (tests record them).
    push_transport: Arc<dyn push::Transport>,
    /// Reads the apps' configuration again (`oy reload`): set by whoever started the hub from a file.
    reloader: std::sync::OnceLock<Reloader>,
    /// Held by a reload from its check to its last write: two at once never leave one's apps served and the other's
    /// noted.
    reloading: Mutex<()>,
    /// To the writer, which stores deliveries in group commits (`mail::writer`).
    deliveries: Vec<std::sync::mpsc::SyncSender<Delivery>>,
    /// The bytes of the deliveries waiting for the writer (`mail::QUEUED_BYTES` at most).
    pub(crate) queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    /// Events since the last flush, a count per kind only (1): flushed to the minute buffer and hourly summaries.
    events: [AtomicU64; Event::KINDS.len()],
    /// The blobs each bot account (`Config::bots`, in its order) uploaded since the last flush: `bot-media:LABEL`.
    bot_media: Vec<AtomicU64>,
    /// The `5xx` answers since the last flush by why (`error::REASONS`, in its order): `http-5xx:REASON`.
    failed: [AtomicU64; error::REASONS.len()],
    rtt: [AtomicU64; RTT_KINDS.len()],
    /// This node's answer times since the last flush, per kind of request (`answer_time`).
    pub(crate) answer: answer_time::Recorder,
    /// The requests since the last flush per Cloudflare data centre they came in through (`CF-Ray`'s suffix):
    /// counts only, where the mesh's users reach it.
    pub(crate) colos: Mutex<std::collections::HashMap<String, u64>>,
    /// The nodes that may be named as the relay (spec 4.1 Relay), kept by `keep_relays`.
    pub(crate) relays: relay::Relays,
    /// Each Yo (`yo-in`, `media-in`; bots left out) the moment it is counted, for the operator's live strip
    /// (`/v1/admin/live`): its kind only, nothing of who. Bounded: a stream that falls behind skips what it missed.
    live: tokio::sync::broadcast::Sender<Event>,
    /// Set when the hub shuts down: the live streams end, so a graceful shutdown does not wait for them.
    closing: tokio::sync::watch::Sender<bool>,
    /// Why the hub stopped serving on its own: its Murmur node stopped (`murmur::fault`). Every request is `503`
    /// from then on and `serve` ends with this error.
    halted: std::sync::OnceLock<std::io::Error>,
    /// Each device's last push and the one held for the end of its window (spec 4.2, `mail::Pushes`).
    pushes: Mutex<mail::Pushes>,
    /// Pushes APNs refused for now that wait to go again (`mail::push`): past these a refused one is given up.
    pushes_again: Arc<Semaphore>,
    /// Deliveries whose dormant devices' copies are looked at (`Hub::settle`), so many at once.
    settling: Arc<Semaphore>,
    /// Devices whose push token is looked for again after a Yo (`mail::Hub::push_late`).
    late_tokens: Mutex<mail::LateTokens>,
    /// Long polls waiting for mail, by device; in order, for `mail::Hub::ask_for_waiting` to go through them in parts.
    waiting: Mutex<std::collections::BTreeMap<DeviceId, Arc<mail::Poll>>>,
    /// What the other members hold of devices' envelopes, per device, from the last ask (`mail::Others`).
    others: Mutex<mail::OthersCache>,
    /// What each device's last `split=1` fetch handed out, and when: its `split=2` leaves those out (`mail::Handed`).
    handed: Mutex<HashMap<DeviceId, (std::time::Instant, std::collections::HashSet<u64>)>>,
    /// Inbox requests under way, by device (`INBOX_AT_ONCE`).
    fetching: Arc<Places>,
    /// The name rules, compiled (names.rs).
    name_rules: names::Cache,
    limiter: Limiter,
    replay: ReplayCache,
    /// The database disk's last answer (`db_room`): when (ms), and whether it was too full.
    disk_asked: AtomicU64,
    disk_full: AtomicBool,
    /// Places for work off the async workers (`Hub::blocking`).
    blocking: Arc<Semaphore>,
    /// Requests whose small body is being read and handled at once (`admit`).
    reading: Arc<Semaphore>,
    /// Those under way by address (`Limits::reading_per_ip`).
    reading_by_ip: Arc<Places>,
    /// How far tests move the clock of sender certificates and of envelopes' arrival.
    shifted_ms: AtomicI64,
    /// The services this node runs (spec 4.5): set by `serve` on a node of a mesh.
    pub(crate) services: std::sync::OnceLock<Arc<services::Services>>,
}

/// Yos a live stream may fall behind by before it skips them (`Hub::live`).
/// How long requests under way may take to finish once the hub stops (a deploy). What lives in memory only is lost on
/// a stop, by design: rate limits and counters, the replay caches, the minute's event counts not yet written.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(10);
/// During a stop: how long a node of a mesh with other voters may go without a majority answering it (the leader) or
/// without hearing the leader (a follower) before the stop stops waiting on the mesh (`Hub::cut_off`). Murmur's
/// heartbeat comes every 650 ms, so a mesh that answers stays well under it; longer, the other voters stop too (every
/// hub stopped at once).
const CUT_OFF_ON_STOP: std::time::Duration = std::time::Duration::from_millis(1200);
const LIVE_QUEUE: usize = 256;

/// Threads for blocking work, in each of the hub's two runtimes.
pub(crate) const BLOCKING_THREADS: usize = 64;

/// How long one of them waits for more work. They take turns, so as many stay as work comes in this time.
const BLOCKING_THREAD_IDLE: std::time::Duration = std::time::Duration::from_millis(500);

/// A runtime of the hub.
pub fn runtime() -> tokio::runtime::Builder {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all().max_blocking_threads(BLOCKING_THREADS).thread_keep_alive(BLOCKING_THREAD_IDLE);
    runtime
}

/// Blocking work at once (`Hub::blocking`): the database is one connection, more would only wait for it.
const BLOCKING_AT_ONCE: usize = 32;

std::thread_local! {
    /// This thread runs what `Hub::blocking` was given, on one of its places.
    static PLACED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// How many deliveries wait at once for the mesh's word on dormant devices (`Hub::settling`).
const SETTLING: usize = 256;
/// How long a dormant device's copy is kept before it is taken back (`Hub::settle`): longer than a fetch that wakes it
/// takes to be in the mesh.
const KEPT_FOR_WAKING: std::time::Duration = std::time::Duration::from_secs(5);
/// How many refused pushes wait at once to go again (`Hub::pushes_again`).
const PUSHES_AGAIN: usize = 4096;

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// Why a hub did not start, and whether starting again could change that.
#[derive(Debug)]
pub struct StartFailure {
    pub message: String,
    /// Murmur refused this node for good (`murmur::refused_for_good`): the operator has to act, a restart cannot.
    pub for_good: bool,
}

impl From<String> for StartFailure {
    fn from(message: String) -> Self {
        Self { message, for_good: false }
    }
}

/// The exit status for systemd: 78 (EX_CONFIG, `RestartPreventExitStatus=78` in the units) when Murmur refused the
/// node for good, else `otherwise`, which systemd restarts.
pub fn exit_status(error: &std::io::Error, otherwise: i32) -> i32 {
    if murmur::refused_for_good(error) {
        78
    } else {
        otherwise
    }
}

/// How often the hub asks its Murmur node whether it stopped on its own (`murmur::fault`).
const FAULT_CHECK: std::time::Duration = std::time::Duration::from_millis(500);

/// How often the data dir's Murmur runs are recorded beside it (`murmur::record_runs`): the most a restored copy can
/// be younger than the ledger and pass.
const RUNS_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// How often owed cleanups are retried (`Db::settle_cleanups`): a local query when nothing is owed.
const CLEANUP_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// What becomes of the messages `oy group-send-back` keeps. `oy-deploy` says the same (steps.py `KEPT_STAYS`).
const KEPT_STAYS: &str = " (they stay in the hubs' tables and come once every hub has this release again and the app reads \
                          them; until then remove no hub and restore no backup under the older release, and stay there no \
                          longer than envelopes are kept)";

/// A hub's minute. YO_MINUTE_MS: a shorter one for the tests (the counters' flushes, local and into the mesh); never set
/// on a hub.
fn minute() -> std::time::Duration {
    let short = std::env::var("YO_MINUTE_MS").ok().and_then(|ms| ms.parse().ok());
    short.map_or(MINUTE, std::time::Duration::from_millis)
}

impl Hub {
    pub fn new(config: Config, push_transport: Arc<dyn push::Transport>) -> Result<Arc<Self>, String> {
        Self::open(config, push_transport).map_err(|failure| failure.message)
    }

    /// `new`, telling a refusal for good apart (`StartFailure::for_good`).
    pub fn open(config: Config, push_transport: Arc<dyn push::Transport>) -> Result<Arc<Self>, StartFailure> {
        let db = Db::configured(&config).map_err(|e| StartFailure {
            for_good: murmur::is_refused_for_good(&e),
            message: format!("database: {e}"),
        })?;
        let db = Arc::new(db);
        if !config.reserved.is_empty() {
            for app in &config.apps {
                let reserve = db.add_reserved(&app.name, &config.reserved, now_ms());
                match &db.murm {
                    Some(store) => store.wait(reserve),
                    None => futures_executor::block_on(reserve),
                }
                .map_err(|e| format!("database: {e}"))?;
            }
        }
        let apps = apps::Apps::build(&config.apps, push_transport.clone(), None, config.limits.request_hour_ms)?;
        db.set_linking(config.apps.iter().filter(|app| app.add_devices).map(|app| app.name.clone()));
        let blobs = blobs::Blobs::open(&config.blobs).map_err(|e| format!("{}: {e}", config.blobs.dir.display()))?;
        // What a crash left under way: fetches (given back) and blobs whose file was being moved into place.
        for blob in db.recover_blobs().map_err(|e| format!("database: {e}"))? {
            blobs.remove(&blob);
        }
        // Each Murmur recipient stays on one FIFO writer, including its pending-limit checks.
        let writers = if db.murm.is_some() { 4 } else { 1 };
        let (deliveries, queues): (Vec<_>, Vec<_>) =
            (0..writers).map(|_| std::sync::mpsc::sync_channel(mail::QUEUED / writers)).unzip();
        let gateway = ohttp::Gateway::new(&config.ohttp_keys, &config.ohttp_pq_keys)?;
        let hub = Arc::new(Hub {
            ohttp: gateway,
            db,
            blobs: Arc::new(blobs),
            apps: std::sync::RwLock::new(Arc::new(apps)),
            push_transport,
            reloader: std::sync::OnceLock::new(),
            reloading: Mutex::default(),
            deliveries,
            queued_bytes: Arc::default(),
            events: std::array::from_fn(|_| AtomicU64::new(0)),
            failed: Default::default(),
            rtt: Default::default(),
            answer: Default::default(),
            colos: Mutex::default(),
            relays: Default::default(),
            bot_media: config.bots.iter().map(|_| AtomicU64::new(0)).collect(),
            live: tokio::sync::broadcast::channel(LIVE_QUEUE).0,
            closing: tokio::sync::watch::channel(false).0,
            halted: std::sync::OnceLock::new(),
            pushes: Mutex::default(),
            pushes_again: Arc::new(Semaphore::new(PUSHES_AGAIN)),
            settling: Arc::new(Semaphore::new(SETTLING)),
            late_tokens: Mutex::default(),
            waiting: Mutex::default(),
            others: Mutex::default(),
            handed: Mutex::default(),
            fetching: Arc::default(),
            name_rules: names::Cache::default(),
            limiter: Limiter::default(),
            replay: ReplayCache::default(),
            disk_asked: AtomicU64::new(0),
            disk_full: AtomicBool::new(false),
            blocking: Arc::new(Semaphore::new(BLOCKING_AT_ONCE)),
            reading: Arc::new(Semaphore::new(READING_AT_ONCE)),
            reading_by_ip: Arc::default(),
            shifted_ms: AtomicI64::new(0),
            services: std::sync::OnceLock::new(),
            config,
        });
        if let Some(store) = &hub.db.murm {
            store.watch_blob_acks().map_err(|e| format!("blob acknowledgements: {e}"))?;
            store.watch_inbox_notes();
            for table in ["message", "group_message", "group_body"] {
                let mut rows = store.handle.subscribe(table);
                let weak = Arc::downgrade(&hub);
                store.spawn(async move {
                    loop {
                        let event = rows.recv().await;
                        let Some(hub) = weak.upgrade() else { break };
                        match event {
                            Ok(event) if event.kind == ::murmur::RowEventKind::Inserted => hub.wake_inserted(event),
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                let waiting = hub.waiting.lock().unwrap_or_else(PoisonError::into_inner);
                                for notify in waiting.values() {
                                    notify.notify_waiters();
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                });
            }
        }
        // The writer ends with the hub: when the last sender of its queue goes.
        for queue in queues.into_iter().filter(|_| hub.config.mail_enabled) {
            let (db, woken) = (hub.db.clone(), Arc::downgrade(&hub));
            let queued = hub.queued_bytes.clone();
            std::thread::Builder::new()
                .name("oy-writer".into())
                .spawn(move || mail::writer(db, queue, woken, queued))
                .map_err(|e| format!("writer: {e}"))?;
        }
        Ok(hub)
    }

    /// `oy group-send-back`, before this node goes back to a release that does not know messages to several accounts:
    /// the mesh takes none until its next start (`group_look`), and all that wait, at whichever node, become ordinary
    /// envelopes; all but those of a device whose app does not read them, which would acknowledge them unread: they
    /// stay for the next release that has them (`Store::unshare`). Safe to repeat; done once two passes in a row,
    /// further apart than the others need to hear of it, find none at all to make one and nobody is in the way. One at
    /// a time in the mesh (db/way_back.rs), for the operator's sake: two at once lose nothing either.
    pub(crate) async fn go_back(self: &Arc<Self>) -> std::io::Result<String> {
        self.go_back_after(minute() + std::time::Duration::from_secs(5)).await
    }

    /// `go_back`, `told` between the last message taken and the first made an ordinary envelope: what is made one goes by
    /// the build each device's last fetch named. Told of an older one, a node writes it at once, or failing that with its
    /// next minute; once none are taken no node writes a newer (`Db::build_rows`).
    pub(crate) async fn go_back_after(self: &Arc<Self>, told: std::time::Duration) -> std::io::Result<String> {
        let store = self.db.murm.as_ref().ok_or_else(|| std::io::Error::other("no mesh: nothing waits"))?;
        store.no_yo_store().await?;
        let run = self.db.begin_way_back().await?;
        // Kept beside it: a pass over many rows takes longer than it holds.
        let other = async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                if let Ok(Some(other)) = self.db.keep_way_back(&run).await {
                    return other;
                }
            }
        };
        let done = tokio::select! {
            done = self.send_back(store, told) => done,
            other = other => Err(std::io::Error::other(format!("{other} goes on with it, this one ran out: not all here"))),
        };
        // Not let go: it runs out.
        let _ = self.db.end_way_back(&run).await;
        done
    }

    async fn send_back(self: &Arc<Self>, store: &murmur::Store, told: std::time::Duration) -> std::io::Result<String> {
        store.sharing.go_back();
        // With the first builds: who may be handed what is made here goes by them, whatever the file says later.
        let noted = self.blocking(|hub| hub.note_first_builds().and_then(|()| hub.db.note_features())).await;
        noted.map_err(|_| std::io::Error::other("stopping"))?.map_err(std::io::Error::other)?;
        store.fresh().await.and_then(|()| store.note_stop()).map_err(std::io::Error::other)?;
        // One that was away goes on with what it had taken, its clock may have stood still with it: no pass counts
        // until everyone has answered for as long as that may take.
        let settles = told.min(db::shared::TAKEN_FOR + std::time::Duration::from_secs(5));
        let (began, mut calm) = (std::time::Instant::now(), std::time::Instant::now());
        while began.elapsed() < told {
            tokio::time::sleep(told.min(std::time::Duration::from_secs(2))).await;
            if store.anyone_away() {
                calm = std::time::Instant::now() + settles;
            }
        }
        // Given up once so long nothing came of it: more than a node needs that was started again.
        let most = (2 * told).max(std::time::Duration::from_secs(10));
        let (mut made, mut kept, mut none, mut last) = (0, 0, 0, String::new());
        let mut moved = std::time::Instant::now();
        while none > 0 || moved.elapsed() < most {
            // By what the mesh knows of each device's build now.
            let pass = match store.fresh().await {
                Ok(()) => store.unshare().await,
                Err(error) => Err(error),
            };
            let others = store.in_the_way().await.unwrap_or_else(|error| vec![error.to_string()]);
            if pass.is_err() || !others.is_empty() {
                calm = std::time::Instant::now() + settles;
            }
            let calm = std::time::Instant::now() >= calm;
            match pass {
                Ok(pass) => {
                    kept = pass.kept;
                    made += pass.made;
                    if pass.made > 0 {
                        moved = std::time::Instant::now();
                    }
                    let open = pass.made + pass.stay + pass.gone + pass.hidden + others.len();
                    none = if open == 0 && calm { none + 1 } else { 0 };
                    last = match (pass.stay, pass.gone) {
                        (0, 0) if pass.hidden > 0 => format!(
                            "{} were deleted, and a node still had them (one that comes with each pass: it does not take \
                             the delete)",
                            pass.hidden
                        ),
                        (0, 0) if others.is_empty() && !calm => "a node was away until just now".to_owned(),
                        (0, 0) => String::new(),
                        (0, gone) => format!(
                            "{gone} were found, but gone when asked for again (one that comes with each pass: a \
                             node that leaves or runs a release before knows of its delete)"
                        ),
                        (stay, _) => format!("{stay} stay: {}", pass.why),
                    };
                }
                Err(error) => (none, last) = (0, error.to_string()),
            }
            for other in others {
                last += if last.is_empty() { "" } else { "; " };
                last += &other;
            }
            if none == 2 {
                store.sweep_bodies(self.clock_ms(), false).await.map_err(std::io::Error::other)?;
                store.no_yo_store().await?;
                let remains = store.remains_said().map_err(std::io::Error::other)?;
                let stays = if kept == 0 { "" } else { KEPT_STAYS };
                return Ok(format!(
                    "ok: {made} waiting messages are ordinary ones now, {kept} kept for devices on an app that cannot read them{stays}; \
                     none taken until oy starts again\n{remains}"
                ));
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        Err(std::io::Error::other(format!("{made} made ordinary ones, but not all: {last}; run it again")))
    }

    /// An envelope came to this node: the long polls of its device answer. For a body of several accounts' message, those
    /// of the devices whose rows were here before it. Not one that is not handed it (`shared::Reads`): it would answer
    /// with nothing and ask again at once.
    fn wake_inserted(&self, event: ::murmur::RowEvent) {
        if let Some(store) = self.db.murm.as_ref().filter(|_| event.table != "message") {
            store.sharing.look.start();
        }
        let devices: Vec<(DeviceId, i64)> = if event.table == "group_body" {
            // Most come before any row: nothing waits for them.
            if self.waiting.lock().unwrap_or_else(PoisonError::into_inner).is_empty() {
                return;
            }
            let Some(store) = &self.db.murm else { return };
            match store.waiting_for_body(&event.id, &self.db.conn()) {
                Ok(devices) => devices,
                Err(error) => return eprintln!("oy: whom a message to several accounts came for: {error}"),
            }
        } else {
            let (mut device, mut least, mut made) = (None, 0, false);
            for (name, value) in event.columns {
                match (name.as_str(), value) {
                    ("device", ::murmur::Value::Text(d)) => device = blobs::unhex(&d),
                    ("least", ::murmur::Value::Integer(n)) => least = n,
                    ("envelope", ::murmur::Value::Text(e)) => made = matches!(e.as_bytes(), [b'I', b'g'..=b'v', ..]),
                    _ => {}
                }
            }
            if made {
                let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(poll) = device.and_then(|device| waiting.get(&device)).filter(|poll| poll.reads().made) {
                    poll.notify_waiters();
                }
                return;
            }
            device.map(|device| (device, least)).into_iter().collect()
        };
        let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        for (device, least) in devices {
            if let Some(poll) = waiting.get(&device).filter(|poll| least <= poll.reads().rows) {
                poll.notify_waiters();
            }
        }
    }

    /// Every route (spec 4.1). Standalone database routes use blocking workers. Cluster routes await mesh I/O.
    pub fn router(self: &Arc<Self>) -> Router {
        let mut optional = Router::new();
        if self.config.support_enabled {
            optional = optional
                .route(api::HELP_MESSAGES, get(support::get_messages).post(support::post_message))
                .route(api::HELP_READ, post(support::post_read))
                .route(api::HELP_REPORT, post(support::post_report));
        }
        if self.config.diag_enabled {
            optional =
                optional.route(api::HELP_CRASH, post(diag::post_crash)).route(api::HELP_ERROR, post(diag::post_error));
        }
        if self.config.mail_enabled {
            optional = optional
                .route(api::INBOX_ACK, post(mail::post_ack))
                .route(api::INBOX_MISSED, delete(mail::delete_missed));
        }
        let synchronous = optional
            .route(api::REGISTER, post(account::post_register))
            .route("/v1/username/{name}", get(account::get_username))
            .route(api::PREKEYS, put(account::put_prekeys))
            .route(api::ATTEST_CHALLENGE, get(attest::challenge))
            .route(api::ATTEST, post(attest::submit))
            .route(api::LOOKUP, post(account::post_lookup))
            .route(api::CERTIFICATE, get(account::get_certificate))
            .route(api::PUSH, put(account::put_push))
            .route(api::BOT, put(account::put_bot))
            .route(api::LINK, post(link::post_link))
            .route("/v1/link/{id}", put(link::put_link))
            .route(api::DEVICES, get(account::get_devices))
            .route(api::DEVICE_SELF, delete(account::delete_own_device))
            .route("/v1/devices/{n}", delete(account::delete_device))
            .route(api::ACCESS_KEY, put(account::put_access_key))
            .route(api::ACCESS_KEY_EARLIER, put(account::put_earlier_key))
            .route(api::ACCOUNT, delete(account::delete_account))
            .route(api::STORAGE, get(account::get_storage).put(account::put_storage))
            .route(api::STORAGE_PAGES, put(account::put_storage_pages))
            .route("/v1/storage/pages/{since}", get(account::get_storage_pages))
            .route(api::BACKUP, put(account::put_backup).post(account::post_backup).delete(vault::delete_backup))
            .route("/v1/backup/{id}", get(account::get_backup))
            .route(api::GROUP_AUTH, get(groups::get_group_auth))
            .route(api::GROUP_CREDENTIAL, post(groups::post_group_credential))
            // No key any more: iOS builds take its `200` for "the hub answers" (spec 4.4, kept now).
            .route("/.well-known/yo-hub-key", get(|| async {}))
            .route(api::TRUST_ROOT_PATH, get(trust_root))
            .route(api::ZK_PARAMS_PATH, get(zk_params))
            .route(api::FEATURES_PATH, get(features))
            // The vault (spec 2.6): each answers `404` unless the app has it on.
            .route(oyip::net::vault::VAULT, get(vault::get_vault).put(vault::put_vault))
            .route(oyip::net::vault::VAULT_MAILBOX, put(vault::put_mailbox))
            .route(oyip::net::vault::VAULT_ADMIT, post(vault::post_admit))
            .route(oyip::net::vault::VAULT_PASSWORD, put(vault::put_password))
            .route("/v1/door/{id}", get(vault::get_door))
            .route(oyip::net::vault::VAULT_REPORT, post(vault::post_report))
            .merge(admin::routes(self))
            .route_layer(from_fn_with_state(self.clone(), off_workers))
            .route_layer(from_fn_with_state(self.clone(), admit));
        let group_routes = Router::new()
            .route("/v1/groups/{id}", put(groups::put_group).post(groups::post_group))
            .route_layer(from_fn_with_state(self.clone(), off_workers))
            .route_layer(from_fn_with_state(self.clone(), admit))
            .layer(DefaultBodyLimit::max(limits::MAX_GROUP_BODY));
        let delivering = Router::new()
            .route("/v1/inbox/{user}", post(mail::post_envelope))
            .route(api::GROUP_SEND, post(group_send::post_group_send))
            .route_layer(from_fn_with_state(self.clone(), admit))
            .layer(DefaultBodyLimit::max(limits::MAX_DELIVERY_BODY));
        let mut router = Router::new()
            .route("/", get(|| async { axum::response::Html(include_str!("index.html")) }))
            .route("/v1/link/{id}", get(link::get_link))
            .route("/v1/link/{id}/key", get(link::get_link_key))
            // The services' catalog for the apps (spec 4.5), from memory.
            .route(api::SERVICES, get(services::get_catalog))
            .route("/v1/services/{logo}", get(services::get_logo))
            .route(
                "/v1/blobs/{id}",
                put(blobs::put_blob).get(blobs::get_blob).delete(blobs::delete_blob).post(blobs::close_blob),
            )
            // A web call to a service (spec 4.5): its node's instance answers it.
            .route(
                "/v1/svc/{name}/hook/{*rest}",
                any(services::hook_route).layer(DefaultBodyLimit::max(services::HOOK_BODY_MAX)),
            )
            .merge(synchronous)
            .merge(group_routes)
            .merge(admin::live_route(self));
        if self.config.mail_enabled {
            router = router.merge(delivering).route(api::INBOX, get(mail::get_inbox));
        }
        // Which apps may make passkeys for this domain (spec 2.4): every app's iOS ids, as configured now.
        router = router.route("/.well-known/apple-app-site-association", get(apple_app_site_association));
        if let Some(statements) = self.config.asset_links.clone() {
            router = router.route("/.well-known/assetlinks.json", get(move || async move { axum::Json(statements) }));
        }
        let inner = router
            .layer(from_fn_with_state(self.clone(), too_old))
            .layer(from_fn_with_state(self.clone(), ohttp::refuse_direct))
            .layer(axum::middleware::from_fn(ohttp::mark_inside))
            .layer(from_fn_with_state(self.clone(), request::counted))
            .layer(from_fn_with_state(self.clone(), request::halted))
            .layer(DefaultBodyLimit::max(limits::MAX_BODY))
            .with_state(self.clone());
        // Oblivious HTTP (spec 4.1): wrapped requests served by the routes above, their keys, and ticket transfers.
        let (hub, served) = (self.clone(), inner.clone());
        let wrapped = move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                            phone: Option<axum::Extension<answer_time::Phone>>,
                            headers: HeaderMap,
                            body: bytes::Bytes| {
            ohttp::post(hub.clone(), served.clone(), peer, headers, body, phone.map(|p| p.0))
        };
        let (hub, served) = (self.clone(), inner.clone());
        let transfer = move |Path(ticket): Path<String>, request: axum::extract::Request| {
            ohttp::transfer(hub.clone(), served.clone(), ticket, request)
        };
        let hub = self.clone();
        let keys = move || {
            let configs = hub.ohttp.as_ref().map(|g| g.configs().to_vec());
            async move {
                match configs {
                    Some(configs) => ([(CONTENT_TYPE, api::OHTTP_KEYS_TYPE)], configs).into_response(),
                    None => axum::http::StatusCode::NOT_FOUND.into_response(),
                }
            }
        };
        let mut router = inner
            .route(api::OHTTP, post(wrapped).layer(DefaultBodyLimit::max(limits::MAX_OHTTP_REQUEST)))
            .route(api::OHTTP_KEYS_PATH, get(keys))
            .route(
                &format!("{}/{{ticket}}", api::TICKETS),
                put(transfer.clone()).get(transfer).layer(DefaultBodyLimit::disable()),
            );
        if self.config.killswitch_enabled {
            router = router.layer(axum::middleware::from_fn(killswitch::admit));
        }
        // The services' API host (spec 4.5): `/NAME/…` there is that service's web call, nothing else answers. Around
        // the whole router, so its path is rewritten before routing (a router's own layers run after it).
        let rewrite = from_fn_with_state(self.clone(), services::api_host);
        let router = Router::new().fallback_service(tower::Layer::layer(&rewrite, router));
        // Outermost: phone → node on every request's arrival, the OHTTP ones too.
        router
            .layer(from_fn_with_state(self.clone(), request::relay))
            .layer(from_fn_with_state(self.clone(), request::phone))
    }

    /// The live stream alone for the live socket (`Config::live_socket`): `GET /v1/admin/live` without the admin
    /// token; every other path and method `404`.
    pub fn live_socket_router(self: &Arc<Self>) -> Router {
        async fn only_live(
            mut request: axum::extract::Request,
            next: axum::middleware::Next,
        ) -> axum::response::Response {
            if request.method() != axum::http::Method::GET || request.uri().path() != "/v1/admin/live" {
                return axum::http::StatusCode::NOT_FOUND.into_response();
            }
            request.extensions_mut().insert(admin::Socket);
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 0))));
            next.run(request).await
        }
        self.router().layer(axum::middleware::from_fn(only_live))
    }

    /// The admin routes for the local admin socket (`Config::admin_socket`): no admin token, every other path `404`.
    /// Who may connect is the socket's file permissions' business; the requests count as from this machine.
    pub fn admin_socket_router(self: &Arc<Self>) -> Router {
        async fn only_admin(
            mut request: axum::extract::Request,
            next: axum::middleware::Next,
        ) -> axum::response::Response {
            if !request.uri().path().starts_with("/v1/admin/") {
                return axum::http::StatusCode::NOT_FOUND.into_response();
            }
            request.extensions_mut().insert(admin::Socket);
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 0))));
            next.run(request).await
        }
        self.router().layer(axum::middleware::from_fn(only_admin))
    }

    /// Serves until `shutdown` resolves; cleans up meanwhile.
    pub async fn serve(
        self: Arc<Self>,
        listener: tokio::net::TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let pruner = tokio::spawn(self.clone().every_minute());
        // The services (spec 4.5): on a node of a mesh, started and watched until the hub closes.
        let supervisor = match services::Services::new(&self, self.config.services.clone()) {
            Some(services) if self.services.set(services.clone()).is_ok() => {
                Some(tokio::spawn(services.supervise(self.closing.subscribe())))
            }
            _ => None,
        };
        let watcher = self.db.murm.is_some().then(|| tokio::spawn(self.clone().watch_node()));
        let asker = self.db.murm.is_some().then(|| tokio::spawn(self.clone().ask_for_waiting()));
        // The nearest node's host on the answers (spec 4.1 Relay): this node's own checked and noted every minute.
        let relayer = Some(tokio::spawn(self.clone().keep_relays()));
        // A recent read point for the deliveries (`mail::READ_POINT_AGE`): no round trip to the leader in a send.
        let keeper = self.db.murm.is_some().then(|| {
            let hub = self.clone();
            tokio::spawn(async move {
                if let Some(store) = &hub.db.murm {
                    store.keep_read_point(mail::READ_POINT_EVERY).await;
                }
            })
        });
        let app = self.router().into_make_service_with_connect_info::<SocketAddr>();
        let hub = self.clone();
        let mut halted = self.closing.subscribe();
        let shutdown = async move {
            // The caller's signal, or the hub halting on its own (`halt`).
            tokio::select! {
                _ = shutdown => {}
                _ = halted.wait_for(|closing| *closing) => {}
            }
            hub.closing.send_replace(true);
        };
        // Once closing: no new connections, long-polls answer at once (`get_inbox`), requests under way get
        // STOP_GRACE to finish; whatever is still open then (a slow upload) is cut.
        let mut closed = self.closing.subscribe();
        let mut cut = self.closing.subscribe();
        let served = tokio::select! {
            served = axum::serve(listener, app).with_graceful_shutdown(shutdown) => served,
            // Every hub stopped at once: a request under way waits for a majority that no longer answers, until its
            // own bound (a read point's 5 s); cut at once, as a crash would, and the apps send again.
            quiet = async {
                let _ = cut.wait_for(|closing| *closing).await;
                self.until_cut_off(false).await
            } => {
                eprintln!("oy: requests still open cut: {}", quiet);
                Ok(())
            }
            _ = async {
                let _ = closed.wait_for(|closing| *closing).await;
                tokio::time::sleep(STOP_GRACE).await;
            } => {
                eprintln!("oy: requests still open after {}s, cut", STOP_GRACE.as_secs());
                Ok(())
            }
        };
        pruner.abort();
        if let Some(supervisor) = supervisor {
            // It stops the instances once the hub closes; it is given the time to.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(15), supervisor).await;
        }
        for task in [watcher, asker, keeper, relayer].into_iter().flatten() {
            task.abort();
        }
        match self.halted.get() {
            Some(fault) => Err(std::io::Error::new(fault.kind(), fault.to_string())),
            None => served,
        }
    }

    /// Before a planned stop (SIGTERM: systemctl stop or restart, oy-deploy update): this hub's node, if it leads,
    /// hands leadership over first, while the hub still serves, so that the mesh writes on without an election.
    /// One that does not come about in time leaves the stop as before: the others elect.
    /// When the other voters stop too (every hub stopped at once: `Hub::cut_off`), no voter can take over: the
    /// handoff ends then, not at its bound. Whether leadership was handed over.
    pub async fn hand_off_on_stop(&self) -> bool {
        let Some(store) = &self.db.murm else { return false };
        tokio::select! {
            said = crate::ops::hand_off_leadership(store) => match said {
                Ok(said) if said.starts_with("ok: leadership") => {
                    eprintln!("oy: {said}");
                    true
                }
                Ok(_) => false,
                Err(error) => {
                    eprintln!("oy: stopping as the leader without a handoff ({error}): the others elect");
                    false
                }
            },
            // Only while it still leads: midway through a handoff it leads no more and has not heard the next yet.
            quiet = self.until_cut_off(true) => {
                eprintln!("oy: stopping as the leader without a handoff ({quiet}): the others elect");
                false
            }
        }
    }

    /// The last of a stop, once nothing is served any more: the Murmur node ends in order (it saves what it heard of the
    /// others and takes deleted envelopes that still lie in their table out), not with the process. At most
    /// `NODE_STOP`: what did not get done, the next start does.
    pub async fn stop_node(&self) {
        const NODE_STOP: std::time::Duration = std::time::Duration::from_secs(5);
        let Some(store) = &self.db.murm else { return };
        match tokio::time::timeout(NODE_STOP, store.handle.stop()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("oy: Murmur node stop: {error}"),
            Err(_) => {
                eprintln!("oy: the Murmur node did not stop in {} s: ended with the process", NODE_STOP.as_secs())
            }
        }
    }

    /// Whether this hub's node, in a mesh with other voters, has gone longer than `CUT_OFF_ON_STOP` without a
    /// majority answering it (it leads) or without hearing the leader (it follows; not with `leading`), and so why.
    /// `None` while the mesh answers in time, before it ever answered (`leader_heard` unknown: the stop keeps its
    /// bounds), and with no other voter (a mesh of one decides alone).
    fn cut_off(&self, leading: bool) -> Option<String> {
        let store = self.db.murm.as_ref()?;
        let node = &store.handle;
        if !node.members().iter().any(|m| m.voter && m.id != node.id()) {
            return None;
        }
        let leads = node.leader() == Some(node.id());
        if leading && !leads {
            return None;
        }
        let heard = node.sync_progress().leader_heard.filter(|heard| *heard > CUT_OFF_ON_STOP)?;
        Some(if leads {
            format!("no other voter answered for {} ms: they stop too", heard.as_millis())
        } else {
            format!("the leader not heard for {} ms", heard.as_millis())
        })
    }

    /// Once `cut_off` (`leading`: as the leader): why. Never on a hub without Murmur, or while the mesh answers.
    async fn until_cut_off(&self, leading: bool) -> String {
        if self.db.murm.is_none() {
            return std::future::pending().await;
        }
        loop {
            if let Some(why) = self.cut_off(leading) {
                return why;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Stops serving for good: every request is `503`, `serve` ends with `fault`. The first fault counts.
    pub(crate) fn halt(&self, fault: std::io::Error) {
        eprintln!("oy: Murmur node stopped: {fault}");
        let _ = self.halted.set(fault);
        self.closing.send_replace(true);
    }

    pub(crate) fn halted(&self) -> bool {
        self.halted.get().is_some()
    }

    /// While serving with Murmur: halts once the node stopped on its own, and settles owed cleanups.
    async fn watch_node(self: Arc<Self>) {
        let Some(store) = &self.db.murm else { return };
        let mut fault = tokio::time::interval(FAULT_CHECK);
        let mut cleanup = tokio::time::interval(CLEANUP_EVERY);
        let mut runs = tokio::time::interval(RUNS_EVERY);
        loop {
            tokio::select! {
                _ = runs.tick() => {
                    // The ledger a start checks the data dir against (`murmur::record_runs`).
                    let dir = store.data_dir.clone();
                    match tokio::task::spawn_blocking(move || murmur::record_runs(&dir)).await {
                        Ok(Err(error)) => eprintln!("oy: recording the data dir's runs: {error}"),
                        Err(error) => eprintln!("oy: recording the data dir's runs: {error}"),
                        Ok(Ok(())) => {}
                    }
                    if let Err(error) = store.keep_yo_store().await {
                        eprintln!("oy: whether envelopes lie in append.db here, for the other hubs: {error}");
                    }
                }
                _ = fault.tick() => {
                    if let Some(error) = murmur::fault(&store.handle) {
                        self.halt(error);
                        return;
                    }
                }
                _ = cleanup.tick() => {
                    if let Err(error) = self.db.settle_cleanups().await {
                        eprintln!("oy: cleanups: {error}");
                    }
                }
            }
        }
    }

    async fn every_minute(self: Arc<Self>) {
        let mut every = tokio::time::interval(minute());
        let mut minutes = 0u64;
        let mut sampled = None;
        let mut mesh_full = None;
        // YO_MESH_STATS=0: none into the mesh (the tests: a node as one of an older release); never set on a hub.
        let mesh_stats = std::env::var("YO_MESH_STATS").map_or(true, |v| v != "0");
        loop {
            every.tick().await;
            self.replay.forget_expired(now_ms());
            if let Err(error) = self.db.clear_expired_links(self.clock_ms()).await {
                eprintln!("oy: expired links left for later: {error}");
            }
            if let Some(gateway) = &self.ohttp {
                gateway.forget_expired(self.clock_ms());
            }
            self.forget_pushes(std::time::Instant::now());
            // The minute's events, a count per kind (nothing of who or what): the operator's page.
            if let Ok(Err(error)) = self.blocking(|hub| hub.flush_events(now_ms())).await {
                eprintln!("oy: flush events: {error}");
            }
            // This node's counters and reports into the mesh's tables (db/mesh_stat.rs): one batch, the whole span
            // at start and every hour. Failing (no leader now) is "later": the next minute writes what still differs.
            let hour = now_ms() / 3_600_000;
            if !mesh_stats {
            } else if let Err(error) = self.db.flush_mesh(now_ms(), mesh_full != Some(hour)).await {
                eprintln!("oy: mesh statistics: {error}");
            } else {
                mesh_full = Some(hour);
            }
            // The levels, once an hour at its first minute: counts only, the operator's page.
            if sampled != Some(hour) {
                match self.blocking(|hub| hub.db.sample_levels(now_ms(), false)).await {
                    Ok(Ok(())) => sampled = Some(hour),
                    Ok(Err(error)) => eprintln!("oy: levels: {error}"),
                    Err(_) => {}
                }
            }
            // The ways to the other members' stray rows set up before a fetch needs one (`Store::warm_queries`), every
            // minute: a member that joined since gets one within a minute.
            {
                let hub = self.clone();
                tokio::spawn(async move {
                    if let Some(store) = &hub.db.murm {
                        store.warm_queries().await;
                    }
                });
            }
            if let Ok(Err(error)) = self.blocking(|hub| hub.note_first_builds()).await {
                eprintln!("oy: the first builds that read messages to several accounts: {error}");
            }
            // The bodies of messages to several accounts that everyone has (db/shared.rs), beside the minute's work.
            {
                let (hub, every) = (self.clone(), minutes.is_multiple_of(60));
                tokio::spawn(async move {
                    if let Some(store) = &hub.db.murm {
                        if let Err(error) = store.sweep_bodies(hub.clock_ms(), every).await {
                            eprintln!("oy: bodies of messages to several accounts stay for the next round: {error}");
                        }
                    }
                });
            }
            if minutes.is_multiple_of(60) {
                // This release's features, again every hour (`node_feature`: one that stops writing stops counting).
                if minutes > 0 {
                    if let Ok(Err(error)) = self.blocking(|hub| hub.db.note_features()).await {
                        eprintln!("oy: node features: {error}");
                    }
                    // Its number, again: held by another member meanwhile (an operator's mistake), it gives no more ids.
                    match self.blocking(|hub| hub.db.claim_number()).await {
                        Ok(Ok(Some(refused))) => {
                            eprintln!("oy: refused: {refused}");
                            std::process::exit(78);
                        }
                        Ok(Err(error)) => eprintln!("oy: claiming the node number in the mesh: {error}"),
                        _ => {}
                    }
                }
                // Devices dormant long enough beside one in use go (db/dormant.rs; the leader decides).
                match self.db.remove_dormant(now_ms()).await {
                    Ok(0) => {}
                    Ok(n) => eprintln!("oy: {n} dormant devices removed"),
                    Err(error) => eprintln!("oy: removing dormant devices: {error}"),
                }
                self.limiter.forget_idle(DAY);
                for app in self.apps().iter() {
                    app.requests.forget_full(self.clock_ms());
                }
                // Off the request threads: the sweep lists every blob file.
                let hub = self.clone();
                match tokio::task::spawn_blocking(move || hub.prune(now_ms())).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => eprintln!("oy: prune: {error}"),
                    Err(error) => eprintln!("oy: prune: {error}"),
                }
            }
            minutes += 1;
        }
    }

    /// One more event of a kind, counted in memory until the next minute's flush.
    pub(crate) fn count(&self, event: Event, n: u64) {
        self.events[event as usize].fetch_add(n, Ordering::Relaxed);
        if matches!(event, Event::YoIn | Event::YoInBot | Event::BotYo | Event::MediaIn | Event::BotMedia)
            && self.live.receiver_count() > 0
        {
            for _ in 0..n.min(LIVE_QUEUE as u64) {
                let _ = self.live.send(event);
            }
        }
    }

    /// Yos acknowledged at `now`, accepted at `accepted` (ms): `yo-out` (a bot device's `yo-out-bot`), and how long
    /// each took in latency buckets (people's devices only).
    pub(crate) fn count_acked(&self, accepted: &[u64], now: u64, bot: bool) {
        if bot {
            self.count(Event::YoOutBot, accepted.len() as u64);
            return;
        }
        self.count(Event::YoOut, accepted.len() as u64);
        for at in accepted {
            self.count(Event::latency(now.saturating_sub(*at)), 1);
        }
    }

    /// A blob of `size` bytes uploaded by `user`: one more `media-in`, and its bytes into `media-in-bytes`; a bot
    /// account's into `bot-media` and its own `bot-media:LABEL` instead.
    pub(crate) fn count_upload(&self, user: &UserId, size: u64) {
        if let Some(bot) = self.bot(user) {
            self.count(Event::BotMedia, 1);
            self.bot_media[bot].fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.count(Event::MediaIn, 1);
        self.count(Event::MediaInBytes, size);
    }

    /// The apps it serves now.
    pub fn apps(&self) -> Arc<apps::Apps> {
        self.apps.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The app of that name: `404` none such, `410` one disabled.
    pub(crate) fn app(&self, name: &str) -> error::Res<Arc<apps::App>> {
        use axum::http::StatusCode;
        let apps = self.apps();
        let Some(app) = apps.get(name) else {
            // One another node of the mesh serves (its [apps.*] newer than ours, a reload under way): "later".
            // One that cannot be told now is "later" too, never "none such" (a client gives that up).
            if self.db.murm.is_some() && self.db.app_known_in_mesh(name).unwrap_or(true) {
                return Err(error::failed(StatusCode::SERVICE_UNAVAILABLE, "app-unknown"));
            }
            return Err(error::refuse(StatusCode::NOT_FOUND));
        };
        match app.config.disabled {
            true => Err(error::refuse(StatusCode::GONE)),
            false => Ok(app.clone()),
        }
    }

    /// The app a request names (`Yo-App: APP/PLATFORM/BUILD`); `yo` for one that names none (apps from before).
    pub(crate) fn request_app(&self, headers: &HeaderMap) -> error::Res<Arc<apps::App>> {
        let name = request::named_app(headers).and_then(|(name, _, _)| name).unwrap_or(config::DEFAULT_APP);
        self.app(name)
    }

    /// Reads the apps' configuration again and serves it from the next request on (`oy reload`). Refused, the old one
    /// stays: a configuration that does not check, or one without an app that has accounts. On a blocking thread: it
    /// waits for the leader of the mesh, and the hub's runtime, one thread on a server with one CPU, serves meanwhile
    /// and may be what reads the leader's answer.
    pub async fn reload_apps(self: &Arc<Self>) -> Result<String, String> {
        let reloaded = self.blocking(|hub| {
            let reload = hub.reloader.get().ok_or("this hub was not started from a configuration file")?;
            // Read in turn too: of two reloads at once none puts back what it read before the other.
            let one = hub.reloading.lock().unwrap_or_else(PoisonError::into_inner);
            hub.serve_apps(reload()?, &one)
        });
        reloaded.await.unwrap_or_else(|_| Err("the reload broke off: run `oy reload` again".into()))
    }

    /// Serves `configs` from the next request on (`reload_apps`, tests).
    pub fn set_apps(&self, configs: Vec<config::AppConfig>) -> Result<String, String> {
        let one = self.reloading.lock().unwrap_or_else(PoisonError::into_inner);
        self.serve_apps(configs, &one)
    }

    /// `set_apps`, one at a time: `_one` is `reloading` held.
    fn serve_apps(
        &self,
        configs: Vec<config::AppConfig>,
        _one: &std::sync::MutexGuard<'_, ()>,
    ) -> Result<String, String> {
        let before = self.apps();
        let apps = apps::Apps::build(
            &configs,
            self.push_transport.clone(),
            Some(&before),
            self.config.limits.request_hour_ms,
        )?;
        for gone in before.names().into_iter().filter(|name| apps.get(name).is_none()) {
            if self.db.accounts_of(gone).map_err(|e| e.to_string())? > 0 {
                return Err(format!("app {gone} has accounts: disable it (disabled = true), never remove it"));
            }
        }
        let digest = apps.digest().to_owned();
        // Written before anything is served by it: failed, the reload is refused and the old apps stay whole.
        self.db
            .set_blob_limits(&db::most_blob_quota(configs.iter().map(|app| &app.limits)))
            .map_err(|error| format!("the mesh's upload limits: {error}: nothing changed"))?;
        let names: Vec<String> = apps.names().into_iter().map(str::to_owned).collect();
        *self.apps.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(apps);
        self.db.set_linking(configs.iter().filter(|app| app.add_devices).map(|app| app.name.clone()));
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        self.note_first_builds().and_then(|()| self.db.note_apps(&names, &digest)).map_err(|error| {
            format!("apps {digest} served here, but not noted in the mesh ({error}): run `oy reload` again")
        })?;
        Ok(digest)
    }

    /// Notes the apps this node serves in the mesh (`Db::note_apps`): at start, and by every reload.
    pub fn note_apps(&self) -> rusqlite::Result<()> {
        let apps = self.apps();
        self.note_first_builds()?;
        self.db.note_apps(&apps.names(), apps.digest())
    }

    /// The first builds of each app's section into the mesh, where they differ, and the mesh's into memory.
    fn note_first_builds(&self) -> rusqlite::Result<()> {
        let section = |app: &Arc<apps::App>| Some((app.name().to_owned(), app.config.group_send.clone()?));
        self.db.note_first_builds(&self.apps().iter().filter_map(section).collect())
    }

    /// Claims this node's number in the mesh (`Db::claim_number`): `Some(why)` when another member holds it.
    pub fn claim_number(&self) -> rusqlite::Result<Option<String>> {
        self.db.claim_number()
    }

    /// How `reload_apps` reads the configuration again.
    pub fn set_reloader(&self, reload: impl Fn() -> Result<Vec<config::AppConfig>, String> + Send + Sync + 'static) {
        let _ = self.reloader.set(Box::new(reload));
    }

    /// Which of the operator's bot accounts `user` is (`Config::bots`): no limits per device or user, counted apart.
    pub(crate) fn bot(&self, user: &UserId) -> Option<usize> {
        self.config.bots.iter().position(|(_, id)| id == user)
    }

    /// Counts a `5xx` by why. True for a reason's first since the last flush: worth a line in the log, so an outage
    /// writes a few a minute, not one a request.
    pub(crate) fn count_failed(&self, reason: error::Reason) -> bool {
        self.failed[reason.0].fetch_add(1, Ordering::Relaxed) == 0
    }

    pub(crate) fn count_rtt(&self, continent: usize, bucket: u8) {
        self.rtt[continent * 5 + usize::from(bucket)].fetch_add(1, Ordering::Relaxed);
    }

    /// The events counted since the last flush into the live strip's minute and the hourly summaries.
    pub fn flush_events(&self, now: u64) -> rusqlite::Result<()> {
        let bots: Vec<_> = self.config.bots.iter().map(|(label, _)| format!("bot-media:{label}")).collect();
        let failed = error::REASONS.map(|reason| format!("http-5xx:{reason}"));
        let counts: Vec<(&str, u64)> = Event::KINDS
            .iter()
            .copied()
            .zip(&self.events)
            .chain(bots.iter().map(String::as_str).zip(&self.bot_media))
            .chain(failed.iter().map(String::as_str).zip(&self.failed))
            .chain(RTT_KINDS.into_iter().zip(&self.rtt))
            .map(|(kind, n)| (kind, n.swap(0, Ordering::Relaxed)))
            .filter(|(_, n)| *n > 0)
            .collect();
        // Deliveries per hour count every Yo, a bot's too.
        let delivered: u64 = counts
            .iter()
            .filter(|(kind, _)| [Event::YoIn, Event::YoInBot].iter().any(|e| *kind == Event::KINDS[*e as usize]))
            .map(|(_, n)| n)
            .sum();
        if delivered > 0 {
            self.db.count_deliveries(now, delivered)?;
        }
        self.db.count_events(now, &counts)?;
        let times = self.answer.take();
        if !times.is_empty() {
            self.db.add_answer_times(now, &times)?;
        }
        let colos: Vec<(String, u64)> =
            std::mem::take(&mut *self.colos.lock().unwrap_or_else(PoisonError::into_inner)).into_iter().collect();
        if !colos.is_empty() {
            self.db.count_colos(now, &colos)?;
        }
        Ok(())
    }

    /// The hourly cleanup at `now`: envelopes past their time (4.1), blobs past theirs and files no blob owns (4.3);
    /// each app's by its own retention.
    pub fn prune(&self, now: u64) -> rusqlite::Result<()> {
        let apps = self.apps();
        let envelope_days = |app: &apps::App| app.config.limits.envelope_ttl_days * DAY_MS;
        let blob_days = |app: &apps::App| app.config.limits.blob_ttl_days * DAY_MS;
        let envelopes: Vec<(&str, u64)> = apps.iter().map(|app| (app.name(), envelope_days(app))).collect();
        let blobs: Vec<(&str, u64)> = apps.iter().map(|app| (app.name(), blob_days(app))).collect();
        let pruned = self.db.prune(now, &envelopes);
        if let Some(store) = &self.db.murm {
            for (event, expired) in [Event::Expired, Event::GroupExpired].into_iter().zip(&store.expired) {
                self.count(event, expired.swap(0, Ordering::Relaxed));
            }
        }
        pruned?;
        for blob in self.db.prune_blobs(now, &blobs)? {
            self.blobs.remove(&blob);
        }
        match self.blobs.sweep(&self.db) {
            Ok(0) => {}
            Ok(n) => eprintln!("oy: {n} stray blob files removed"),
            Err(error) => eprintln!("oy: blob sweep in {}: {error}", self.blobs.dir().display()),
        }
        Ok(())
    }

    /// What should never be (`Db::audit`), and blobs whose file is missing: for tests and the operator; reads only.
    pub fn audit(&self) -> rusqlite::Result<Vec<(&'static str, i64)>> {
        let mut failed = self.db.audit()?;
        if self.db.murm.is_none() {
            let missing = self.db.blob_ids()?.into_iter().filter(|blob| !self.blobs.has(blob)).count() as i64;
            if missing > 0 {
                failed.push(("blobs without their file", missing));
            }
        }
        Ok(failed)
    }

    /// Murmur node handle when running in Murmur storage mode (for status, invites and tests).
    pub fn murmur(&self) -> Option<&::murmur::Node> {
        self.db.murm.as_ref().map(|s| &s.handle)
    }

    /// Devices with a long poll waiting, and with inbox requests under way: for tests and the operator.
    pub fn under_way(&self) -> (usize, usize) {
        let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner).len();
        (waiting, self.fetching.lock().unwrap_or_else(PoisonError::into_inner).len())
    }

    /// How many devices name each build (`Yo-App`'s `PLATFORM/BUILD`; "" for none): for tests and the operator.
    pub fn builds(&self) -> rusqlite::Result<Vec<(String, i64)>> {
        self.db.apps()
    }

    /// For tests: the clock of sender certificates and of envelopes' arrival moved by `ms` (days gone by, or back).
    pub fn shift_clock(&self, ms: i64) {
        self.shifted_ms.store(ms, Ordering::Relaxed);
    }

    /// For tests: every device number that went may be given again, as days later.
    pub fn numbers_rested(&self) {
        self.db.numbers_rested();
    }

    /// The hub's clock as tests move it (`shift_clock`), ms.
    fn clock_ms(&self) -> u64 {
        now_ms().saturating_add_signed(self.shifted_ms.load(Ordering::Relaxed))
    }

    /// Runs `f` on a blocking thread, `BLOCKING_AT_ONCE` at most; it runs to its end even if the request is cut off.
    /// Asked for by what has a place already (a handler under `off_workers`), it runs without a second one: with every
    /// place held so, all would wait for each other for good.
    async fn blocking<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Hub) -> T + Send + 'static,
    ) -> error::Res<T> {
        use axum::http::StatusCode;
        let place = match PLACED.get() {
            true => {
                static SAID: std::sync::Once = std::sync::Once::new();
                SAID.call_once(|| {
                    eprintln!("oy: a handler on a blocking place asked for another (a bug, no harm done)")
                });
                None
            }
            false => {
                let place = self.blocking.clone().acquire_owned().await;
                Some(place.map_err(|_| error::failed(StatusCode::SERVICE_UNAVAILABLE, "leaving"))?)
            }
        };
        let hub = self.clone();
        let done = tokio::task::spawn_blocking(move || {
            // The thread serves others after this, also if `f` panics.
            struct Placed;
            impl Drop for Placed {
                fn drop(&mut self) {
                    PLACED.set(false);
                }
            }
            let _place = (place, Placed);
            PLACED.set(true);
            f(&hub)
        });
        done.await.map_err(|_| error::failed(StatusCode::INTERNAL_SERVER_ERROR, "internal"))
    }
}

// ---- the keys apps pin: for tools, apps ship their own copies ----

/// `GET /.well-known/yo-trust-root` (spec 4.1): the network's, one for every app.
async fn trust_root(State(hub): Hubs) -> Vec<u8> {
    let apps = hub.apps();
    let root = apps.iter().next().map(|app| app.signer.root().to_vec());
    root.unwrap_or_default()
}

/// `GET /.well-known/yo-hub`: what this hub offers the app the request names, so its apps show linking only where it
/// works (spec 2.5); and the apps it serves.
async fn features(State(hub): Hubs, headers: HeaderMap) -> error::Res<axum::Json<serde_json::Value>> {
    let app = hub.request_app(&headers)?;
    let apps = hub.apps();
    let mut features = serde_json::json!({
        "link": app.config.add_devices,
        "apps": apps.names(),
        // The most members of a group (spec 3.4): clients from before it know 20 only, and do not read this.
        "group_size": hub.group_size(&app)?,
    });
    // Named only where it is on and offered (spec 2.6), to a build it is shown to (`vault_min_build`); with
    // `vault_enforce` once the old path is off.
    // `vault_enforce` also while new migrations are paused: the devices that hold a vault go by it.
    if hub.group_send(&app)?.is_some() {
        features["group_send"] = true.into();
    }
    if vault::seen(&app, &headers) {
        if app.config.vault_offer {
            features["vault"] = true.into();
        }
        if app.config.vault_enforce {
            features["vault_enforce"] = true.into();
        }
    }
    Ok(axum::Json(features))
}

/// `GET` the zkgroup public params (spec 3.4) of the app the request names.
async fn zk_params(State(hub): Hubs, headers: HeaderMap) -> error::Res<Vec<u8>> {
    Ok(hub.request_app(&headers)?.zk.public().to_vec())
}

/// `GET /.well-known/apple-app-site-association`: every app's iOS ids may make passkeys for this domain.
async fn apple_app_site_association(State(hub): Hubs) -> axum::response::Response {
    let ids: Vec<String> = hub.apps().iter().flat_map(|app| app.config.apple_app_ids.clone()).collect();
    if ids.is_empty() {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    }
    let file = serde_json::json!({ "webcredentials": { "apps": ids } }).to_string();
    ([(CONTENT_TYPE, "application/json")], file).into_response()
}

#[cfg(test)]
trait TestWait: std::future::Future + Sized {
    fn wait(self) -> Self::Output {
        futures_executor::block_on(self)
    }
}
#[cfg(test)]
impl<F: std::future::Future> TestWait for F {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestWait;

    #[tokio::test]
    async fn core_routes_work_with_all_modules_disabled() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let config = {
            let mut c = Config {
                mail_enabled: false,
                push_enabled: false,
                support_enabled: false,
                diag_enabled: false,
                killswitch_enabled: false,
                ..Config::for_tests()
            };
            c.yo_mut().attest = false;
            c
        };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        for (path, status) in [
            ("/.well-known/yo-hub-key", StatusCode::OK),
            (api::INBOX, StatusCode::NOT_FOUND),
            (api::HELP_MESSAGES, StatusCode::NOT_FOUND),
        ] {
            let response = hub.inside().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), status, "{path}");
        }
    }

    /// A hub whose Murmur node stopped on its own (`murmur::fault`): every route is "later" at once, `serve` ends
    /// with the fault, and a refusal for good exits 78, which the units do not restart.
    #[tokio::test]
    async fn a_halted_hub_answers_503_everywhere_and_serve_ends_with_its_fault() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();
        assert_eq!(hub.router().oneshot(get("/")).await.unwrap().status(), StatusCode::OK);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serving = tokio::spawn(hub.clone().serve(listener, std::future::pending()));
        let stale = "this data dir is an older copy of this node's, members know a later state of it";
        hub.halt(std::io::Error::new(std::io::ErrorKind::PermissionDenied, stale));
        for path in ["/.well-known/yo-hub-key", "/", "/v1/blobs/AAAAAAAAAAAAAAAAAAAAAA"] {
            assert_eq!(hub.router().oneshot(get(path)).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), serving).await.expect("serve ends");
        let error = ended.unwrap().unwrap_err();
        assert_eq!((error.kind(), exit_status(&error, 1)), (std::io::ErrorKind::PermissionDenied, 78));
        // A fault that is not for good: systemd restarts it.
        assert_eq!(exit_status(&std::io::Error::other("disk I/O error"), 1), 1);
    }

    #[tokio::test]
    async fn asset_links_are_served_only_when_configured() {
        use axum::body::{to_bytes, Body};
        use axum::http::Request;
        use tower::ServiceExt;

        let statements = vec![serde_json::json!({
            "relation": ["delegate_permission/common.get_login_creds"],
            "target": { "namespace": "android_app", "package_name": "app.example" }
        })];
        for asset_links in [None, Some(statements.clone())] {
            let configured = asset_links.is_some();
            let hub =
                Hub::new(Config { asset_links, ..Config::for_tests() }, Arc::new(push::Recorder::default())).unwrap();
            let response = hub
                .router()
                .oneshot(Request::get("/.well-known/assetlinks.json").body(Body::empty()).unwrap())
                .await
                .unwrap();
            if configured {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[axum::http::header::CONTENT_TYPE], "application/json");
                let body = to_bytes(response.into_body(), 4096).await.unwrap();
                assert_eq!(serde_json::from_slice::<Vec<serde_json::Value>>(&body).unwrap(), statements);
            } else {
                assert_eq!(response.status(), StatusCode::NOT_FOUND);
            }
        }
    }

    #[tokio::test]
    async fn admin_user_deletion_requires_admin_and_removes_the_account() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let mut config = Config::for_tests();
        config.admin_token = Some("test-token".into());
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let user = [7; 16];
        let device = db::NewDevice {
            device_id: [8; 16],
            device_key: [8; 32],
            auth_key: [8; 32],
            registration_id: 8,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        assert!(matches!(
            hub.db
                .register("yo", b"deletable", "Deletable", &user, &[7; 32], &device, &prekeys, 100, None, 1)
                .wait()
                .unwrap(),
            Write::Done(_)
        ));
        let path = format!("/v1/admin/users/{}", "07".repeat(16));
        for (token, target, expected) in [
            ("", path.as_str(), StatusCode::NOT_FOUND),
            ("wrong", path.as_str(), StatusCode::NOT_FOUND),
            ("test-token", "/v1/admin/users/invalid", StatusCode::BAD_REQUEST),
            ("test-token", path.as_str(), StatusCode::NO_CONTENT),
            ("test-token", path.as_str(), StatusCode::NOT_FOUND),
        ] {
            let request = Request::delete(target).header("yo-admin-token", token).body(Body::empty()).unwrap();
            let response = hub.router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
            if token != "test-token" || target.ends_with("invalid") {
                assert!(hub.db.account_key(&user).unwrap().is_some());
            }
        }
        assert!(hub.db.account_key(&user).unwrap().is_none());
        assert!(!hub.db.username_taken("yo", b"deletable").unwrap());
        hub.flush_events(120_000).unwrap();
        let gone: i64 = hub
            .db
            .conn()
            .query_row("SELECT sum(n) FROM stat_minute WHERE kind = 'account-gone'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gone, 1, "counted once, not for the refused ones");
        assert!(matches!(hub.db.delete_account(&device.device_id, 2).wait().unwrap(), Write::Refused(_)));
        let mut config = Config::for_tests();
        config.admin_token = None;
        let disabled = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let response = disabled
            .router()
            .oneshot(Request::delete(path).header("yo-admin-token", "test-token").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// The admin page's rows as the page sends them, through the socket's router: a call of 60 KB goes in (rows.py's
    /// MOST_WRITE), one beyond a request's limit is `413` there as everywhere (the page never sends one).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_admin_rows_go_in_within_a_requests_limit() {
        use tower::ServiceExt;
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let router = hub.admin_socket_router();
        let call = |row: usize, rows: usize| {
            let put: Vec<_> = (0..rows)
                .map(|i| serde_json::json!({"kind": "level", "key": i.to_string(), "body": {"p": "x".repeat(row)}}))
                .collect();
            let body = serde_json::json!({ "put": put }).to_string();
            let size = body.len();
            let request = axum::http::Request::post("/v1/admin/ops/rows").body(axum::body::Body::from(body)).unwrap();
            let router = router.clone();
            async move { (size, router.oneshot(request).await.unwrap().status().as_u16()) }
        };
        let (size, status) = call(45_000, 1).await;
        assert_eq!((size > 45_000, status), (true, 204), "the largest row");
        let (size, status) = call(5_900, 10).await;
        assert!((59_000..limits::MAX_BODY).contains(&size), "{size}");
        assert_eq!(status, 204, "a full call");
        assert_eq!(hub.db.admin_rows(&["level"], 0).unwrap().len(), 10);
        let (size, status) = call(6_000, 12).await;
        assert!(size > limits::MAX_BODY);
        assert_eq!(status, 413);
    }

    /// The local admin socket's routes (`YO_ADMIN_SOCKET`): the admin routes without a token, even with none
    /// configured and behind Cloudflare; nothing else. The token's routes stay as they were.
    #[tokio::test]
    async fn the_admin_socket_serves_admin_routes_alone_without_the_token() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let config = Config { admin_token: None, trust_cloudflare: true, ..Config::for_tests() };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();
        let socket = hub.admin_socket_router();
        assert_eq!(socket.clone().oneshot(get("/v1/admin/reserved")).await.unwrap().status(), StatusCode::OK);
        for path in ["/v1/username/Somebody", "/v1/ohttp", api::OHTTP_KEYS_PATH, "/"] {
            assert_eq!(socket.clone().oneshot(get(path)).await.unwrap().status(), StatusCode::NOT_FOUND, "{path}");
        }
        let mut direct = get("/v1/admin/reserved");
        direct.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))));
        assert_eq!(hub.router().oneshot(direct).await.unwrap().status(), StatusCode::NOT_FOUND, "not over TCP");
    }

    /// `oy admin` (ops::admin_request) through a real admin socket: the node is the admin, no token configured at all
    /// (the token removed by configuration, YoAgain/yo#20); a write and a read; nothing but `/v1/admin/` asked.
    #[tokio::test(flavor = "multi_thread")]
    async fn oy_admin_through_the_socket_without_any_token() {
        let config = Config { admin_token: None, trust_cloudflare: true, ..Config::for_tests() };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let router = hub.admin_socket_router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let ask = |method: &'static str, route: &'static str, body: &'static [u8]| {
            let path = path.clone();
            tokio::task::spawn_blocking(move || crate::ops::admin_request(&path, method, route, body))
        };
        let (status, _) = ask("POST", "/v1/admin/reserved", br#"["BossViaSocket"]"#).await.unwrap().unwrap();
        assert!((200..300).contains(&status), "{status}");
        let (status, body) = ask("GET", "/v1/admin/reserved", b"").await.unwrap().unwrap();
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("BossViaSocket"), "{}", String::from_utf8_lossy(&body));
        let (status, _) = ask("GET", "/v1/admin/nothing-here", b"").await.unwrap().unwrap();
        assert_eq!(status, 404);
        for (method, route) in
            [("GET", "/v1/username/Somebody"), ("PATCH", "/v1/admin/reserved"), ("GET", "/v1/admin/x y")]
        {
            assert!(ask(method, route, b"").await.unwrap().is_err(), "{method} {route}");
        }
    }

    /// `oy admin GET /v1/admin/live`: the never-ending stream's events come out as they arrive, not at its end.
    #[tokio::test(flavor = "multi_thread")]
    async fn oy_admin_streams_the_live_events_as_they_come() {
        let config = Config { admin_token: None, ..Config::for_tests() };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let router = hub.admin_socket_router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        /// Hands each piece on; stops the request once an event came (an error from the writer ends it).
        struct Out(std::sync::mpsc::Sender<Vec<u8>>);
        impl std::io::Write for Out {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(bytes.to_vec());
                match bytes.windows(5).any(|w| w == b"data:") {
                    true => Err(std::io::Error::other("seen")),
                    false => Ok(bytes.len()),
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let asking = tokio::task::spawn_blocking(move || {
            crate::ops::admin_request_to(&path, "GET", "/v1/admin/live", b"", &mut Out(tx))
        });
        for _ in 0..100 {
            if hub.live.receiver_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        hub.count(Event::YoIn, 1);
        let ended = tokio::time::timeout(Duration::from_secs(10), asking).await.expect("not held until the end");
        assert!(ended.unwrap().is_err(), "stopped by the writer once the event came");
        let seen: Vec<u8> = rx.try_iter().flatten().collect();
        assert!(String::from_utf8_lossy(&seen).contains("data:"), "{}", String::from_utf8_lossy(&seen));
        hub.closing.send_replace(true);
    }

    /// The live socket (`YO_LIVE_SOCKET`): the live stream without the token, and no other admin route nor any other.
    #[tokio::test]
    async fn the_live_socket_serves_the_live_stream_alone() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let config = Config { admin_token: None, trust_cloudflare: true, ..Config::for_tests() };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();
        let socket = hub.live_socket_router();
        let live = socket.clone().oneshot(get("/v1/admin/live")).await.unwrap();
        assert_eq!(live.status(), StatusCode::OK);
        assert_eq!(live.headers()["content-type"], "text/event-stream");
        for path in ["/v1/admin/reserved", "/v1/admin/messages", "/v1/username/Somebody", "/v1/ohttp", "/"] {
            assert_eq!(socket.clone().oneshot(get(path)).await.unwrap().status(), StatusCode::NOT_FOUND, "{path}");
        }
        let post = Request::post("/v1/admin/live").body(Body::empty()).unwrap();
        assert_eq!(socket.oneshot(post).await.unwrap().status(), StatusCode::NOT_FOUND);
        hub.closing.send_replace(true);
    }

    #[tokio::test]
    async fn admin_reserved_routes_authenticate_validate_and_manage_names() {
        use axum::{
            body::{to_bytes, Body},
            http::Request,
        };
        use tower::ServiceExt;
        for enabled in [false, true] {
            let mut config = Config::for_tests();
            config.admin_token = enabled.then(|| "test-token".into());
            config.yo_mut().name_min = 3;
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            for (method, path, body, expected) in [
                ("GET", "/v1/admin/reserved", "", StatusCode::OK),
                ("POST", "/v1/admin/reserved", "[\"Admin\",\"Adm1n\",\"Support\"]", StatusCode::OK),
                ("POST", "/v1/admin/reserved", "{}", StatusCode::BAD_REQUEST),
                ("POST", "/v1/admin/reserved", "[\" \"]", StatusCode::BAD_REQUEST),
                ("POST", "/v1/admin/reserved", "[{\"name\":\"Support\",\"note\":\"role\"}]", StatusCode::OK),
                ("POST", "/v1/admin/reserved", "[{\"name\":\"Support\",\"note\":1}]", StatusCode::BAD_REQUEST),
                ("POST", "/v1/admin/reserved", "[{\"name\":\"Support\",\"x\":1}]", StatusCode::BAD_REQUEST),
                ("POST", "/v1/admin/reserved", "[{\"note\":\"role\"}]", StatusCode::BAD_REQUEST),
                ("POST", "/v1/admin/reserved", "[1]", StatusCode::BAD_REQUEST),
                ("DELETE", "/v1/admin/reserved/Adm1n", "", StatusCode::NO_CONTENT),
            ] {
                for token in ["", "wrong", "test-token"] {
                    let request = Request::builder()
                        .method(method)
                        .uri(path)
                        .header("yo-admin-token", token)
                        .body(Body::from(body))
                        .unwrap();
                    let response = hub.router().oneshot(request).await.unwrap();
                    assert_eq!(
                        response.status(),
                        if enabled && token == "test-token" { expected } else { StatusCode::NOT_FOUND },
                    );
                    if enabled && token == "test-token" && method == "GET" {
                        let body = to_bytes(response.into_body(), 65536).await.unwrap();
                        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        assert_eq!(value["name_min"], 3);
                        assert_eq!(value["name_max"], oyip::net::handle::USERNAME_MAX);
                        assert_eq!(value["name_comparison"], "skeleton");
                        assert!(value["name_form"].as_str().unwrap().contains("NFC"));
                        continue;
                    }
                    if enabled && token == "test-token" && method == "POST" && expected == StatusCode::OK {
                        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
                        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(value["names"], serde_json::json!(["Admin", "Support"]));
                        let notes = if body.contains("note") {
                            serde_json::json!({"Support": "role"})
                        } else {
                            serde_json::json!({})
                        };
                        assert_eq!(value["notes"], notes);
                    }
                }
            }
            if enabled {
                assert_eq!(
                    hub.db.reserved_state("yo").unwrap(),
                    serde_json::json!({"names":["Support"],"notes":{"Support":"role"}}),
                );
            }
        }
    }

    /// Name rules through the reserved names' routes: added with a kind or imported as a rules file, listed apart from
    /// the names, tested, removed by kind; a name one refuses is `409` to the name check as a reserved one, and the
    /// report names the accounts that hold one from before (changing none of them).
    #[tokio::test]
    async fn name_rules_are_managed_with_the_reserved_names_and_refuse_new_names() {
        use axum::{
            body::{to_bytes, Body},
            http::Request,
        };
        use tower::ServiceExt;
        let config = Config { admin_token: Some("test-token".into()), ..Config::for_tests() };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        // An account from before the rules.
        let device = NewDevice {
            device_id: [1; 16],
            device_key: [1; 32],
            auth_key: [1; 32],
            registration_id: 1,
            push_platform: api::PUSH_APNS,
            push_token: b"t".to_vec(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        let skeleton = oyip::net::handle::skeleton("PornStar");
        hub.db
            .register("yo", skeleton.as_bytes(), "PornStar", &[1; 16], &[1; 32], &device, &prekeys, 10, None, 0)
            .wait()
            .unwrap();
        let call = |method: &str, path: &str, body: &str| {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("yo-admin-token", "test-token")
                .body(Body::from(body.to_owned()))
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 9))));
            let router = hub.inside();
            async move {
                let response = router.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
                (status, serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default())
            }
        };
        assert_eq!(call("GET", "/v1/username/PornAnime", "").await.0, StatusCode::NO_CONTENT);
        let bad = r#"[{"name":"porn","kind":"contains"},{"name":"x","kind":"regex"}]"#;
        assert_eq!(call("POST", "/v1/admin/reserved", bad).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            call("POST", "/v1/admin/reserved", r#"[{"name":"_","kind":"word"}]"#).await.0,
            StatusCode::BAD_REQUEST
        );
        let add = r#"["Admin",{"name":"P0rn","kind":"contains","note":"smut"},{"name":"ass","kind":"word"}]"#;
        let (status, state) = call("POST", "/v1/admin/reserved", add).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(state["names"], serde_json::json!(["Admin"]));
        let lines: Vec<&str> = state["rules"].as_array().unwrap().iter().map(|r| r["line"].as_str().unwrap()).collect();
        assert_eq!(lines, ["=ass", "porn"]);
        assert_eq!(state["rules"][1]["note"], "smut");
        let (status, imported) = call("POST", "/v1/admin/names/import", "[en]\nporn\n+scunthorpe\ncunt\n").await;
        assert_eq!((status, imported["added"].clone()), (StatusCode::OK, serde_json::json!(2)));
        assert_eq!(call("POST", "/v1/admin/names/import", "porn\n=_\n").await.0, StatusCode::BAD_REQUEST);
        for (name, expected) in [
            ("PornAnime", StatusCode::CONFLICT),
            ("p0rn_anime", StatusCode::CONFLICT),
            ("KickAss", StatusCode::CONFLICT),
            ("Admin", StatusCode::CONFLICT),
            ("classic", StatusCode::NO_CONTENT),
            ("Bassam", StatusCode::NO_CONTENT),
            ("Scunthorpe", StatusCode::NO_CONTENT),
        ] {
            assert_eq!(call("GET", &format!("/v1/username/{name}"), "").await.0, expected, "{name}");
        }
        let (_, tested) = call("POST", "/v1/admin/names/test", r#"{"name":"P0rnAnime"}"#).await;
        assert_eq!((tested["refused"].clone(), tested["rule"]["line"].clone()), (true.into(), "porn".into()));
        assert_eq!(tested["folded"], serde_json::json!(["porn_anime"]));
        let (_, tested) = call("POST", "/v1/admin/names/test", r#"{"name":"Scunthorpe"}"#).await;
        assert_eq!(tested["refused"], false);
        let (_, report) = call("GET", "/v1/admin/names/report", "").await;
        assert_eq!(report["accounts"], 1);
        assert_eq!(
            report["matching"],
            serde_json::json!([{"name": "PornStar", "rule": {"kind": "contains",
            "pattern": "porn", "note": "smut", "line": "porn"}}])
        );
        assert!(hub
            .db
            .account_key(&hub.db.username_owner("yo", skeleton.as_bytes()).unwrap().unwrap())
            .unwrap()
            .is_some());
        assert_eq!(call("DELETE", "/v1/admin/reserved/porn?kind=contains", "").await.0, StatusCode::NO_CONTENT);
        assert_eq!(call("DELETE", "/v1/admin/reserved/porn?kind=regex", "").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call("GET", "/v1/username/PornAnime", "").await.0, StatusCode::NO_CONTENT);
        assert_eq!(call("GET", "/v1/username/KickAss", "").await.0, StatusCode::CONFLICT);
    }

    /// Behind Cloudflare the admin routes answer only the server itself (the admin page, on loopback without
    /// `CF-Connecting-IP`): the right token through the tunnel, or from another address, is `404` as a wrong one.
    #[tokio::test]
    async fn behind_cloudflare_the_admin_routes_answer_only_the_server_itself() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let config = Config { admin_token: Some("test-token".into()), trust_cloudflare: true, ..Config::for_tests() };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let loopback = SocketAddr::from(([127, 0, 0, 1], 9));
        for (peer, through_tunnel, expected) in [
            (Some(loopback), false, StatusCode::OK),
            (Some(loopback), true, StatusCode::NOT_FOUND),
            (Some(SocketAddr::from(([192, 0, 2, 1], 9))), false, StatusCode::NOT_FOUND),
            (None, false, StatusCode::NOT_FOUND),
        ] {
            for path in ["/v1/admin/messages", "/v1/admin/live"] {
                let mut request = Request::get(path).header("yo-admin-token", "test-token");
                if through_tunnel {
                    request = request.header("cf-connecting-ip", "192.0.2.7");
                }
                let mut request = request.body(Body::empty()).unwrap();
                if let Some(peer) = peer {
                    request.extensions_mut().insert(ConnectInfo(peer));
                }
                let response = hub.router().oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected, "{path} from {peer:?}, tunnel {through_tunnel}");
            }
        }
        hub.closing.send_replace(true);
    }

    /// Bodies that never come hold places to read: one address holds `reading_per_ip` at most, so the others' requests
    /// still find one (`503` for that address only).
    #[tokio::test]
    async fn one_address_holds_a_few_reading_places_only() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let mut config = Config::for_tests();
        config.limits.reading_per_ip = 64;
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let request = |ip: [u8; 4], body: Body| {
            let mut request = Request::post(api::REGISTER).header("content-length", "100").body(body).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 9))));
            request
        };
        let never = || Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        let slow: Vec<_> =
            (0..64).map(|_| tokio::spawn(hub.inside().oneshot(request([192, 0, 2, 1], never())))).collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let more = hub.inside().oneshot(request([192, 0, 2, 1], Body::from(vec![0; 100]))).await.unwrap();
        assert_eq!(more.status(), StatusCode::SERVICE_UNAVAILABLE, "that address holds its places");
        let other = hub.inside().oneshot(request([198, 51, 100, 1], Body::from(vec![0; 100]))).await.unwrap();
        assert_eq!(other.status(), StatusCode::BAD_REQUEST, "another address is read (and its junk refused)");
        for request in slow {
            request.abort();
        }
    }

    #[test]
    fn a_registration_id_out_of_range_or_an_auth_key_off_the_curve_is_refused() {
        let (_, good) = certificate::new_root();
        assert!(Hub::device_keys_usable(1, &good) && Hub::device_keys_usable(0x3fff, &good));
        assert!(!Hub::device_keys_usable(0, &good) && !Hub::device_keys_usable(0x4000, &good));
        // Not canonical: its top bit set.
        let mut off = good;
        off[31] |= 0x80;
        assert!(!Hub::device_keys_usable(1, &off), "not canonical");
    }

    /// The events table's rows, `(kind, n)` summed over the minutes, by kind.
    fn counted(hub: &Hub) -> Vec<(String, i64)> {
        hub.flush_events(120_000).unwrap();
        hub.db
            .conn()
            .prepare("SELECT kind, sum(n) FROM stat_minute GROUP BY kind ORDER BY kind")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn kinds(rows: &[(&str, i64)]) -> Vec<(String, i64)> {
        rows.iter().map(|(k, n)| (k.to_string(), *n)).collect()
    }

    #[tokio::test]
    async fn round_trips_count_only_with_a_trusted_ray_and_a_bucket() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        for trusted in [false, true] {
            let config = Config { trust_cloudflare: trusted, ..Config::for_tests() };
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let router = hub.router();
            for (bucket, ray) in [
                ("2", Some("abc-NRT")),
                ("2", None),
                ("5", Some("abc-NRT")),
                ("x", Some("abc-NRT")),
                ("12", Some("abc-NRT")),
            ] {
                let mut request = Request::get("/").header(api::HEADER_RTT, bucket);
                if let Some(ray) = ray {
                    request = request.header("cf-ray", ray);
                }
                router.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
            }
            let rows: Vec<_> = counted(&hub).into_iter().filter(|(kind, _)| kind.starts_with("rtt-")).collect();
            let expected = if trusted { kinds(&[("rtt-as-2", 1)]) } else { Vec::new() };
            assert_eq!(rows, expected);
            let hourly: Vec<(String, i64)> = hub
                .db
                .conn()
                .prepare("SELECT metric, value FROM stat WHERE metric LIKE 'rtt-%'")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(hourly, expected);
        }
    }

    #[test]
    fn acknowledged_yos_count_in_latency_buckets() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let now = 1_000_000;
        hub.count_acked(
            &[now - 10, now - 999, now - 1_000, now - 4_999, now - 59_999, now - 60_000, now + 5],
            now,
            false,
        );
        let rows = [("latency-10m", 1), ("latency-1s", 3), ("latency-5s", 2), ("latency-60s", 1), ("yo-out", 7)];
        assert_eq!(counted(&hub), kinds(&rows), "a clock behind counts as at once");
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let now = 100 * 86_400_000;
        let ago = |ms: u64| now - ms;
        hub.count_acked(
            &[
                ago(599_999),
                ago(600_000),
                ago(3_599_999),
                ago(3_600_000),
                ago(21_600_000),
                ago(86_399_999),
                ago(86_400_000),
            ],
            now,
            false,
        );
        let rows = [
            ("latency-10m", 1),
            ("latency-1h", 2),
            ("latency-24h", 2),
            ("latency-6h", 1),
            ("latency-slow", 1),
            ("yo-out", 7),
        ];
        assert_eq!(counted(&hub), kinds(&rows), "each band holds its lower end");
    }

    #[test]
    fn a_bot_devices_acks_count_apart() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        hub.count_acked(&[10, 20], 30, true);
        assert_eq!(counted(&hub), kinds(&[("yo-out-bot", 2)]));
    }

    #[tokio::test]
    async fn answers_are_counted_by_class() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        for path in ["/", "/nowhere", "/v1/inbox/ack"] {
            hub.router().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
        }
        assert_eq!(counted(&hub), kinds(&[("http", 3), ("http-4xx", 2)]));
        assert_eq!(Event::http(429).map(|e| Event::KINDS[e as usize]), Some("http-429"));
        assert_eq!(Event::http(503).map(|e| Event::KINDS[e as usize]), Some("http-5xx"));
        assert!(Event::http(204).is_none() && Event::http(304).is_none());
    }

    /// However much blocking work comes at once, it runs on a bounded number of threads, and all of it is done; those
    /// threads end soon after, also while a little work goes on.
    #[test]
    fn blocking_threads_are_bounded_and_end_after_a_rush() {
        use std::time::Duration;
        let runtime = runtime().worker_threads(2).build().unwrap();
        runtime.block_on(async {
            let (now, most) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
            let rush: Vec<_> = (0..400)
                .map(|_| {
                    let (now, most) = (now.clone(), most.clone());
                    tokio::task::spawn_blocking(move || {
                        most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        now.fetch_sub(1, Ordering::SeqCst);
                    })
                })
                .collect();
            for one in rush {
                one.await.unwrap();
            }
            let most = most.load(Ordering::SeqCst);
            // The threads that wait take turns: each may get some of a little work.
            let mut late = std::collections::HashSet::new();
            for i in 0..160 {
                let on = tokio::task::spawn_blocking(|| std::thread::current().id()).await.unwrap();
                if i >= 80 {
                    late.insert(on);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            println!("{most} threads in the rush, {} at work after it", late.len());
            assert!(most <= BLOCKING_THREADS as u64, "{most} at once");
            assert!(late.len() <= 24, "{} threads still there", late.len());
        });
    }

    /// What runs on one of the places for blocking work and asks for another goes on without one: with all of them held
    /// so, each would wait for the others for good.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn work_on_a_blocking_place_waits_for_no_second_one() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let _held = hub.blocking.clone().acquire_many_owned(BLOCKING_AT_ONCE as u32 - 1).await.unwrap();
        let (inner, runtime) = (hub.clone(), tokio::runtime::Handle::current());
        let nested = async move { inner.blocking(|_| 7).await };
        let asked = hub.blocking(move |_| {
            runtime.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(5), nested).await })
        });
        assert_eq!(asked.await.expect("it runs").expect("it waits for a second place").ok(), Some(7));
        assert!(!PLACED.with(std::cell::Cell::get), "only while it runs");
    }

    /// A `5xx` is counted by why beside its class, the reason in no answer.
    #[tokio::test]
    async fn a_server_error_is_counted_by_its_reason() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let mut config = Config::for_tests();
        config.limits.reading_per_ip = 1;
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        // The address has its one place taken.
        let address = std::net::Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped().octets();
        let _held = limiter::take_place(&hub.reading_by_ip, address, 1, None).unwrap();
        for _ in 0..2 {
            let mut request = Request::post(api::REGISTER).body(Body::empty()).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 1))));
            let refused = hub.inside().oneshot(request).await.unwrap();
            assert_eq!(refused.status(), 503);
            assert!(axum::body::to_bytes(refused.into_body(), 64).await.unwrap().is_empty());
        }
        let counted = counted(&hub);
        let of = |kind: &str| counted.iter().find(|(k, _)| k == kind).map_or(0, |(_, n)| *n);
        assert_eq!((of("http-5xx"), of("http-5xx:busy-address")), (2, 2), "{counted:?}");
        assert!(hub.count_failed(error::Reason::named(b"mesh")), "a reason's first since the flush");
        assert!(!hub.count_failed(error::Reason::named(b"mesh")));
    }

    /// An app's crash report counts as `crash` and its error report as `error`, each by its `count` (per minute, so per
    /// hour on the operator's page); a refused one does not.
    #[tokio::test]
    async fn crash_reports_are_counted() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let crash = r#"{"app":"ios/202611201000","os":"iOS 26","model":"iPhone","exception":"E","frames":"f","termination":"t""#;
        for (path, body) in [
            (api::HELP_CRASH, format!("{crash}}}")),
            (api::HELP_CRASH, format!("{crash},\"count\":\"3\"}}")),
            (api::HELP_CRASH, "{}".to_owned()),
            (api::HELP_ERROR, r#"{"app":"ios/1","os":"o","model":"m","domain":"d","code":"c","place":"p"}"#.to_owned()),
        ] {
            let request = Request::post(path)
                .header(api::HEADER_INSTALL, "ab".repeat(16))
                .extension(ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 9))))
                .body(Body::from(body))
                .unwrap();
            hub.router().oneshot(request).await.unwrap();
        }
        let crashes = counted(&hub).into_iter().find(|(kind, _)| kind == "crash");
        assert_eq!(crashes, Some(("crash".to_owned(), 4)));
        let errors = counted(&hub).into_iter().find(|(kind, _)| kind == "error");
        assert_eq!(errors, Some(("error".to_owned(), 1)));
    }

    /// A test robot's (Firebase Test Lab, by `CF-Connecting-IP`) support message, report and crash report: `204`,
    /// nothing kept; everyone else's are kept as before.
    #[tokio::test]
    async fn robots_help_is_dropped() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        let hub =
            Hub::new(Config { trust_cloudflare: true, ..Config::for_tests() }, Arc::new(push::Recorder::default()))
                .unwrap();
        assert!(config::in_ranges(&hub.config.robot_ranges, "2001:4860:1008:1:2::3".parse().unwrap()));
        assert!(!config::in_ranges(&hub.config.robot_ranges, "108.177.8.1".parse().unwrap()));
        let message =
            oyip::encode(&api::Feedback { text: b"Hello".to_vec().into(), app_version: b"1".to_vec().into() });
        let report = oyip::encode(&api::Report { user_id: [9; 16], reason: api::REPORT_SPAM });
        let crash = r#"{"app":"android/1","os":"o","model":"m","exception":"E","frames":"f","termination":"t"}"#;
        for (ip, install) in
            [("108.177.7.200", [0xaa; 16]), ("::ffff:34.68.194.65", [0xaa; 16]), ("192.0.2.1", [0xbb; 16])]
        {
            for (path, body) in [
                (api::HELP_MESSAGES, message.clone()),
                (api::HELP_REPORT, report.clone()),
                (api::HELP_CRASH, crash.as_bytes().to_vec()),
            ] {
                let robot = install == [0xaa; 16];
                let request = Request::post(path)
                    .header(api::HEADER_INSTALL, if robot { "aa" } else { "bb" }.repeat(16))
                    .header("cf-connecting-ip", ip)
                    .extension(ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 9))))
                    .body(Body::from(body))
                    .unwrap();
                let status = hub.router().oneshot(request).await.unwrap().status();
                let expected =
                    if robot || path != api::HELP_REPORT { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND };
                assert_eq!(status, expected, "{ip} {path}");
            }
        }
        assert!(
            hub.db.support_thread("yo", &[0xaa; 16]).unwrap().messages.is_empty(),
            "the robot's message is dropped"
        );
        assert_eq!(hub.db.support_thread("yo", &[0xbb; 16]).unwrap().messages.len(), 1);
        assert_eq!(counted(&hub).into_iter().find(|(kind, _)| kind == "crash"), Some(("crash".to_owned(), 1)));
    }

    /// A push the service refuses: counted, and an error of the hub's own in diagnostics (domain "push", by reason and service,
    /// nothing of the device); one it takes is counted as such; a dead token is neither.
    #[tokio::test]
    async fn pushes_are_counted_and_a_failed_one_is_a_diagnostic() {
        let apns = config::ApnsConfig {
            key_pem: include_str!("../tests/fixtures/test-apns.p8").into(),
            key_id: "KEYID12345".into(),
            team_id: "TEAMID1234".into(),
            topic: "co.justyo.app".into(),
        };
        let recorder = Arc::new(push::Recorder::default());
        let hub = Hub::new(
            {
                let mut c = Config { ..Config::for_tests() };
                c.yo_mut().apns = Some(apns);
                c
            },
            recorder.clone(),
        )
        .unwrap();
        let wake = || db::Wake {
            app: "yo".into(),
            asleep: None,
            device_id: [1; 16],
            push_platform: api::PUSH_APNS,
            push_token: b"a1b2c3".to_vec(),
            bot: false,
            waiting: 0,
        };
        hub.clone().push(wake(), true).await;
        *recorder.device_status.lock().unwrap() = Some(500);
        hub.clone().push(wake(), true).await;
        hub.clone().push(wake(), false).await;
        *recorder.device_status.lock().unwrap() = Some(410);
        hub.clone().push(wake(), true).await;
        assert_eq!(counted(&hub), kinds(&[("push-fail", 2), ("push-ok", 1), ("push-token-rejected", 1)]));
        let diagnostics = hub.db.diagnostics().unwrap();
        let rows: Vec<_> = diagnostics
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| !r["payload"].as_str().unwrap().contains("expected"))
            .cloned()
            .collect();
        assert_eq!(rows.len(), 1, "one entry for the same service and reason");
        assert_eq!((rows[0]["kind"].as_str(), rows[0]["count"].as_i64()), (Some("error"), Some(2)));
        assert_eq!(rows[0]["app"].as_str(), Some("hub"));
        let payload: serde_json::Value = serde_json::from_str(rows[0]["payload"].as_str().unwrap()).unwrap();
        assert_eq!((payload["domain"].as_str(), payload["code"].as_str()), (Some("push"), Some("500")));
        assert_eq!(payload["place"].as_str(), Some("APNs"));
        assert!(!rows[0]["payload"].as_str().unwrap().contains("a1b2c3"), "no token");
    }

    /// Answers each push with the next status, the last one from then on, and keeps when each came.
    struct Statuses(Mutex<Vec<u16>>, Mutex<Vec<(tokio::time::Instant, push::Request)>>);
    impl push::Transport for Statuses {
        fn send(&self, request: push::Request) -> push::Fut<Result<(u16, Vec<u8>), String>> {
            self.1.lock().unwrap().push((tokio::time::Instant::now(), request));
            let mut left = self.0.lock().unwrap();
            let status = if left.len() > 1 { left.remove(0) } else { left[0] };
            Box::pin(async move { Ok((status, br#"{"reason":"TooManyProviderTokenUpdates"}"#.to_vec())) })
        }
        fn send_untrusted(&self, request: push::Request) -> push::Fut<Result<(u16, Vec<u8>), String>> {
            self.send(request)
        }
    }

    /// A push APNs refuses as too many goes again after a while, always as the same push and with the same token, at most
    /// five times: until it is taken, the device has its Yos, or a later push stands for it.
    #[tokio::test(start_paused = true)]
    async fn a_push_refused_as_too_many_goes_again_as_the_same_push() {
        let apns = config::ApnsConfig {
            key_pem: include_str!("../tests/fixtures/test-apns.p8").into(),
            key_id: "KEYID12345".into(),
            team_id: "TEAMID1234".into(),
            topic: "co.justyo.app".into(),
        };
        let start = |statuses: &[u16]| {
            let service = Arc::new(Statuses(Mutex::new(statuses.to_vec()), Mutex::default()));
            let mut config = Config::for_tests();
            config.yo_mut().apns = Some(apns.clone());
            let hub = Hub::new(config, service.clone()).unwrap();
            let hash = leo(&hub, None);
            let yo = db::Incoming {
                user: [1; 16],
                devices_hash: hash,
                from: None,
                copies: vec![(1, &[7; 40])],
                shown: None,
                shared: None,
            };
            assert!(matches!(hub.db.deliver(&[yo], 10, 5000).wait().unwrap()[0], db::Delivered::Stored(_)));
            (hub, service)
        };
        let wake = || db::Wake {
            app: "yo".into(),
            asleep: None,
            device_id: [1; 16],
            push_platform: api::PUSH_APNS,
            push_token: b"a1b2c3".to_vec(),
            bot: false,
            waiting: 1,
        };
        let sent = |service: &Statuses| service.1.lock().unwrap().iter().map(|(_, r)| r.clone()).collect::<Vec<_>>();
        let header = |r: &push::Request, name: &str| r.headers.iter().find(|(n, _)| n == name).unwrap().1.clone();

        let (hub, service) = start(&[429, 429, 200]);
        hub.clone().push(wake(), true).await;
        let all = sent(&service);
        assert_eq!(all.len(), 3);
        assert!(all.iter().all(|r| *r == all[0]), "the same push, by the same token");
        assert_eq!(header(&all[0], "apns-id"), header(&all[0], "apns-collapse-id"));
        assert_eq!(counted(&hub), kinds(&[("push-ok", 1)]), "refused for a while is no failure");
        hub.clone().push(wake(), true).await;
        assert_ne!(header(&sent(&service)[3], "apns-id"), header(&all[0], "apns-id"), "another push");

        let (hub, service) = start(&[429]);
        hub.clone().push(wake(), true).await;
        let at: Vec<_> = service.1.lock().unwrap().iter().map(|(at, _)| *at).collect();
        let waited: Vec<_> = at.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
        assert_eq!(waited, [5, 30, 120, 480, 900], "at most five times");
        assert_eq!(counted(&hub), kinds(&[("push-fail", 1)]), "given up, once");

        for status in [500, 503, 403] {
            let (hub, service) = start(&[status]);
            hub.clone().push(wake(), true).await;
            assert_eq!(sent(&service).len(), 1, "{status}: only a refusal that says too many");
        }

        let (hub, service) = start(&[429]);
        let ids: Vec<u64> = hub.db.fetch(&[1; 16], 10).wait().unwrap().iter().map(|(id, _, _)| *id).collect();
        hub.db.ack(&[1; 16], &ids).wait().unwrap();
        hub.clone().push(wake(), true).await;
        assert_eq!((sent(&service).len(), counted(&hub)), (1, kinds(&[])), "fetched meanwhile: nothing to say");

        let (hub, service) = start(&[429, 200]);
        let first = tokio::spawn(hub.clone().push(wake(), true));
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        hub.push_paced(wake(), true, std::time::Duration::ZERO, &tokio::runtime::Handle::current());
        first.await.unwrap();
        assert_eq!(sent(&service).len(), 2, "the later push stands for both");

        // A later one that shows nothing does not stand for one that does; and the hub knows of it as long as it waits.
        let (hub, service) = start(&[429, 200]);
        let first = tokio::spawn(hub.clone().push(wake(), true));
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        hub.clone().push(wake(), false).await;
        assert_eq!(hub.pushes_again.available_permits(), PUSHES_AGAIN - 1);
        hub.forget_pushes(std::time::Instant::now() + std::time::Duration::from_secs(3600));
        first.await.unwrap();
        let types: Vec<_> = sent(&service).iter().map(|r| header(r, "apns-push-type")).collect();
        assert_eq!(types, ["alert", "background", "alert"]);
        assert_eq!(hub.pushes_again.available_permits(), PUSHES_AGAIN);

        let mut pushed = mail::Pushed::new(std::time::Instant::now());
        let (alert, silent, _) = (pushed.next(true), pushed.next(false), pushed.next(false));
        assert!(!pushed.went_after(alert, true) && pushed.went_after(silent, false), "refused only after later ones");
        pushed.next(true);
        assert!(pushed.went_after(alert, true) && pushed.went_after(silent, false));
        let mut forgotten = mail::Pushed::new(std::time::Instant::now());
        forgotten.next(true);
        assert!(forgotten.went_after(alert, true), "though the device was forgotten in between");

        // One waits for each device at most, the last; the others end at once.
        let (hub, service) = start(&[429]);
        let all: Vec<_> = (0..5).map(|_| tokio::spawn(hub.clone().push(wake(), true))).collect();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(all.iter().filter(|push| !push.is_finished()).count(), 1);
        assert_eq!(hub.pushes_again.available_permits(), PUSHES_AGAIN - 1);
        hub.forget_pushes(std::time::Instant::now() + std::time::Duration::from_secs(3600));
        hub.clone().push(wake(), true).await;
        assert_eq!(sent(&service).len(), 5 + 6, "the newest, five times again");
        assert!(all.iter().all(|push| push.is_finished()));
    }

    /// A dead token (APNs `DeviceTokenNotForTopic`, 410): forgotten, counted as `push-token-rejected` (not a failure),
    /// and a diagnostic per service and reason marked expected (a count, not an open problem), nothing of the device.
    #[tokio::test]
    async fn a_dead_token_is_forgotten_counted_and_noted() {
        let apns = config::ApnsConfig {
            key_pem: include_str!("../tests/fixtures/test-apns.p8").into(),
            key_id: "KEYID12345".into(),
            team_id: "TEAMID1234".into(),
            topic: "co.justyo.app".into(),
        };
        let recorder = Arc::new(push::Recorder::default());
        let hub = Hub::new(
            {
                let mut c = Config { ..Config::for_tests() };
                c.yo_mut().apns = Some(apns);
                c
            },
            recorder.clone(),
        )
        .unwrap();
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        for n in [1u8, 2] {
            let device = NewDevice {
                device_id: [n; 16],
                device_key: [n; 32],
                auth_key: [n; 32],
                registration_id: 1,
                push_platform: api::PUSH_APNS,
                push_token: format!("a1b2c{n}").into_bytes(),
                app: None,
                version: None,
            };
            let name = format!("LEO{n}");
            hub.db
                .register("yo", name.as_bytes(), &name, &[n; 16], &[n; 32], &device, &prekeys, 10, None, 0)
                .wait()
                .unwrap();
        }
        let wake = |n: u8| db::Wake {
            app: "yo".into(),
            asleep: None,
            device_id: [n; 16],
            push_platform: api::PUSH_APNS,
            push_token: format!("a1b2c{n}").into_bytes(),
            bot: false,
            waiting: 0,
        };
        *recorder.device_status.lock().unwrap() = Some(400);
        *recorder.device_body.lock().unwrap() = Some(br#"{"reason":"DeviceTokenNotForTopic"}"#.to_vec());
        hub.clone().push(wake(1), true).await;
        *recorder.device_status.lock().unwrap() = Some(410);
        *recorder.device_body.lock().unwrap() = Some(br#"{"reason":"Unregistered"}"#.to_vec());
        hub.clone().push(wake(2), true).await;
        assert_eq!(counted(&hub), kinds(&[("push-token-rejected", 2)]));
        let token = |n: u8| -> Vec<u8> {
            hub.db
                .conn()
                .query_row("SELECT push_token FROM account_device WHERE id = ?1", [[n; 16]], |r| r.get(0))
                .unwrap()
        };
        assert_eq!((token(1), token(2)), (Vec::new(), Vec::new()), "both forgotten");
        let diagnostics = hub.db.diagnostics().unwrap();
        let mut codes: Vec<_> = diagnostics
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                assert!(!r["payload"].as_str().unwrap().contains("a1b2c"), "no token");
                let p: serde_json::Value = serde_json::from_str(r["payload"].as_str().unwrap()).unwrap();
                assert_eq!((p["domain"].as_str(), p["place"].as_str()), (Some("push"), Some("APNs")));
                assert_eq!(p["severity"].as_str(), Some("expected"));
                p["code"].as_str().unwrap().to_owned()
            })
            .collect();
        codes.sort();
        assert_eq!(codes, ["token 400 DeviceTokenNotForTopic", "token 410 Unregistered"]);
    }

    #[test]
    fn deliveries_include_bots_and_keep_every_hour() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        hub.count(Event::YoIn, 2);
        hub.flush_events(60_000).unwrap();
        hub.count(Event::YoInBot, 3);
        hub.flush_events(120_000).unwrap();
        hub.count(Event::YoIn, 1);
        hub.flush_events(30 * DAY_MS).unwrap();
        let rows: Vec<(i64, i64)> = hub
            .db
            .conn()
            .prepare("SELECT hour, value FROM stat WHERE metric='deliveries' AND key='' ORDER BY hour")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, [(0, 5), (30 * 24, 1)]);
    }

    #[test]
    fn an_upload_counts_one_blob_and_its_bytes() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        hub.count_upload(&[1; 16], 1000);
        hub.count_upload(&[1; 16], 24);
        hub.flush_events(120_000).unwrap();
        let counted: Vec<(String, i64, i64)> = hub
            .db
            .conn()
            .prepare("SELECT kind, minute, n FROM stat_minute ORDER BY kind")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(counted, [("media-in".to_owned(), 2, 2), ("media-in-bytes".to_owned(), 2, 1024)]);
    }

    #[test]
    fn a_device_has_a_few_inbox_requests_under_way_at_most() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let held: Vec<_> = (0..INBOX_AT_ONCE).map(|_| hub.fetching([1; 16]).expect("a place")).collect();
        assert!(hub.fetching([1; 16]).is_none(), "one more is refused");
        assert!(hub.fetching([2; 16]).is_some(), "another device has its own");
        drop(held);
        assert!(hub.fetching([1; 16]).is_some(), "places are given back");
        assert!(hub.fetching.lock().unwrap().is_empty(), "and forgotten");
    }

    /// A crash between a blob's row and its being ready (the upload's last steps, done here by hand): the next start
    /// removes it, row and file, and the upload's retry stores it anew instead of finding its id taken.
    #[test]
    fn a_blob_left_not_ready_by_a_crash_is_gone_at_the_next_start() {
        let dir = std::env::temp_dir().join(format!("oy-crash-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = Config { db_path: dir.join("hub.sqlite").to_string_lossy().into(), ..Config::for_tests() };
        let hub = Hub::new(config.clone(), Arc::new(push::Recorder::default())).unwrap();
        let device = NewDevice {
            device_id: [1; 16],
            device_key: [1; 32],
            auth_key: [1; 32],
            registration_id: 1,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db.register("yo", b"LEO", "LEO", &[1; 16], &[1; 32], &device, &prekeys, 10, None, 0).wait().unwrap();
        let (quota, blob) = (config.limits.blob_quota(), ([7; 16], 5));
        assert_eq!(hub.db.put_blob(&[1; 16], &blob.0, 16, 1, blob.1, &quota).unwrap(), db::BlobPut::Stored);
        let (file, incoming) = hub.blobs.incoming().unwrap();
        drop(file);
        std::fs::write(&incoming.path, [0; 16]).unwrap();
        hub.blobs.keep(incoming, &blob).unwrap();
        assert!(hub.db.take_blob_get(&blob.0, 5, u64::MAX).unwrap().is_none(), "not handed out before it is ready");
        drop(hub);
        let hub = Hub::new(config.clone(), Arc::new(push::Recorder::default())).unwrap();
        assert!(!hub.db.blob_exists(&blob.0).wait().unwrap() && !hub.blobs.has(&blob));
        assert_eq!(hub.audit().unwrap(), []);
        assert_eq!(hub.db.put_blob(&[1; 16], &blob.0, 16, 1, 6, &quota).unwrap(), db::BlobPut::Stored);
        drop(hub);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&config.blobs.dir);
    }

    /// The request is cut off once its envelope is queued (nobody waits for the writer's answer): the envelope is
    /// stored, and its device is woken and pushed all the same.
    #[tokio::test]
    async fn a_delivery_whose_request_is_gone_still_wakes_and_pushes() {
        let apns = config::ApnsConfig {
            key_pem: include_str!("../tests/fixtures/test-apns.p8").into(),
            key_id: "KEYID12345".into(),
            team_id: "TEAMID1234".into(),
            topic: "co.justyo.app".into(),
        };
        let recorder = Arc::new(push::Recorder::default());
        let hub = Hub::new(
            {
                let mut c = Config { ..Config::for_tests() };
                c.yo_mut().apns = Some(apns);
                c
            },
            recorder.clone(),
        )
        .unwrap();
        let device = NewDevice {
            device_id: [1; 16],
            device_key: [1; 32],
            auth_key: [1; 32],
            registration_id: 1,
            push_platform: api::PUSH_APNS,
            push_token: b"a1b2c3".to_vec(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db.register("yo", b"LEO", "LEO", &[1; 16], &[1; 32], &device, &prekeys, 10, None, 0).wait().unwrap();
        let waiter = hub.waiter([1; 16], crate::db::shared::ALL);
        let notified = waiter.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let (stored, outcome) = tokio::sync::oneshot::channel();
        drop(outcome);
        let mut sealed = vec![0; 1024];
        sealed[0] = oyip::seal::envelope::SEALED;
        let devices_hash = oyip::net::devices::hash(&[1; 32], &[[1; 32]]);
        let runtime = tokio::runtime::Handle::current();
        hub.delivery_queue(&[1; 16])
            .send(Delivery {
                most: 5000,
                user: [1; 16],
                devices_hash,
                from: None,
                copies: vec![(1, sealed)],
                size: 0,
                urgent: true,
                quiet: false,
                from_bot: false,
                request: None,
                stored,
                runtime,
                shown: None,
                shared: None,
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), notified).await.expect("its long poll answers");
        assert_eq!(hub.db.fetch(&[1; 16], 10).wait().unwrap().len(), 1);
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while recorder.sent.lock().unwrap().is_empty() {
            assert!(std::time::Instant::now() < until, "pushed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(recorder.sent.lock().unwrap()[0].url.ends_with("/3/device/a1b2c3"));

        // One from the operator's bots: stored the same, counted as `bot-yo`, not `yo-in`.
        let (stored, outcome) = tokio::sync::oneshot::channel();
        let mut sealed = vec![1; 1024];
        sealed[0] = oyip::seal::envelope::SEALED;
        let runtime = tokio::runtime::Handle::current();
        hub.delivery_queue(&[1; 16])
            .send(Delivery {
                most: 5000,
                user: [1; 16],
                devices_hash,
                from: None,
                copies: vec![(1, sealed)],
                size: 0,
                urgent: true,
                quiet: false,
                from_bot: true,
                request: None,
                stored,
                runtime,
                shown: None,
                shared: None,
            })
            .unwrap();
        assert!(matches!(outcome.await.unwrap(), Ok(Delivered::Stored(_))));
        let yos: Vec<_> = counted(&hub).into_iter().filter(|(kind, _)| kind.contains("yo")).collect();
        assert_eq!(yos, kinds(&[("bot-yo", 1), ("yo-in", 1)]));
    }

    /// The operator's bot accounts (`YO_BOT_ACCOUNTS`): no limit per device or user, their uploads counted apart.
    #[test]
    fn bot_accounts_are_not_limited_and_counted_apart() {
        let config = Config { bots: vec![("YoGPT".into(), [5; 16]), ("PING".into(), [6; 16])], ..Config::for_tests() };
        let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
        let (bot, person) = (
            Signed { device_id: [1; 16], user_id: [5; 16], app: crate::apps::test_app() },
            Signed { device_id: [2; 16], user_id: [7; 16], app: crate::apps::test_app() },
        );
        for _ in 0..3 {
            assert!(hub.limit_signed(&bot, "lookup", &bot.device_id, 1, DAY).is_ok());
        }
        assert!(hub.limit_signed(&person, "lookup", &person.device_id, 1, DAY).is_ok());
        assert!(hub.limit_signed(&person, "lookup", &person.device_id, 1, DAY).is_err(), "a person's limit holds");
        assert_eq!((hub.bot(&[5; 16]), hub.bot(&[6; 16]), hub.bot(&[7; 16])), (Some(0), Some(1), None));
        hub.count_upload(&[5; 16], 1000);
        hub.count_upload(&[5; 16], 1000);
        hub.count_upload(&[6; 16], 1000);
        hub.count_upload(&[7; 16], 24);
        let rows =
            [("bot-media", 3), ("bot-media:PING", 1), ("bot-media:YoGPT", 2), ("media-in", 1), ("media-in-bytes", 24)];
        assert_eq!(counted(&hub), kinds(&rows));
    }

    #[tokio::test]
    async fn an_inbox_answer_holds_its_place_until_it_is_sent() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let answer = held(vec![7; 1000], hub.fetching([1; 16]).unwrap());
        assert_eq!(hub.under_way(), (0, 1), "made, not sent");
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.len(), 1000);
        assert_eq!(hub.under_way(), (0, 0), "sent");
    }

    fn apns_hub(limits: config::Limits) -> (Arc<Hub>, Arc<push::Recorder>) {
        let apns = config::ApnsConfig {
            key_pem: include_str!("../tests/fixtures/test-apns.p8").into(),
            key_id: "KEYID12345".into(),
            team_id: "TEAMID1234".into(),
            topic: "co.justyo.app".into(),
        };
        let recorder = Arc::new(push::Recorder::default());
        let hub = Hub::new(
            {
                let mut c = Config { limits: limits.clone(), ..Config::for_tests() };
                c.yo_mut().apns = Some(apns);
                c.yo_mut().limits = limits;
                c
            },
            recorder.clone(),
        )
        .unwrap();
        (hub, recorder)
    }

    /// LEO with one device that gets pushes; the hash a delivery to it names.
    fn leo(hub: &Hub, app: Option<&str>) -> [u8; 32] {
        let device = NewDevice {
            device_id: [1; 16],
            device_key: [1; 32],
            auth_key: [1; 32],
            registration_id: 1,
            push_platform: api::PUSH_APNS,
            push_token: b"a1b2c3".to_vec(),
            app: app.map(str::to_owned),
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db.register("yo", b"LEO", "LEO", &[1; 16], &[1; 32], &device, &prekeys, 10, None, 0).wait().unwrap();
        oyip::net::devices::hash(&[1; 32], &[[1; 32]])
    }

    fn pushes(recorder: &push::Recorder) -> usize {
        recorder.sent.lock().unwrap().iter().filter(|r| r.url.contains("/3/device/")).count()
    }

    /// Spec 4.2: one push per device per window; a quiet device's at once, what comes within the window in one push
    /// at its end (urgent if any was); a contact's shorter window ends a request's sooner.
    #[tokio::test]
    async fn pushes_to_a_device_are_paced_per_window() {
        let (hub, recorder) = apns_hub(config::Limits::unlimited());
        let wake = || db::Wake {
            app: "yo".into(),
            asleep: None,
            device_id: [1; 16],
            push_platform: api::PUSH_APNS,
            push_token: b"a1b2c3".to_vec(),
            bot: false,
            waiting: 0,
        };
        let runtime = tokio::runtime::Handle::current();
        let window = Duration::from_millis(400);
        let settle = || tokio::time::sleep(Duration::from_millis(60));
        hub.push_paced(wake(), false, window, &runtime);
        settle().await;
        assert_eq!(pushes(&recorder), 1, "a quiet device's first push goes at once");
        assert!(!hub.push_paced(wake(), false, window, &runtime), "the first of a window is held, not folded");
        for _ in 0..19 {
            assert!(hub.push_paced(wake(), false, window, &runtime), "joins the push held: folded");
        }
        assert!(hub.push_paced(wake(), true, window, &runtime));
        settle().await;
        assert_eq!(pushes(&recorder), 1, "held for the end of the window");
        tokio::time::sleep(window).await;
        assert_eq!(pushes(&recorder), 2, "one push for all that came within it");
        let last = recorder.sent.lock().unwrap().last().cloned().unwrap();
        assert!(last.headers.iter().any(|(k, v)| k == "apns-priority" && v == "10"), "urgent, as one of them was");
        tokio::time::sleep(window).await;
        hub.push_paced(wake(), false, window, &runtime);
        settle().await;
        assert_eq!(pushes(&recorder), 3, "quiet again: at once");

        // A request's window (long) held, then a contact's delivery (short window): it goes at the short one's end.
        tokio::time::sleep(window).await;
        hub.push_paced(wake(), false, window, &runtime);
        hub.push_paced(wake(), false, Duration::from_secs(30), &runtime);
        settle().await;
        assert_eq!(pushes(&recorder), 4);
        hub.push_paced(wake(), false, Duration::from_millis(100), &runtime);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(pushes(&recorder), 5, "the contact's window ends it");
        hub.forget_pushes(std::time::Instant::now());
    }

    /// Spec 4.2: a device in backlog pacing gets one push per `push_backlog_interval_s`, also when its deliveries
    /// come more than a minute apart: the hourly-minute cleanup forgets no push whose window is still open.
    #[tokio::test]
    async fn backlog_pacing_outlives_the_minutes_cleanup() {
        let limits = config::Limits { push_backlog: 50, push_backlog_interval_s: 600, ..config::Limits::default() };
        let (hub, recorder) = apns_hub(limits);
        let wake = || db::Wake {
            app: "yo".into(),
            asleep: None,
            device_id: [1; 16],
            push_platform: api::PUSH_APNS,
            push_token: b"a1b2c3".to_vec(),
            bot: false,
            waiting: 51,
        };
        let runtime = tokio::runtime::Handle::current();
        let window = hub.push_window("yo", false, 51);
        hub.push_paced(wake(), false, window, &runtime);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(pushes(&recorder), 1);
        // Two minutes later (the cleanup runs every minute), the next delivery: still within its 10 minutes.
        hub.forget_pushes(std::time::Instant::now() + Duration::from_secs(120));
        hub.push_paced(wake(), false, window, &runtime);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(pushes(&recorder), 1, "held for the end of the backlog window, not pushed at once");
        // Another device, pushed once with nothing held: forgotten past the longest window only.
        hub.push_paced(db::Wake { device_id: [2; 16], ..wake() }, false, window, &runtime);
        hub.forget_pushes(std::time::Instant::now() + Duration::from_secs(599));
        assert_eq!(hub.pushes.lock().unwrap().len(), 2);
        hub.forget_pushes(std::time::Instant::now() + Duration::from_secs(601));
        assert_eq!(hub.pushes.lock().unwrap().len(), 1, "only the one with a push held is kept");
    }

    /// Spec 4.2: a device with more than `push_backlog` envelopes waiting gets one push per
    /// `push_backlog_interval_s`; its backlog is counted by the delivery that stores each envelope.
    #[test]
    fn a_device_with_a_backlog_is_pushed_slowly() {
        let limits = config::Limits { push_backlog: 50, push_backlog_interval_s: 600, ..config::Limits::default() };
        let (hub, _) = apns_hub(limits);
        assert_eq!(hub.push_window("yo", false, 50), Duration::from_millis(1000));
        assert_eq!(hub.push_window("yo", true, 50), Duration::from_millis(10_000));
        assert_eq!(hub.push_window("yo", false, 51), Duration::from_secs(600));
        assert_eq!(hub.push_window("yo", true, 51), Duration::from_secs(600));
        let hash = leo(&hub, None);
        let item = |hash: &[u8; 32]| db::Incoming {
            user: [1; 16],
            devices_hash: *hash,
            from: None,
            copies: vec![(1, &[7; 40])],
            shown: None,
            shared: None,
        };
        for waiting in 1..=3u32 {
            let out = hub.db.deliver(&[item(&hash)], 10, 5000).wait().unwrap();
            let db::Delivered::Stored(devices) = &out[0] else { panic!("stored") };
            assert_eq!(devices[0].waiting, waiting);
        }
    }

    /// Spec 4.1: the envelope bytes sealed deliveries bring one inbox, from every address together (Signal's
    /// inbound message bytes): a burst, then their rate an hour; beyond, `429` naming the recipient with
    /// `Retry-After` in whole minutes (the sender's outbox keeps them). What waits is not capped; fetching is never
    /// limited; a bot account's inbox is not limited.
    #[tokio::test]
    async fn a_recipients_inbound_bytes_are_limited_from_everyone() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        for bot in [false, true] {
            let limits = config::Limits {
                recipient_bytes_burst: 3 * 1032, // an envelope and its framing (`Copies`)
                recipient_bytes_per_hour: 60 * 1024,
                ..config::Limits::unlimited()
            };
            let bots = if bot { vec![("YoGPT".to_owned(), [1; 16])] } else { Vec::new() };
            let hub = Hub::new(
                {
                    let mut c = Config { bots, limits: limits.clone(), ..Config::for_tests() };
                    c.yo_mut().limits = limits;
                    c
                },
                Arc::new(push::Recorder::default()),
            )
            .unwrap();
            let hash = leo(&hub, None);
            let deliver = |i: u8, size: usize| {
                let mut sealed = vec![i; size];
                sealed[0] = oyip::seal::envelope::SEALED;
                let copies = api::Copies { copies: vec![api::CopyFor { device: 1, envelope: sealed.into() }] };
                let mut request = Request::post(api::deliver_path(&[1; 16]))
                    .header(api::HEADER_DEVICES, oyip::b64(&hash))
                    .header(api::HEADER_COPIES, "1")
                    .body(Body::from(oyip::encode(&copies)))
                    .unwrap();
                request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, i], 1))));
                hub.inside().oneshot(request)
            };
            for i in 0..3 {
                assert_eq!(deliver(i, 1024).await.unwrap().status(), 202, "the burst, from three addresses");
            }
            let limited = deliver(9, 1024).await.unwrap();
            if bot {
                assert_eq!(limited.status(), 202, "a bot's inbox takes from everyone");
                continue;
            }
            assert_eq!(limited.status(), 429);
            assert_eq!(limited.headers()["retry-after"], "60", "whole minutes: nothing of the inbox");
            let body = axum::body::to_bytes(limited.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&body[..], b"recipient 60", "the client holds this recipient only");
            // 60 KiB an hour: 1 KiB back in a minute; a small one after a moment's refill only if a token is back.
            tokio::time::sleep(Duration::from_millis(1100)).await;
            assert_eq!(deliver(10, 1024).await.unwrap().status(), 429, "a second gives 17 bytes back");
            assert_eq!(hub.db.fetch(&[1; 16], 100).wait().unwrap().len(), 3, "all taken are kept, fetching is free");
        }
    }

    /// What shows a key of before leaves no word that messages are missing at a device it does not reach, whatever it says
    /// of itself; a contact's does.
    #[tokio::test]
    async fn what_shows_a_key_of_before_is_never_missing() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        let (hub, _) = apns_hub(config::Limits { max_pending_per_device: 2, ..config::Limits::unlimited() });
        leo(&hub, None);
        hub.db.second_device_for_tests();
        let hash = oyip::net::devices::hash(&[1; 32], &[[1; 32], [2; 32]]);
        let (before, present) = ([1u8; 16], [3u8; 16]);
        for key in [before, present] {
            hub.db.set_access_key(&[1; 16], &api::access_check(&key), true, &[1]).wait().unwrap().done().unwrap();
        }
        for device in [[1; 16], [2; 16]] {
            hub.db.note_takes(&device, true).unwrap();
        }
        let deliver = async |key: [u8; 16], to: &[u8]| {
            let envelope = || vec![oyip::seal::envelope::SEALED; 1024].into();
            let copies = to.iter().map(|n| api::CopyFor { device: *n, envelope: envelope() }).collect();
            let mut request = Request::post(api::deliver_path(&[1; 16]))
                .header(api::HEADER_DEVICES, oyip::b64(&hash))
                .header(api::HEADER_COPIES, "1")
                .header(api::HEADER_URGENT, "true")
                .header(api::HEADER_RETIRED, api::RETIRED_WORD)
                .header(api::HEADER_ACCESS, oyip::b64(&key))
                .body(Body::from(oyip::encode(&api::Copies { copies })))
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
            hub.inside().oneshot(request).await.unwrap().status().as_u16()
        };
        for _ in 0..2 {
            assert_eq!(deliver(present, &[2]).await, 202);
        }
        assert_eq!(deliver(before, &[1, 2]).await, 202);
        assert_eq!(hub.db.left_out(&[2; 16]).unwrap(), None, "no room there, and nothing said of it");
        assert_eq!(deliver(present, &[1, 2]).await, 202);
        assert!(hub.db.left_out(&[2; 16]).unwrap().is_some(), "a contact's is missing there");
    }

    /// Spec 1.1: a delivery to one account on a group send token, said to be shown and stored, is counted: a bare total.
    /// One that shows the contact's key may be anything and is not guessed at.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delivery_on_a_groups_token_is_counted_as_a_bare_total() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        let (hub, _) = apns_hub(config::Limits::unlimited());
        let hash = leo(&hub, None);
        let token = groups::tests::token(&hub, &[1; 16]);
        let key = [3u8; 16];
        hub.db.set_access_key(&[1; 16], &api::access_check(&key), true, &[1]).wait().unwrap().done().unwrap();
        let deliver = async |shows: (&'static str, String), urgent: Option<&'static str>, hash: [u8; 32]| {
            let envelope = vec![oyip::seal::envelope::SEALED; 1024].into();
            let copies = api::Copies { copies: vec![api::CopyFor { device: 1, envelope }] };
            let mut request = Request::post(api::deliver_path(&[1; 16]))
                .header(api::HEADER_DEVICES, oyip::b64(&hash))
                .header(api::HEADER_COPIES, "1")
                .header(shows.0, shows.1);
            if let Some(urgent) = urgent {
                request = request.header(api::HEADER_URGENT, urgent);
            }
            let mut request = request.body(Body::from(oyip::encode(&copies))).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
            hub.inside().oneshot(request).await.unwrap().status().as_u16()
        };
        let group = || (api::HEADER_GROUP_SEND, token.clone());
        for _ in 0..2 {
            assert_eq!(deliver(group(), Some("true"), hash).await, 202);
        }
        // A friend's, whatever it is; what nobody is shown (a receipt, a change); one that does not say; one not taken.
        assert_eq!(deliver((api::HEADER_ACCESS, oyip::b64(&key)), Some("true"), hash).await, 202);
        assert_eq!(deliver(group(), Some("false"), hash).await, 202);
        assert_eq!(deliver(group(), None, hash).await, 202);
        assert_eq!(deliver(group(), Some("true"), [0; 32]).await, 409);
        assert_eq!(deliver((api::HEADER_GROUP_SEND, "x".into()), Some("true"), hash).await, 403);
        hub.flush_events(60_000).unwrap();
        let counted: Vec<(String, i64, i64)> = hub
            .db
            .conn()
            .prepare("SELECT key, hour, value FROM stat WHERE metric = 'group-alone'")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(counted, [(String::new(), 0, 2)], "the hour and how many, nothing else");
    }

    /// Spec 3.3, earlier keys: what shows one is taken for a device that said it knows what comes so, marked, a few a day,
    /// small, and never with a push. For any other device it is refused, as before.
    #[tokio::test]
    async fn a_key_of_before_is_taken_only_for_a_device_that_knows_it() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use oyip::seal::envelope::{EARLIER, SEALED};
        use tower::ServiceExt;
        let limits = config::Limits { push_window_contact_ms: 0, ..config::Limits::unlimited() };
        let (hub, recorder) = apns_hub(limits);
        let hash = leo(&hub, None);
        let (before, present) = ([1u8; 16], [3u8; 16]);
        for key in [before, present] {
            hub.db.set_access_key(&[1; 16], &api::access_check(&key), true, &[1]).wait().unwrap().done().unwrap();
        }
        let deliver = |key: [u8; 16], says: bool, first: u8, size: usize| {
            let mut sealed = vec![9; size];
            sealed[0] = first;
            let copies = api::Copies { copies: vec![api::CopyFor { device: 1, envelope: sealed.into() }] };
            let mut request = Request::post(api::deliver_path(&[1; 16]))
                .header(api::HEADER_DEVICES, oyip::b64(&hash))
                .header(api::HEADER_COPIES, "1")
                .header(api::HEADER_ACCESS, oyip::b64(&key));
            if says {
                request = request.header(api::HEADER_RETIRED, api::RETIRED_WORD);
            }
            let mut request = request.body(Body::from(oyip::encode(&copies))).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
            let answer = hub.inside().oneshot(request);
            async move {
                let (head, body) = answer.await.unwrap().into_parts();
                let mut headers: Vec<_> =
                    head.headers.iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned())).collect();
                headers.sort();
                headers.retain(|(name, _)| name != "date");
                (head.status.as_u16(), headers, axum::body::to_bytes(body, usize::MAX).await.unwrap().to_vec())
            }
        };
        let pushes = || {
            let sent = std::mem::take(&mut *recorder.sent.lock().unwrap());
            sent.iter().filter(|r| r.url.contains("/3/device/")).count()
        };
        let held = || -> Vec<u8> {
            let items = hub.db.fetch_here(&[1; 16], 100).unwrap();
            items.iter().map(|(_, envelope, _)| envelope[0]).collect()
        };
        // An app of before: refused, as ever.
        let never = deliver([4; 16], true, SEALED, 1024).await;
        assert_eq!(never.0, 403);
        assert_eq!(deliver(before, true, SEALED, 1024).await, never);
        assert_eq!(deliver(before, false, SEALED, 1024).await, never);
        // One that knows it.
        hub.db.note_takes(&[1; 16], true).unwrap();
        assert_eq!(deliver(before, false, SEALED, 1024).await, never, "it does not say so");
        assert_eq!(deliver([4; 16], true, SEALED, 1024).await, never, "a key nobody had");
        assert_eq!(deliver(before, true, SEALED, 16 * 1024).await, never, "larger than a key's word");
        assert_eq!(deliver(before, true, EARLIER, 1024).await.0, 400, "the mark is the hub's alone");
        assert!(held().is_empty());
        for n in 1..=mail::EARLIER_A_DAY {
            assert_eq!(deliver(before, true, SEALED, 4096).await.0, 202, "{n}");
        }
        assert_eq!(held(), [EARLIER; mail::EARLIER_A_DAY as usize]);
        let limited = deliver(before, true, SEALED, 1024).await;
        assert_eq!((limited.0, &limited.2[..]), (429, &b"recipient 3600"[..]), "as any limit of this inbox");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(pushes(), 0, "never a push");
        assert!(!hub.db.still_waits(&[1; 16]).unwrap(), "nor does one wait for them");
        let starts = oyip::b64(&[EARLIER, SEALED, 0]);
        assert_eq!(&starts[..2], db::EARLIER_STARTS, "as the mesh has them");
        // Its friends' go on, with a push; what showed the present key is not marked.
        assert_eq!(deliver(present, true, SEALED, 1024).await.0, 202);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!((pushes(), held().last()), (1, Some(&SEALED)));
        // The app put back to a version of before: as before.
        hub.db.note_takes(&[1; 16], false).unwrap();
        assert_eq!(deliver(before, true, SEALED, 1024).await, never);
        hub.db.delete_account(&[1; 16], now_ms()).wait().unwrap().done().unwrap();
        for table in ["account_retired_key", "device_takes_earlier"] {
            let count = format!("SELECT count(*) FROM {table}");
            assert_eq!(hub.db.conn().query_row(&count, [], |r| r.get::<_, i64>(0)).unwrap(), 0, "{table}");
        }
    }

    /// Spec 3.3, earlier keys: each has its own few a day and its own few waiting. Who uses up one of them hears the same as
    /// ever and takes nothing from who shows another.
    #[tokio::test]
    async fn each_key_of_before_has_room_of_its_own() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        let (hub, _) = apns_hub(config::Limits::unlimited());
        let hash = leo(&hub, None);
        let (first, second, present) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        for key in [first, second, present] {
            hub.db.set_access_key(&[1; 16], &api::access_check(&key), true, &[1]).wait().unwrap().done().unwrap();
        }
        hub.db.note_takes(&[1; 16], true).unwrap();
        let deliver_to = |hash: [u8; 32], key: [u8; 16], n: u8| {
            let mut sealed = vec![9; 1024];
            (sealed[0], sealed[1], sealed[2]) = (oyip::seal::envelope::SEALED, key[0], n);
            let copies = api::Copies { copies: vec![api::CopyFor { device: 1, envelope: sealed.into() }] };
            let mut request = Request::post(api::deliver_path(&[1; 16]))
                .header(api::HEADER_DEVICES, oyip::b64(&hash))
                .header(api::HEADER_COPIES, "1")
                .header(api::HEADER_ACCESS, oyip::b64(&key))
                .header(api::HEADER_RETIRED, api::RETIRED_WORD)
                .body(Body::from(oyip::encode(&copies)))
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
            let answer = hub.inside().oneshot(request);
            async move {
                let (head, body) = answer.await.unwrap().into_parts();
                (head.status.as_u16(), axum::body::to_bytes(body, usize::MAX).await.unwrap().to_vec())
            }
        };
        let deliver = |key, n| deliver_to(hash, key, n);
        let most = mail::EARLIER_A_DAY as u8;
        let limited = (429, b"recipient 3600".to_vec());
        // What was not taken, the sender's list of the devices being old, is none of the day's.
        for n in 0..10 {
            assert_eq!(deliver_to([0; 32], first, 100 + n).await.0, 409, "{n}");
        }
        for n in 0..most {
            assert_eq!(deliver(first, n).await.0, 202, "{n}");
        }
        assert_eq!(deliver(first, most).await, limited);
        assert_eq!(deliver_to([0; 32], first, most).await, limited, "nor is more said of the devices then");
        for n in 0..most {
            assert_eq!(deliver(second, n).await.0, 202, "another key's: {n}");
        }
        assert_eq!(deliver(second, most).await, limited, "the same answer, whoever else wrote");
        assert_eq!(hub.db.fetch_here(&[1; 16], 100).unwrap().len(), 2 * most as usize);
        // The answer never tells whether the device fetched: used up stays used up though all was read, and the next day
        // there is room though nothing was.
        let read: Vec<u64> = hub.db.fetch_here(&[1; 16], 200).unwrap().iter().map(|(id, _, _)| *id).collect();
        hub.db.ack(&[1; 16], &read).await.unwrap();
        assert_eq!(deliver(first, 90).await, limited, "all was read");
        for day in 1..=2 {
            hub.limiter.forget_idle(Duration::ZERO);
            for n in 0..most {
                assert_eq!(deliver(first, n + day * 40).await.0, 202, "{day} {n}: nothing was read");
            }
            assert_eq!(deliver(first, 91).await, limited);
        }
    }

    /// Spec 3.3, earlier keys: who shows one hears of the account's devices only so often a day, and one account takes only
    /// so many with all of them; what comes with its present key goes on.
    #[tokio::test]
    async fn keys_of_before_say_and_take_only_so_much_a_day() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        let (hub, _) = apns_hub(config::Limits::unlimited());
        let hash = leo(&hub, None);
        for key in 1..=6 {
            hub.db.set_access_key(&[1; 16], &api::access_check(&[key; 16]), true, &[1]).wait().unwrap().done().unwrap();
        }
        hub.db.note_takes(&[1; 16], true).unwrap();
        let deliver_to = |hash: [u8; 32], key: [u8; 16], n: u8| {
            let mut sealed = vec![9; 1024];
            (sealed[0], sealed[1], sealed[2]) = (oyip::seal::envelope::SEALED, key[0], n);
            let copies = api::Copies { copies: vec![api::CopyFor { device: 1, envelope: sealed.into() }] };
            let mut request = Request::post(api::deliver_path(&[1; 16]))
                .header(api::HEADER_DEVICES, oyip::b64(&hash))
                .header(api::HEADER_COPIES, "1")
                .header(api::HEADER_ACCESS, oyip::b64(&key))
                .header(api::HEADER_RETIRED, api::RETIRED_WORD)
                .body(Body::from(oyip::encode(&copies)))
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
            let answer = hub.inside().oneshot(request);
            async move {
                let (head, body) = answer.await.unwrap().into_parts();
                (head.status.as_u16(), axum::body::to_bytes(body, usize::MAX).await.unwrap().to_vec())
            }
        };
        let limited = (429, b"recipient 3600".to_vec());
        let most = mail::EARLIER_A_DAY as u8;
        for n in 0..mail::EARLIER_BACK_A_DAY as u8 + most {
            assert_eq!(deliver_to([0; 32], [1; 16], n).await.0, 409, "{n}");
        }
        assert_eq!(deliver_to([0; 32], [1; 16], 200).await, limited, "no more of the devices");
        assert_eq!(deliver_to(hash, [1; 16], 201).await, limited);
        // One used up leaves the others theirs, until the account has had its day's.
        for key in 2..=4 {
            for n in 0..most {
                assert_eq!(deliver_to(hash, [key; 16], n).await.0, 202, "{key} {n}");
            }
        }
        assert_eq!(4 * mail::EARLIER_A_DAY, mail::EARLIER_OF_ALL_A_DAY);
        assert_eq!(deliver_to(hash, [5; 16], 0).await, limited);
        assert_eq!(deliver_to(hash, [6; 16], 0).await.0, 202, "the present one");
    }

    /// The operator's "Requests 24h": a signed request counted by its sender in its hour, kept 25 hours.
    #[test]
    fn signed_requests_are_counted_by_sender_for_a_day() {
        let hub = Hub::new(Config::for_tests(), Arc::new(push::Recorder::default())).unwrap();
        let hour = 3_600_000;
        hub.db.count_request(&[5; 16], 100 * hour).unwrap();
        hub.db.count_request(&[5; 16], 100 * hour + 1).unwrap();
        hub.db.count_request(&[6; 16], 120 * hour).unwrap();
        let rows = |hub: &Hub| -> Vec<(Vec<u8>, i64, i64)> {
            hub.db
                .conn()
                .prepare("SELECT user_id, hour, n FROM stat_request ORDER BY hour")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(rows(&hub), vec![(vec![5; 16], 100, 2), (vec![6; 16], 120, 1)]);
        hub.db.count_request(&[6; 16], 126 * hour).unwrap();
        assert_eq!(rows(&hub), vec![(vec![6; 16], 120, 1), (vec![6; 16], 126, 1)], "older than 25 hours: gone");
    }
}
