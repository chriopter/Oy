//! Services on the mesh (spec 4.5): every node runs its own instance of each service the operator pinned, as a
//! linked device of the service's one account; the synced tables say which services run, which instance handles a
//! trigger (a message, a timer, a web call), and what the service remembers. Oy starts and watches the instances
//! itself, and serves each a Unix socket of its own (`OY_SVC_SOCKET`).
use crate::murmur::params;
use crate::murmur::{statement, Statement, Store};
use crate::{now_ms, Hub};
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, Notify};

/// How long a claim holds without a renewal (spec 4.5: `until`).
pub const LEASE_MS: u64 = 30_000;
/// How long another node waits for the origin's instance before it claims (spec 4.5).
pub const FALLBACK_MS: u64 = 3_000;
/// Local first (spec 4.5): how long after a message came in its origin may still answer it before any claim; after
/// that it claims it as any other.
pub const LOCAL_MS: u64 = 5_000;
/// Local first: how long another node waits for a message of an origin that answers so (its done comes after its
/// answer) before it claims.
pub const LOCAL_FALLBACK_MS: u64 = 15_000;
/// What clocks may be apart: a claim is taken over only this long after its `until`.
pub const CLOCK_MARGIN_MS: u64 = 2_000;
/// A message older than this is not claimed any more.
pub const MESSAGE_AGE_MS: u64 = 10 * 60_000;
/// Claim rows are deleted this long after their `until`.
pub const CLAIM_KEPT_MS: u64 = 24 * 3_600_000;
/// A removed state row (value none, its key and version kept) goes this long after its removal (spec 4.5): its key may
/// name a user. `YO_TEST_SVC_GONE_MS` the tests' shorter, never set on a hub.
fn state_gone_kept_ms() -> u64 {
    static KEPT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *KEPT.get_or_init(|| test_ms("YO_TEST_SVC_GONE_MS").unwrap_or(24 * 3_600_000))
}
/// How often a node sweeps old claims and removed state rows: hourly; `YO_TEST_SVC_SWEEP_MS` the tests' shorter.
fn sweep_every() -> Duration {
    static EVERY: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *EVERY.get_or_init(|| Duration::from_millis(test_ms("YO_TEST_SVC_SWEEP_MS").unwrap_or(3_600_000)))
}
/// Whether this write of a node's withdrawal of a handed web call (its own claim), or this check of whose claim it is,
/// is to fail as a failed write or read barrier would (a leader election): the first `YO_TEST_SVC_WITHDRAW_FAILS`
/// writes and `YO_TEST_SVC_VERIFY_FAILS` checks, for the tests; never set on a hub.
fn withdraw_fails() -> bool {
    static LEFT: std::sync::OnceLock<std::sync::atomic::AtomicU64> = std::sync::OnceLock::new();
    test_fails(&LEFT, "YO_TEST_SVC_WITHDRAW_FAILS")
}
fn verify_fails() -> bool {
    static LEFT: std::sync::OnceLock<std::sync::atomic::AtomicU64> = std::sync::OnceLock::new();
    test_fails(&LEFT, "YO_TEST_SVC_VERIFY_FAILS")
}
/// Whether this write of a web call into the mesh, done, is told as one whose outcome is not known (`TimedOut`: the leader
/// gone before its answer came back): the first `YO_TEST_SVC_HAND_UNKNOWN`, for the tests; never set on a hub.
fn hand_unknown() -> bool {
    static LEFT: std::sync::OnceLock<std::sync::atomic::AtomicU64> = std::sync::OnceLock::new();
    test_fails(&LEFT, "YO_TEST_SVC_HAND_UNKNOWN")
}
fn test_fails(left: &std::sync::OnceLock<std::sync::atomic::AtomicU64>, var: &str) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    let left = left.get_or_init(|| AtomicU64::new(test_ms(var).unwrap_or(0)));
    left.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok()
}
fn test_ms(var: &str) -> Option<u64> {
    std::env::var(var).ok().and_then(|ms| ms.parse().ok())
}
/// An origin node's instance counts as there while it was seen this recently (`service_instance.seen_at`).
pub const ALIVE_MS: u64 = 30_000;
/// How often a node notes its running instances (`seen_at`).
const HEARTBEAT: Duration = Duration::from_secs(10);
/// How often the supervisor compares what runs with the table.
const SUPERVISE: Duration = Duration::from_secs(2);
/// A link code is offered this long (the link's own lifetime, spec 2.5).
const LINK_MS: u64 = 10 * 60_000;
/// Limits (spec 4.5).
pub const VALUE_MAX: usize = 4096;
pub const KEY_MAX: usize = 128;
pub const STATE_ROWS_MAX: i64 = 100_000;
pub const STATE_BYTES_MAX: i64 = 64 << 20;
pub const TIMERS_MAX: i64 = 100_000;
pub const DONE_ROWS_MAX: usize = 64;
pub const HOOK_BODY_MAX: usize = 64 << 10;
const HOOK_WAIT: Duration = Duration::from_secs(20);
/// A web call handed to the mesh (no instance here): its body at most this, how often its answer (and, at every node,
/// a call to take) is looked for, and after how long one nobody claimed is given up (`503`, try again).
const HANDED_BODY_MAX: usize = 64 * 1024;
const HANDED_POLL: Duration = Duration::from_millis(200);
const HANDED_UNTAKEN: Duration = Duration::from_secs(3);
const HOOKS_OPEN_MAX: usize = 64;
const WAIT_MAX_S: u64 = 60;
/// Restart backoff: from 1 s, doubling, to 5 min; reset after 10 min up.
const BACKOFF_FIRST: Duration = Duration::from_secs(1);
const BACKOFF_MOST: Duration = Duration::from_secs(300);
const UP_RESETS: Duration = Duration::from_secs(600);
const STOP_GRACE: Duration = Duration::from_secs(10);
/// A service asleep (spec 4.5): how soon a timer must be due to keep it awake (it wakes for one due later).
const SLEEP_TIMER_MS: u64 = 5_000;
/// Instances started at once that nothing woke (a node's first start, or one whose sleep it does not know): more wait
/// for the next turn, so a thousand services never start together.
const STARTS_AT_ONCE: usize = 8;
/// How long a start counts as one under way (`STARTS_AT_ONCE`): a service with nothing to do sleeps within it.
const STARTING: Duration = Duration::from_secs(20);
/// How often the services' definitions are read again without a change of the pins (`external`).
const EXTERNALS_EVERY: Duration = Duration::from_secs(60);

/// A service as this node's operator lets it run (spec 4.5): from `services.toml` in the pins directory (every service
/// of the checkout, started the same way), or a `[services.NAME]` of the hub's config. The synced table names services
/// and their arguments, never a program.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    /// The account's app.
    pub app: String,
    /// The program, relative to the services checkout; started directly, never through a shell. Its arguments are the
    /// row's. Or, instead, `[services.NAME.process.PROC]`: several processes, one of them `main`.
    #[serde(default)]
    pub program: String,
    #[serde(default, rename = "process")]
    pub processes: BTreeMap<String, Process>,
    /// The argument lists a row may have, each exactly (none: only no arguments).
    #[serde(default)]
    pub args: Vec<Vec<String>>,
    /// The checkout's commit (its `COMMIT` file): another installed commit is not started.
    pub commit: String,
    /// Its folder in the checkout (a service of `services.toml`): it, links resolved, never leaves the checkout.
    #[serde(skip)]
    pub folder: Option<String>,
    /// Whether it has an address from outside (`/v1/svc/NAME/hook/…`, the API host's `/NAME/…`), for a pin of the
    /// configuration. A service of `services.toml` says so in its own definition (`FOLDER/NAME.toml`: `external`).
    #[serde(default)]
    pub external: bool,
}

/// One process of a service (`[process.PROC]`), run by the node's runner with the same sandbox and limits as every
/// other. `main` is the instance: it gets the service socket, the state and the secrets; the others only what they are
/// given here.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Process {
    /// Absolute (a program of the node), or relative to the checkout.
    pub program: String,
    /// Its arguments; `{checkout}`, `{state}`, `{runtime}` (where the services' sockets are) and `{1}`…`{9}` (the
    /// row's arguments) are put in.
    #[serde(default)]
    pub argv: Vec<String>,
    /// Its environment, with the same placeholders.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Given its socket `{runtime}/PROC.sock` (fd 3, `LISTEN_FDS=1`), only `main` may connect.
    #[serde(default)]
    pub listen: bool,
}

/// How Oy starts the processes of a service (`service_sandbox`).
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Sandbox {
    /// The runner as a unit of the system manager that oy-deploy writes (`oy service-units`), user `oy-svc`, with the
    /// full sandbox. Oy may only start, stop and restart it.
    #[default]
    System,
    /// The runner as a unit of Oy's user's own manager, which Oy writes itself: what an unprivileged sandbox has.
    User,
    /// Plain children, no sandbox: tests and machines without systemd; one process per service only.
    None,
}

/// The services' part of the configuration.
#[derive(Debug, Clone, Default)]
pub struct ServicesConfig {
    pub pins: BTreeMap<String, Pin>,
    /// The services repository's checkout (`service_checkout`).
    pub checkout: Option<PathBuf>,
    /// Where each instance keeps its own state, a directory per service (`service_state`).
    pub state: Option<PathBuf>,
    /// This node's hub for its instances (`OY_SVC_HUB`): the address it listens on.
    pub hub_url: Option<String>,
    /// The pins of the configuration file itself, and the directory of `services.toml`: read again while it runs, so a
    /// service that comes, changes or goes takes effect without a restart.
    pub config_pins: BTreeMap<String, Pin>,
    pub pin_dir: Option<PathBuf>,
    pub sandbox: Sandbox,
    /// Where the services' sockets and environment files are (`service_runtime`, default `run` in `service_state`).
    pub runtime: Option<PathBuf>,
    /// Where their unit files are (`service_units`): default the system's, or this user's runtime ones.
    pub units: Option<PathBuf>,
    /// The node's shared processes (`[shared.NAME]` of `services.toml`), as a pin of their own: no service.
    pub shared: Option<Pin>,
    /// The services' API host (`service_api_host`, e.g. `api.example.org`): its `/NAME/REST` is
    /// `/v1/svc/NAME/hook/REST`, and nothing else is served there.
    pub api_host: Option<String>,
    /// Where `/` on the API host leads (`service_api_home`, an `https://` address); without it `404`.
    pub api_home: Option<String>,
}

/// `services.toml` in the pins directory, oy-deploy's (root's): the checkout's services, each its folder, all started
/// the same way, `{dir}` and `{name}` put in (spec 4.5).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServicesFile {
    app: String,
    commit: String,
    services: BTreeMap<String, String>,
    #[serde(rename = "process")]
    processes: BTreeMap<String, Process>,
    /// Processes of the node, one each for all its services (`[shared.yo]`: `yo serve`, the accounts of every
    /// service in one process), run by the runner beside them; their state is `{state}` of `SHARED`.
    #[serde(default)]
    shared: BTreeMap<String, Process>,
}

/// The pin file as last read with success: its content's digest, or None while there is none.
type PinsSeen = Option<[u8; 32]>;

/// The services asleep at this node and their devices, in its runtime directory (`Services::note_asleep`).
const ASLEEP_FILE: &str = "asleep.json";

/// A device id in hex.
fn device_of(hex: &str) -> Option<oyip::DeviceId> {
    crate::blobs::unhex(hex).and_then(|d| <oyip::DeviceId>::try_from(d.as_slice()).ok())
}

/// The name the node's shared processes run under (`_` is in no service's name): their state directory, their cgroup.
pub const SHARED: &str = "_shared";

/// The name of the pins file.
pub const SERVICES_FILE: &str = "services.toml";

/// A service's folder in the checkout: relative, of a–z 0–9 _ - and /, nothing that leaves it.
fn dir_ok(dir: &str) -> bool {
    program_ok(dir) && dir.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-/".contains(&b))
}

impl ServicesConfig {
    /// The pins of `services.toml` in `dir`, added to `pins`; a name pinned twice is an error.
    pub fn read_pin_files(&mut self, dir: &Path) -> Result<(), String> {
        // A config named without a directory (`--config oy.toml`) is in the working directory.
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        let path = dir.join(SERVICES_FILE);
        let Ok(text) = std::fs::read_to_string(&path) else { return self.check() };
        let file: ServicesFile = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if !file.shared.is_empty() {
            for (proc, p) in &file.shared {
                let named = (1..=16).contains(&proc.len())
                    && proc.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                if !named || !(p.program.starts_with('/') || p.program == OY_PROGRAM || program_ok(&p.program)) {
                    return Err(format!("{}: [shared.{proc}]: a name of a–z 0–9 -, a program", path.display()));
                }
            }
            if file.commit.len() < 7 || !file.commit.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("{}: commit: at least 7 hex digits", path.display()));
            }
            self.shared = Some(Pin {
                app: file.app.clone(),
                processes: file
                    .shared
                    .iter()
                    .map(|(n, p)| (n.clone(), Process { listen: false, ..p.clone() }))
                    .collect(),
                commit: file.commit.clone(),
                ..Pin::default()
            });
        }
        for (name, folder) in file.services {
            if !dir_ok(&folder) {
                return Err(format!("{}: service {name}: a folder inside the checkout", path.display()));
            }
            let fill = |text: &str| text.replace("{dir}", &folder).replace("{name}", &name);
            let processes = file
                .processes
                .iter()
                .map(|(proc, p)| {
                    let process = Process {
                        program: fill(&p.program),
                        argv: p.argv.iter().map(|a| fill(a)).collect(),
                        env: p.env.iter().map(|(k, v)| (k.clone(), fill(v))).collect(),
                        listen: p.listen,
                    };
                    (proc.clone(), process)
                })
                .collect();
            let pin = Pin {
                app: file.app.clone(),
                program: String::new(),
                processes,
                args: Vec::new(),
                commit: file.commit.clone(),
                folder: Some(folder.clone()),
                external: false,
            };
            if self.pins.insert(name.clone(), pin).is_some() {
                return Err(format!("{}: service {name} is pinned twice", path.display()));
            }
        }
        self.check()
    }

    /// Every pin well formed: a service name as an app's, a program inside the checkout, a commit in hex.
    pub fn check(&self) -> Result<(), String> {
        for (name, pin) in &self.pins {
            if !name_ok(name) || name == "runner" {
                return Err(format!(
                    "[services.{name}]: a service is named by 2–16 of a–z, 0–9 and -, a letter first, not runner"
                ));
            }
            if pin.processes.is_empty() && !program_ok(&pin.program) {
                return Err(format!("[services.{name}] program: a relative path inside the checkout"));
            }
            if !pin.processes.is_empty() {
                if !pin.program.is_empty() || !pin.processes.contains_key("main") {
                    return Err(format!("[services.{name}]: processes, one of them main, or a program"));
                }
                for (proc, p) in &pin.processes {
                    let named = (1..=16).contains(&proc.len())
                        && proc.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                    let program = p.program.starts_with('/') || program_ok(&p.program);
                    // `oy` is Oy's socket's name (`oy.sock`) beside the processes'.
                    if !named || !program || (proc == "main" && p.listen) || proc == "oy" {
                        return Err(format!(
                            "[services.{name}.process.{proc}]: a name of a–z 0–9 -, a program; main never listens"
                        ));
                    }
                }
            }
            if pin.commit.len() < 7 || !pin.commit.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("[services.{name}] commit: at least 7 hex digits"));
            }
        }
        Ok(())
    }
}

/// A service's name: an app's rule (spec 4.4).
pub fn name_ok(name: &str) -> bool {
    (2..=16).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn program_ok(program: &str) -> bool {
    let path = Path::new(program);
    !program.is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// A secret's name: what it is in the instance's environment.
pub fn secret_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_uppercase()
        && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !name.starts_with("OY_")
        && !steers_a_program(name)
}

/// A variable that changes what a program loads or runs rather than what it is told (the loader's, an
/// interpreter's, a shell's): never a secret, never passed to a service from Oy (spec 4.5).
pub fn steers_a_program(name: &str) -> bool {
    const PREFIXES: [&str; 20] = [
        "LD_",
        "GLIBC_",
        "MALLOC_",
        "PYTHON",
        "PERL",
        "RUBY",
        "GEM_",
        "BUNDLE_",
        "NODE_",
        "NPM_",
        "JAVA_",
        "_JAVA_",
        "JDK_",
        "DOTNET_",
        "COREHOST_",
        "LUA_",
        "GCONV_",
        "SSL_",
        "GIT_",
        "RUST",
    ];
    const NAMES: [&str; 14] = [
        // The service host's Python (`oy service-script`): only a pin's own `env` names it.
        "OY_SVC_PYTHON",
        "PATH",
        "HOME",
        "ENV",
        "BASH_ENV",
        "SHELL",
        "IFS",
        "TMPDIR",
        "HOSTALIASES",
        "LOCALDOMAIN",
        "RES_OPTIONS",
        "CLASSPATH",
        "PHPRC",
        "PHP_INI_SCAN_DIR",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p)) || NAMES.contains(&name)
}

/// A claim id: 32 hex digits.
fn claim_id_ok(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn text_ok(text: &str, most: usize) -> bool {
    !text.is_empty() && text.len() <= most && !text.chars().any(char::is_control)
}

/// The node's number and the time (ms) an inbox id was given at (`db::inbox`: the time in its upper bits, the node's
/// number in its lowest ten): a message's origin (spec 4.5). `Tables::inbox_origin` names the node.
pub fn inbox_origin(id: u64) -> (u64, u64) {
    const EPOCH_50US: u64 = 1_767_225_600 * 20_000;
    let tag = id & 1023;
    let tick = (id >> 10) >> 4;
    (tag, (tick + EPOCH_50US) / 20)
}

/// The claim id of a timer's occurrence: its id and generation, so a timer set again is a new one.
pub fn timer_claim(service: &str, id: &str, generation: i64) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(b"oy service timer v1\0")
        .chain_update(service.as_bytes())
        .chain_update(b"\0")
        .chain_update(id.as_bytes())
        .chain_update(generation.to_be_bytes())
        .finalize();
    crate::blobs::hex(&digest[..16])
}

// ---- the table side ----

/// What a claim row says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub node: String,
    pub round: i64,
    pub lease: i64,
    pub until: u64,
    pub done: bool,
}

/// How a trigger came: what decides who may claim it first.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Trigger {
    /// A message: the inbox id of the instance's copy (its origin and time are in it).
    #[serde(default)]
    pub inbox: Option<u64>,
    /// A timer: its id and generation.
    #[serde(default)]
    pub timer: Option<TimerRef>,
    /// A message: the instance answers it at once if it may (local first), and writes its claim with its done after.
    #[serde(default)]
    pub local: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TimerRef {
    pub id: String,
    pub generation: i64,
}

/// `/claim`'s answers (spec 4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claimed {
    /// This instance holds it: its round, and until when.
    Held { round: i64, until: u64 },
    /// This node did it, in that round.
    Done { round: i64 },
    /// Local first: answer it now (it starts before `by`), then write its claim and done in one (`done_local`).
    Local { by: u64 },
    /// Not yet: ask again after this long.
    Wait(u64),
    /// Another instance did it.
    Taken,
    /// Too old to claim (a message past `MESSAGE_AGE_MS`).
    Expired,
}

/// A state change or a timer of a done write.
#[derive(Debug, Clone, Deserialize)]
pub struct StateChange {
    pub key: String,
    pub value: Option<String>,
    pub version: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TimerChange {
    pub id: String,
    /// None: the timer goes.
    pub due: Option<u64>,
    #[serde(default)]
    pub data: Option<String>,
    /// Only if the timer is still this occurrence (a timer's own job moving or ending it).
    #[serde(default)]
    pub generation: Option<i64>,
}

/// Why a done write was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The claim is not this instance's round any more.
    Lost,
    /// A state row is not at the version read: the current one.
    Moved {
        key: String,
        value: Option<String>,
        version: i64,
    },
    /// Over a limit of the service.
    Full,
    /// The timer occurrence its own job moves or ends is not there any more (cancelled, set again).
    TimerGone(String),
    /// Ask again (no leader, a write of unknown outcome): `503`.
    Later(String),
    Bad(String),
}

fn later(error: &rusqlite::Error) -> bool {
    match error {
        rusqlite::Error::ToSqlConversionFailure(cause) => cause.downcast_ref::<std::io::Error>().is_some_and(|e| {
            use std::io::ErrorKind::*;
            matches!(e.kind(), NotConnected | TimedOut | WouldBlock | Interrupted | ResourceBusy | ConnectionReset)
        }),
        _ => false,
    }
}

/// Whether a write that failed may have run all the same, or may still (Murmur: `TimedOut`, and only that).
fn outcome_unknown(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::ToSqlConversionFailure(cause)
        if cause.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut))
}

/// A row of `service`: name, app, args, enabled.
pub type ServiceRow = (String, String, Vec<String>, bool);
/// A timer: due, the node that set it, its generation, its data.
type TimerRow = (u64, String, i64, Option<String>);

/// The synced tables of the services, as one node sees and writes them.
pub struct Tables {
    store: Arc<StoreRef>,
    node: String,
}

/// The store, behind the hub (which owns it); in unit tests a database of its own.
pub enum StoreRef {
    Hub(Weak<Hub>),
    #[cfg(test)]
    Db(Arc<crate::db::Db>),
}

/// The database behind a `StoreRef`, held while it is used.
enum Held {
    Hub(Arc<Hub>),
    #[cfg(test)]
    Db(Arc<crate::db::Db>),
}

impl Held {
    fn db(&self) -> &crate::db::Db {
        match self {
            Held::Hub(hub) => &hub.db,
            #[cfg(test)]
            Held::Db(db) => db,
        }
    }

    fn store(&self) -> rusqlite::Result<&Store> {
        self.db().murm.as_ref().ok_or(rusqlite::Error::InvalidQuery)
    }
}

impl StoreRef {
    fn hold(&self) -> rusqlite::Result<Held> {
        match self {
            StoreRef::Hub(hub) => hub.upgrade().map(Held::Hub).ok_or(rusqlite::Error::InvalidQuery),
            #[cfg(test)]
            StoreRef::Db(db) => Ok(Held::Db(db.clone())),
        }
    }
}

impl Tables {
    pub fn new(hub: &Arc<Hub>) -> Option<Self> {
        let node = hub.db.murm.as_ref()?.node_id().to_owned();
        Some(Self { store: Arc::new(StoreRef::Hub(Arc::downgrade(hub))), node })
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    /// The node an inbox id was given at, by name, and when: the name its number has in the mesh (`node_number`), or
    /// `hub-N` for a number no node claimed (a node of a release before, named so).
    fn inbox_origin(&self, id: u64) -> rusqlite::Result<(String, u64)> {
        let (number, at) = inbox_origin(id);
        let named: Option<String> = self.read(|c| {
            c.query_row("SELECT node FROM node_number WHERE number = ?1", [number as i64], |r| r.get(0)).optional()
        })?;
        Ok((named.unwrap_or_else(|| format!("hub-{number}")), at))
    }

    fn read<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let conn = self.store.hold()?.store()?.read()?;
        f(&conn)
    }

    async fn batch(&self, statements: Vec<Statement>) -> rusqlite::Result<Vec<murmur::WriteResult>> {
        let held = self.store.hold()?;
        held.store()?.batch(statements).await
    }

    async fn fresh(&self) -> rusqlite::Result<()> {
        let held = self.store.hold()?;
        held.store()?.fresh().await
    }

    /// Whether every member answers messages local first (`node_feature`, `LEVEL_PAGES`), or only `node`.
    fn local_first(&self, node: Option<&str>) -> rusqlite::Result<bool> {
        let held = self.store.hold()?;
        let conn = held.store()?.read()?;
        match node {
            None => held.db().all_at_level(&conn, crate::db::LEVEL_PAGES),
            Some(node) => held.db().node_at_level(&conn, node, crate::db::LEVEL_PAGES),
        }
    }

    // -- services --

    /// Every row of `service`: name, app, args, enabled.
    pub fn services(&self) -> rusqlite::Result<Vec<ServiceRow>> {
        self.read(|c| {
            let mut stmt = c.prepare("SELECT name, app, args, enabled FROM service ORDER BY name")?;
            let rows = stmt.query_map([], |r| {
                let args: String = r.get(2)?;
                Ok((r.get(0)?, r.get(1)?, serde_json::from_str(&args).unwrap_or_default(), r.get::<_, i64>(3)? != 0))
            })?;
            rows.collect()
        })
    }

    pub async fn add(&self, name: &str, app: &str, args: &[String]) -> rusqlite::Result<()> {
        let args = serde_json::to_string(args).map_err(crate::murmur::sql_err)?;
        let sql = "INSERT INTO service(name, app, args, enabled, changed_at) VALUES(?1, ?2, ?3, 1, ?4)
                   ON CONFLICT(name) DO UPDATE SET app=excluded.app, args=excluded.args, enabled=1, changed_at=excluded.changed_at";
        {
            let stmt = statement(sql, params![name, app, args, now_ms() as i64])?;
            self.batch(vec![stmt]).await
        }
        .map(drop)
    }

    pub async fn set_args(&self, name: &str, args: &[String]) -> rusqlite::Result<bool> {
        let args = serde_json::to_string(args).map_err(crate::murmur::sql_err)?;
        let sql = "UPDATE service SET args=?2, changed_at=?3 WHERE name=?1";
        Ok({
            let stmt = statement(sql, params![name, args, now_ms() as i64])?;
            self.batch(vec![stmt]).await
        }?[0]
            .changes
            == 1)
    }

    pub async fn enable(&self, name: &str, on: bool) -> rusqlite::Result<bool> {
        let sql = "UPDATE service SET enabled=?2, changed_at=?3 WHERE name=?1";
        Ok({
            let stmt = statement(sql, params![name, on as i64, now_ms() as i64])?;
            self.batch(vec![stmt]).await
        }?[0]
            .changes
            == 1)
    }

    /// Removes the row; with `purge` also its claims, state, timers, secrets and instances.
    pub async fn remove(&self, name: &str, purge: bool) -> rusqlite::Result<bool> {
        let mut batch = vec![statement("DELETE FROM service WHERE name=?1", params![name])?];
        if purge {
            for table in [
                "service_claim",
                "service_state",
                "service_state_floor",
                "service_timer",
                "service_secret",
                "service_instance",
            ] {
                batch.push(statement(&format!("DELETE FROM {table} WHERE service=?1"), params![name])?);
            }
        }
        Ok(self.batch(batch).await?[0].changes == 1)
    }

    // -- secrets --

    pub fn secret_names(&self, service: &str) -> rusqlite::Result<Vec<String>> {
        self.read(|c| {
            let mut stmt = c.prepare("SELECT name FROM service_secret WHERE service=?1 ORDER BY name")?;
            let rows = stmt.query_map([service], |r| r.get(0))?;
            rows.collect()
        })
    }

    pub fn secrets(&self, service: &str) -> rusqlite::Result<BTreeMap<String, String>> {
        self.read(|c| {
            let mut stmt = c.prepare("SELECT name, value FROM service_secret WHERE service=?1")?;
            let rows = stmt.query_map([service], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect()
        })
    }

    pub async fn set_secret(&self, service: &str, name: &str, value: &str) -> rusqlite::Result<()> {
        let sql = "INSERT INTO service_secret(service, name, value) VALUES(?1, ?2, ?3)
                   ON CONFLICT(service, name) DO UPDATE SET value=excluded.value";
        {
            let stmt = statement(sql, params![service, name, value])?;
            self.batch(vec![stmt]).await
        }
        .map(drop)
    }

    pub async fn remove_secret(&self, service: &str, name: &str) -> rusqlite::Result<bool> {
        let sql = "DELETE FROM service_secret WHERE service=?1 AND name=?2";
        Ok({
            let stmt = statement(sql, params![service, name])?;
            self.batch(vec![stmt]).await
        }?[0]
            .changes
            == 1)
    }

    // -- instances --

    /// This node's instance of `service` runs: noted, so others know its node answers (`ALIVE_MS`).
    pub async fn seen(&self, service: &str) -> rusqlite::Result<()> {
        self.seen_all(&[service.to_owned()]).await
    }

    /// `seen` for every one of `services`, in one write (a node of a thousand services writes once, not a thousand
    /// times).
    pub async fn seen_all(&self, services: &[String]) -> rusqlite::Result<()> {
        let sql = "INSERT INTO service_instance(service, node, seen_at) VALUES(?1, ?2, ?3)
                   ON CONFLICT(service, node) DO UPDATE SET seen_at=excluded.seen_at";
        let now = now_ms() as i64;
        let batch: Vec<Statement> = services
            .iter()
            .map(|service| statement(sql, params![service, self.node, now]))
            .collect::<Result<_, _>>()?;
        if batch.is_empty() {
            return Ok(());
        }
        self.batch(batch).await.map(drop)
    }

    /// Whether `node` runs an instance of `service` that was seen lately.
    pub fn alive(&self, service: &str, node: &str, now: u64) -> rusqlite::Result<bool> {
        self.read(|c| {
            c.query_row(
                "SELECT EXISTS(SELECT 1 FROM service_instance WHERE service=?1 AND node=?2 AND seen_at>=?3)",
                params![service, node, now.saturating_sub(ALIVE_MS) as i64],
                |r| r.get(0),
            )
        })
    }

    /// The web calls handed to the mesh that wait for a node to take them (not this node's own, not over).
    fn handed(&self, now: u64) -> rusqlite::Result<Vec<(String, String, String)>> {
        self.read(|c| {
            if !c.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE name = 'service_hook')", [], |r| {
                r.get(0)
            })? {
                return Ok(Vec::new());
            }
            let mut stmt = c.prepare_cached(
                "SELECT h.id, h.service, h.request FROM service_hook h WHERE h.answer IS NULL AND h.until > ?1
                 AND h.origin != ?2 AND NOT EXISTS (SELECT 1 FROM service_claim c WHERE c.service = h.service
                 AND c.id = h.id)",
            )?;
            let rows = stmt.query_map(params![now as i64, self.node], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect()
        })
    }

    /// The answer to a handed web call, once a node wrote it.
    fn handed_answer(&self, id: &str) -> rusqlite::Result<Option<String>> {
        self.read(|c| {
            c.query_row("SELECT answer FROM service_hook WHERE id = ?1", [id], |r| r.get::<_, Option<String>>(0))
                .optional()
                .map(Option::flatten)
        })
    }

    /// Whether handed web calls over for a minute are left.
    fn handed_stale(&self, now: u64) -> rusqlite::Result<bool> {
        self.read(|c| {
            let here: bool =
                c.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE name = 'service_hook')", [], |r| {
                    r.get(0)
                })?;
            if !here {
                return Ok(false);
            }
            c.query_row("SELECT EXISTS(SELECT 1 FROM service_hook WHERE until < ?1)", [now as i64 - 60_000], |r| {
                r.get(0)
            })
        })
    }

    pub async fn offer_link(&self, service: &str, code: &str) -> rusqlite::Result<()> {
        let now = now_ms();
        let sql = "INSERT INTO service_instance(service, node, link, link_until, seen_at) VALUES(?1, ?2, ?3, ?4, ?5)
                   ON CONFLICT(service, node) DO UPDATE SET link=excluded.link, link_until=excluded.link_until, seen_at=excluded.seen_at";
        let stmt = statement(sql, params![service, self.node, code, (now + LINK_MS) as i64, now as i64])?;
        self.batch(vec![stmt]).await.map(drop)
    }

    /// The link codes other nodes' instances of `service` offer now.
    pub fn link_codes(&self, service: &str, now: u64) -> rusqlite::Result<Vec<String>> {
        self.read(|c| {
            let mut stmt = c.prepare(
                "SELECT link FROM service_instance WHERE service=?1 AND node!=?2 AND link IS NOT NULL AND link_until>?3",
            )?;
            let rows = stmt.query_map(params![service, self.node, now as i64], |r| r.get(0))?;
            rows.collect()
        })
    }

    pub async fn linked(&self, service: &str, device: u8) -> rusqlite::Result<()> {
        // Said again at every start (a service woken up): written only when it is news.
        let known: Option<(Option<i64>, bool, i64)> = self.read(|c| {
            c.query_row(
                "SELECT device, link IS NOT NULL, seen_at FROM service_instance WHERE service=?1 AND node=?2",
                params![service, self.node],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
        })?;
        let fresh = |seen: i64| seen >= now_ms().saturating_sub(HEARTBEAT.as_millis() as u64) as i64;
        if known.is_some_and(|(d, linking, seen)| d == Some(device as i64) && !linking && fresh(seen)) {
            return Ok(());
        }
        let sql = "INSERT INTO service_instance(service, node, device, seen_at) VALUES(?1, ?2, ?3, ?4)
                   ON CONFLICT(service, node) DO UPDATE SET device=excluded.device, link=NULL, link_until=NULL, seen_at=excluded.seen_at";
        {
            let stmt = statement(sql, params![service, self.node, device as i64, now_ms() as i64])?;
            self.batch(vec![stmt]).await
        }
        .map(drop)
    }

    pub fn instances(&self, service: &str) -> rusqlite::Result<Vec<Value>> {
        self.read(|c| {
            let mut stmt = c.prepare(
                "SELECT node, device, link IS NOT NULL, seen_at FROM service_instance WHERE service=?1 ORDER BY node",
            )?;
            let rows = stmt.query_map([service], |r| {
                Ok(json!({"node": r.get::<_, String>(0)?, "device": r.get::<_, Option<i64>>(1)?,
                          "linking": r.get::<_, bool>(2)?, "seen_at": r.get::<_, i64>(3)?}))
            })?;
            rows.collect()
        })
    }

    // -- claims --

    pub fn claim_row(&self, service: &str, id: &str) -> rusqlite::Result<Option<Claim>> {
        self.read(|c| {
            c.query_row(
                "SELECT node, round, lease, until, done FROM service_claim WHERE service=?1 AND id=?2",
                params![service, id],
                |r| {
                    Ok(Claim {
                        node: r.get(0)?,
                        round: r.get(1)?,
                        lease: r.get(2)?,
                        until: r.get::<_, i64>(3)? as u64,
                        done: r.get::<_, i64>(4)? != 0,
                    })
                },
            )
            .optional()
        })
    }

    fn timer_row(&self, service: &str, id: &str) -> rusqlite::Result<Option<TimerRow>> {
        self.read(|c| {
            c.query_row(
                "SELECT due, node, generation, data FROM service_timer WHERE service=?1 AND id=?2",
                params![service, id],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
        })
    }

    /// Where a trigger came in, and when: none for one whose origin is not known (any instance may claim at once).
    fn origin(&self, service: &str, trigger: &Trigger) -> rusqlite::Result<Option<(String, u64)>> {
        if let Some(inbox) = trigger.inbox {
            return self.inbox_origin(inbox).map(Some);
        }
        if let Some(timer) = &trigger.timer {
            return Ok(self.timer_row(service, &timer.id)?.map(|(due, node, _, _)| (node, due)));
        }
        Ok(None)
    }

    /// `POST /claim` (spec 4.5, claim rule).
    pub async fn claim(&self, service: &str, id: &str, trigger: &Trigger, now: u64) -> Result<Claimed, Refused> {
        for _ in 0..3 {
            let row = self.claim_row(service, id).map_err(|e| Refused::Later(e.to_string()))?;
            let attempt = match row {
                Some(claim) if claim.done => {
                    return Ok(if claim.node == self.node {
                        Claimed::Done { round: claim.round }
                    } else {
                        Claimed::Taken
                    })
                }
                // Its own (the instance restarted): a renewal of the same round.
                Some(claim) if claim.node == self.node => match self.renew(service, id, claim.round).await {
                    Ok(until) => return Ok(Claimed::Held { round: claim.round, until }),
                    Err(Refused::Lost) => continue,
                    Err(other) => return Err(other),
                },
                Some(claim) if now < claim.until + CLOCK_MARGIN_MS => {
                    return Ok(Claimed::Wait((claim.until + CLOCK_MARGIN_MS - now).max(200)))
                }
                // Another's, expired: the next round, if the row is still as read.
                Some(claim) => statement(
                    "UPDATE service_claim SET node=?3, round=round+1, lease=0, until=?4
                     WHERE service=?1 AND id=?2 AND round=?5 AND lease=?6 AND done=0",
                    params![service, id, self.node, (now + LEASE_MS) as i64, claim.round, claim.lease],
                ),
                None => {
                    // A timer occurrence set again or cancelled since it was handed out is nobody's to fire.
                    if let Some(timer) = &trigger.timer {
                        let row = self.timer_row(service, &timer.id).map_err(|e| Refused::Later(e.to_string()))?;
                        if row.is_none_or(|(_, _, generation, _)| generation != timer.generation) {
                            return Ok(Claimed::Taken);
                        }
                    }
                    let origin = self.origin(service, trigger).map_err(|e| Refused::Later(e.to_string()))?;
                    if let (true, Some((_, at))) = (trigger.inbox.is_some(), &origin) {
                        if now > at + MESSAGE_AGE_MS {
                            return Ok(Claimed::Expired);
                        }
                    }
                    if let Some((node, at)) = &origin {
                        let mine = *node == self.node;
                        let start = if trigger.timer.is_some() { *at } else { 0 };
                        if mine && now < start {
                            return Ok(Claimed::Wait((start - now).max(200)));
                        }
                        let message = trigger.inbox.is_some();
                        // Local first: the origin answers at once, its claim comes with its done. Only while its
                        // instance is surely seen as there by every node until then (half of `ALIVE_MS`), and every
                        // member waits for it as long (a node of a release before waits 3 s, then claims).
                        if mine && message && trigger.local && now < at + LOCAL_MS {
                            let here = self
                                .alive(service, node, now + ALIVE_MS / 2)
                                .map_err(|e| Refused::Later(e.to_string()))?;
                            if here && self.local_first(None).map_err(|e| Refused::Later(e.to_string()))? {
                                return Ok(Claimed::Local { by: at + LOCAL_MS });
                            }
                        }
                        // A message of an origin that may answer so is another's only once its done could be here.
                        let local = message && !mine;
                        let local = local && self.local_first(Some(node)).map_err(|e| Refused::Later(e.to_string()))?;
                        let wait = if local { LOCAL_FALLBACK_MS } else { FALLBACK_MS };
                        let others_from = at + wait;
                        let origin_there = self.alive(service, node, now).map_err(|e| Refused::Later(e.to_string()))?;
                        if !mine && origin_there && now < others_from {
                            return Ok(Claimed::Wait((others_from - now).max(200)));
                        }
                    }
                    statement(
                        "INSERT OR ABORT INTO service_claim(service, id, node, round, lease, until, done)
                         VALUES(?1, ?2, ?3, 1, 0, ?4, 0)",
                        params![service, id, self.node, (now + LEASE_MS) as i64],
                    )
                }
            }
            .map_err(|e| Refused::Bad(e.to_string()))?;
            match self.batch(vec![attempt]).await {
                Ok(r) if r[0].changes == 1 => {}
                Ok(_) => continue,
                Err(e) if later(&e) => {
                    // The outcome is not known: read again once the copy is current.
                    let _ = self.fresh().await;
                    continue;
                }
                // A row another node wrote first (the primary key): read again.
                Err(_) => {
                    let _ = self.fresh().await;
                    continue;
                }
            }
            if let Some(claim) = self.claim_row(service, id).map_err(|e| Refused::Later(e.to_string()))? {
                if claim.node == self.node && !claim.done {
                    return Ok(Claimed::Held { round: claim.round, until: claim.until });
                }
            }
        }
        Ok(Claimed::Wait(500))
    }

    /// Renews this node's round: its `until` moves, and its lease count, so a takeover read before fails.
    pub async fn renew(&self, service: &str, id: &str, round: i64) -> Result<u64, Refused> {
        let until = now_ms() + LEASE_MS;
        let sql = "UPDATE service_claim SET lease=lease+1, until=?4 WHERE service=?1 AND id=?2 AND node=?3 AND round=?5 AND done=0";
        let stmt = statement(sql, params![service, id, self.node, until as i64, round])
            .map_err(|e| Refused::Bad(e.to_string()))?;
        match self.batch(vec![stmt]).await {
            Ok(r) if r[0].changes == 1 => Ok(until),
            Ok(_) => Err(Refused::Lost),
            Err(e) => Err(Refused::Later(e.to_string())),
        }
    }

    /// Marks this node's round done, with the job's state changes and timers, as one write (spec 4.5): all of it, or
    /// nothing.
    pub async fn done(
        &self,
        service: &str,
        id: &str,
        round: i64,
        state: &[StateChange],
        timers: &[TimerChange],
    ) -> Result<(), Refused> {
        if state.len() + timers.len() > DONE_ROWS_MAX {
            return Err(Refused::Bad(format!("at most {DONE_ROWS_MAX} rows in one write")));
        }
        let mut batch = vec![guard(
            "SELECT EXISTS(SELECT 1 FROM service_claim WHERE service=?1 AND id=?2 AND node=?3 AND round=?4 AND done=0)",
            params![service, id, self.node, round],
        )?];
        batch.extend(state_writes(service, state)?);
        batch.extend(timer_writes(service, &self.node, timers)?);
        batch.extend(limits_guard(service)?);
        batch.push(
            statement(
                "UPDATE service_claim SET done=1 WHERE service=?1 AND id=?2 AND node=?3 AND round=?4",
                params![service, id, self.node, round],
            )
            .map_err(|e| Refused::Bad(e.to_string()))?,
        );
        batch.push(statement("DELETE FROM service_guard", params![]).map_err(|e| Refused::Bad(e.to_string()))?);
        match self.batch(batch).await {
            Ok(_) => Ok(()),
            Err(error) => {
                let _ = self.fresh().await;
                // Read why, from a copy as current as the write: done meanwhile (a write of unknown outcome that
                // ran), lost, a version moved, a limit.
                match self.claim_row(service, id).map_err(|e| Refused::Later(e.to_string()))? {
                    Some(c) if c.done && c.node == self.node && c.round == round => return Ok(()),
                    Some(c) if c.node != self.node || c.round != round || c.done => return Err(Refused::Lost),
                    None => return Err(Refused::Lost),
                    Some(_) => {}
                }
                Err(self.why_refused(service, &error, state, timers)?)
            }
        }
    }

    /// Local first (spec 4.5): a message this node's instance answered at once, before any claim, claimed and done in
    /// one write with the job's changes, only if nobody claimed it meanwhile. Only its origin's: the node it came in at.
    pub async fn done_local(
        &self,
        service: &str,
        id: &str,
        inbox: u64,
        state: &[StateChange],
        timers: &[TimerChange],
    ) -> Result<(), Refused> {
        let (origin, at) = self.inbox_origin(inbox).map_err(|e| Refused::Later(e.to_string()))?;
        if origin != self.node {
            return Err(Refused::Bad("only the node a message came in at answers it first".into()));
        }
        // Written late (a start long after a crash): its claim may be swept, its changes old. Never claimed then.
        if now_ms() > at + MESSAGE_AGE_MS {
            return Err(Refused::Lost);
        }
        if state.len() + timers.len() > DONE_ROWS_MAX {
            return Err(Refused::Bad(format!("at most {DONE_ROWS_MAX} rows in one write")));
        }
        let mut batch = vec![guard(
            "SELECT NOT EXISTS(SELECT 1 FROM service_claim WHERE service=?1 AND id=?2)",
            params![service, id],
        )?];
        batch.extend(state_writes(service, state)?);
        batch.extend(timer_writes(service, &self.node, timers)?);
        batch.extend(limits_guard(service)?);
        batch.push(
            statement(
                "INSERT INTO service_claim(service, id, node, round, lease, until, done) VALUES(?1, ?2, ?3, 1, 0, ?4, 1)",
                params![service, id, self.node, (now_ms() + LEASE_MS) as i64],
            )
            .map_err(|e| Refused::Bad(e.to_string()))?,
        );
        batch.push(statement("DELETE FROM service_guard", params![]).map_err(|e| Refused::Bad(e.to_string()))?);
        match self.batch(batch).await {
            Ok(_) => Ok(()),
            Err(error) => {
                // Its reasons read only from a copy as current as the write: else asked again.
                self.fresh().await.map_err(|e| Refused::Later(e.to_string()))?;
                match self.claim_row(service, id).map_err(|e| Refused::Later(e.to_string()))? {
                    // Its own write of unknown outcome that ran (or a replay after a restart).
                    Some(c) if c.done && c.node == self.node => return Ok(()),
                    // Another claimed it meanwhile: it answers too (a partition longer than `LOCAL_FALLBACK_MS`).
                    Some(_) => return Err(Refused::Lost),
                    None => {}
                }
                Err(self.why_refused(service, &error, state, timers)?)
            }
        }
    }

    /// Why a done write that was this round's failed: no leader, a state row moved, a timer occurrence gone, a limit.
    fn why_refused(
        &self,
        service: &str,
        error: &rusqlite::Error,
        state: &[StateChange],
        timers: &[TimerChange],
    ) -> Result<Refused, Refused> {
        if later(error) {
            return Ok(Refused::Later(error.to_string()));
        }
        for change in state {
            let (value, version) = self.state(service, &change.key).map_err(|e| Refused::Later(e.to_string()))?;
            if version != change.version {
                return Ok(Refused::Moved { key: change.key.clone(), value, version });
            }
        }
        for change in timers {
            if let Some(generation) = change.generation {
                let row = self.timer_row(service, &change.id).map_err(|e| Refused::Later(e.to_string()))?;
                if row.is_none_or(|(_, _, g, _)| g != generation) {
                    return Ok(Refused::TimerGone(change.id.clone()));
                }
            }
        }
        Ok(Refused::Full)
    }

    // -- state --

    /// A state row: its value (none: absent) and version; a key without a row has the service's floor (0 until a
    /// removed row went, `sweep`).
    pub fn state(&self, service: &str, key: &str) -> rusqlite::Result<(Option<String>, i64)> {
        self.read(|c| {
            let row = c
                .query_row(
                    "SELECT value, version FROM service_state WHERE service=?1 AND key=?2",
                    params![service, key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match row {
                Some(row) => Ok(row),
                None => c
                    .query_row("SELECT version FROM service_state_floor WHERE service=?1", [service], |r| r.get(0))
                    .optional()
                    .map(|floor| (None, floor.unwrap_or(0))),
            }
        })
    }

    /// The keys of a service's state with a prefix, at most `most`.
    pub fn state_keys(&self, service: &str, prefix: &str, most: usize) -> rusqlite::Result<Vec<String>> {
        self.read(|c| {
            let mut stmt = c.prepare(
                "SELECT key FROM service_state WHERE service=?1 AND value IS NOT NULL AND substr(key, 1, length(?2))=?2
                 ORDER BY key LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![service, prefix, most as i64], |r| r.get(0))?;
            rows.collect()
        })
    }

    /// Compare and set, outside a job: the new version, or the current row.
    pub async fn put_state(&self, service: &str, change: &StateChange) -> Result<i64, Refused> {
        let mut batch = state_writes(service, std::slice::from_ref(change))?;
        batch.extend(limits_guard(service)?);
        batch.push(statement("DELETE FROM service_guard", params![]).map_err(|e| Refused::Bad(e.to_string()))?);
        match self.batch(batch).await {
            Ok(_) => Ok(change.version + 1),
            Err(error) => {
                // Read why, from a copy as current as the write.
                let _ = self.fresh().await;
                let (value, version) = self.state(service, &change.key).map_err(|e| Refused::Later(e.to_string()))?;
                if later(&error) {
                    // A write of unknown outcome: done if the row is ours now (same value, the next version).
                    if version == change.version + 1 && value == change.value {
                        return Ok(version);
                    }
                    return Err(Refused::Later(error.to_string()));
                }
                if version != change.version {
                    return Err(Refused::Moved { key: change.key.clone(), value, version });
                }
                Err(Refused::Full)
            }
        }
    }

    // -- timers --

    /// Timers of `service` this node's instance may claim now: its own once due, any other's 3 s later, or at once
    /// when its node's instance is not there; with their claim ids. Those done or held by another are left out.
    pub fn due(&self, service: &str, now: u64, most: usize) -> rusqlite::Result<Vec<Value>> {
        let rows: Vec<(String, u64, String, i64, Option<String>)> = self.read(|c| {
            let mut stmt = c.prepare(
                "SELECT id, due, node, generation, data FROM service_timer WHERE service=?1 AND due<=?2 ORDER BY due LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![service, now as i64, (most * 4) as i64], |r| {
                Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get(2)?, r.get(3)?, r.get(4)?))
            })?;
            rows.collect()
        })?;
        let mut out = Vec::new();
        for (id, due, node, generation, data) in rows {
            let claim = timer_claim(service, &id, generation);
            match self.claim_row(service, &claim)? {
                Some(c) if c.done => continue,
                Some(c) if c.node != self.node && now < c.until + CLOCK_MARGIN_MS => continue,
                _ => {}
            }
            if node != self.node && now < due + FALLBACK_MS && self.alive(service, &node, now)? {
                continue;
            }
            out.push(json!({"id": id, "generation": generation, "due": due, "data": data, "claim": claim}));
            if out.len() >= most {
                break;
            }
        }
        Ok(out)
    }

    /// A timer set, replaced or removed outside a job (`PUT`/`DELETE /timers/{id}`): a new occurrence, or none.
    pub async fn put_timer(&self, service: &str, change: &TimerChange) -> Result<(), Refused> {
        let mut batch = timer_writes(service, &self.node, std::slice::from_ref(change))?;
        batch.extend(limits_guard(service)?);
        batch.push(statement("DELETE FROM service_guard", params![]).map_err(|e| Refused::Bad(e.to_string()))?);
        match self.batch(batch).await {
            Ok(_) => Ok(()),
            Err(error) if later(&error) => Err(Refused::Later(error.to_string())),
            Err(_) => Err(Refused::Full),
        }
    }

    pub fn timers(&self, service: &str) -> rusqlite::Result<i64> {
        self.read(|c| c.query_row("SELECT count(*) FROM service_timer WHERE service=?1", [service], |r| r.get(0)))
    }

    /// Claims past `CLAIM_KEPT_MS` go; so do state rows removed more than a day ago (`state_gone_kept_ms`), as one
    /// write through the leader: every node drops them. Their highest version stays as the service's floor, the
    /// version of a key without a row, so a writer that read one of them before is refused as before (it never
    /// matches again). A removed row without a time (removed by a node of before) gets one now.
    pub async fn sweep(&self, now: u64) -> rusqlite::Result<Swept> {
        let gone_before = now.saturating_sub(state_gone_kept_ms()) as i64;
        let batch = vec![
            statement("DELETE FROM service_claim WHERE until<?1", params![now.saturating_sub(CLAIM_KEPT_MS) as i64])?,
            statement(
                "INSERT INTO service_state_floor(service, version)
                 SELECT service, max(version) FROM service_state WHERE value IS NULL AND gone_at<?1 GROUP BY service
                 ON CONFLICT(service) DO UPDATE SET version=max(version, excluded.version)",
                params![gone_before],
            )?,
            statement("DELETE FROM service_state WHERE value IS NULL AND gone_at<?1", params![gone_before])?,
            statement(
                "UPDATE service_state SET gone_at=?1 WHERE value IS NULL AND gone_at IS NULL",
                params![now as i64],
            )?,
        ];
        let done = self.batch(batch).await?;
        Ok(Swept { claims: done[0].changes, state: done[2].changes })
    }
}

/// What a sweep deleted: claims, removed state rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    pub claims: u64,
    pub state: u64,
}

/// A statement that fails the whole write unless its query is true (`service_guard`'s check).
fn guard(query: &str, args: &[&dyn crate::murmur::Arg]) -> Result<Statement, Refused> {
    statement(&format!("INSERT INTO service_guard(ok) {query}"), args).map_err(|e| Refused::Bad(e.to_string()))
}

fn state_writes(service: &str, changes: &[StateChange]) -> Result<Vec<Statement>, Refused> {
    let mut out = Vec::new();
    let mut keys = HashSet::new();
    for change in changes {
        if !text_ok(&change.key, KEY_MAX) {
            return Err(Refused::Bad(format!("a key: 1–{KEY_MAX} bytes, no control characters")));
        }
        if change.value.as_ref().is_some_and(|v| v.len() > VALUE_MAX) {
            return Err(Refused::Bad(format!("a value: at most {VALUE_MAX} bytes")));
        }
        if !keys.insert(change.key.as_str()) || change.version < 0 {
            return Err(Refused::Bad("each key once, a version from 0".into()));
        }
        // A key without a row has the service's floor (`Tables::sweep`).
        out.push(guard(
            "SELECT coalesce((SELECT version FROM service_state WHERE service=?1 AND key=?2),
                             (SELECT version FROM service_state_floor WHERE service=?1), 0)=?3",
            params![service, change.key, change.version],
        )?);
        // A removed key keeps its row (value NULL) and its version for a day: an old version never holds again.
        let gone_at = change.value.is_none().then(|| now_ms() as i64);
        out.push(
            statement(
                "INSERT INTO service_state(service, key, value, version, gone_at) VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(service, key) DO UPDATE SET value=excluded.value, version=excluded.version,
                     gone_at=excluded.gone_at",
                params![service, change.key, change.value, change.version + 1, gone_at],
            )
            .map_err(|e| Refused::Bad(e.to_string()))?,
        );
    }
    Ok(out)
}

/// A new occurrence's generation: random, so an id set again after it went never repeats one (its claim id with it).
fn new_generation() -> Result<i64, Refused> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| Refused::Later(e.to_string()))?;
    Ok((i64::from_be_bytes(bytes) & i64::MAX).max(1))
}

fn timer_writes(service: &str, node: &str, changes: &[TimerChange]) -> Result<Vec<Statement>, Refused> {
    let bad = |e: rusqlite::Error| Refused::Bad(e.to_string());
    let mut out = Vec::new();
    for change in changes {
        if !text_ok(&change.id, KEY_MAX) || change.data.as_ref().is_some_and(|d| d.len() > VALUE_MAX) {
            return Err(Refused::Bad(format!("a timer: an id of 1–{KEY_MAX} bytes, data of at most {VALUE_MAX}")));
        }
        // Its own occurrence's job moves or ends it only while it is that occurrence: else the whole write fails.
        if let Some(generation) = change.generation {
            out.push(guard(
                "SELECT EXISTS(SELECT 1 FROM service_timer WHERE service=?1 AND id=?2 AND generation=?3)",
                params![service, change.id, generation],
            )?);
        }
        out.push(match (change.due, change.generation) {
            // Set or replaced: a new occurrence, set by this node.
            (Some(due), None) => statement(
                "INSERT INTO service_timer(service, id, due, node, generation, data) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(service, id) DO UPDATE SET due=excluded.due, node=excluded.node,
                     generation=excluded.generation, data=excluded.data",
                params![service, change.id, due as i64, node, new_generation()?, change.data],
            )
            .map_err(bad)?,
            (Some(due), Some(generation)) => statement(
                "UPDATE service_timer SET due=?3, node=?4, generation=?6, data=coalesce(?7, data)
                 WHERE service=?1 AND id=?2 AND generation=?5",
                params![service, change.id, due as i64, node, generation, new_generation()?, change.data],
            )
            .map_err(bad)?,
            (None, None) => {
                statement("DELETE FROM service_timer WHERE service=?1 AND id=?2", params![service, change.id])
                    .map_err(bad)?
            }
            (None, Some(generation)) => statement(
                "DELETE FROM service_timer WHERE service=?1 AND id=?2 AND generation=?3",
                params![service, change.id, generation],
            )
            .map_err(bad)?,
        });
    }
    Ok(out)
}

/// The service's limits, checked after its writes in the same transaction.
fn limits_guard(service: &str) -> Result<Vec<Statement>, Refused> {
    Ok(vec![guard(
        "SELECT (SELECT count(*) FROM service_state WHERE service=?1) <= ?2
            AND (SELECT coalesce(sum(length(key) + coalesce(length(value), 0)), 0) FROM service_state WHERE service=?1) <= ?3
            AND (SELECT count(*) FROM service_timer WHERE service=?1) <= ?4",
        params![service, STATE_ROWS_MAX, STATE_BYTES_MAX, TIMERS_MAX],
    )?])
}

// ---- the unit files ----

/// Where a node's services live, as their unit files name it.
#[derive(Debug, Clone)]
pub struct UnitPlace {
    pub sandbox: Sandbox,
    pub node: String,
    /// The services checkout (`service_checkout`).
    pub checkout: PathBuf,
    /// `service_state`: where an instance's state is without the system's state directories.
    pub state: PathBuf,
    /// `service_runtime`: the services' sockets and environment files, a directory each.
    pub runtime: PathBuf,
    /// The `oy` binary (the runner is `oy service-runner`), and the directory of the pin files it reads.
    pub oy: PathBuf,
    pub pins: PathBuf,
}

impl UnitPlace {
    /// The runner's unit: `oy-svc-runner`; with this user's systemd `oy-svc-NODE-runner` (several nodes of a local
    /// mesh share one manager). No service is called `runner` (`ServicesConfig::check`), so no unit of one is this.
    pub fn runner(&self) -> String {
        match self.sandbox {
            Sandbox::System => "oy-svc-runner".into(),
            _ => format!("oy-svc-{}-runner", self.node),
        }
    }

    /// A service's main unit (`oy-svc-NAME`; with this user's systemd `oy-svc-NODE-NAME`: several nodes of a local
    /// mesh share one), and a helper's (`_PROC` after it: `_` is in no service's or process's name).
    pub fn unit(&self, name: &str, proc: &str) -> String {
        let base = match self.sandbox {
            Sandbox::System => format!("oy-svc-{name}"),
            _ => format!("oy-svc-{}-{name}", self.node),
        };
        match proc {
            "main" => base,
            _ => format!("{base}_{proc}"),
        }
    }

    pub fn state_dir(&self, name: &str) -> PathBuf {
        match self.sandbox {
            Sandbox::System => PathBuf::from("/var/lib/oy-svc").join(name),
            _ => self.state.join(name),
        }
    }

    pub fn runtime_dir(&self, name: &str) -> PathBuf {
        self.runtime.join(name)
    }
}

/// Oy's sandbox, in every unit of a service (spec 4.5).
const SANDBOX: [&str; 24] = [
    "KillMode=control-group",
    "TimeoutStopSec=10",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=tmpfs",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallErrorNumber=EPERM",
    "UMask=0077",
    "MemoryMax=256M",
    "TasksMax=128",
];

/// A word of a unit file's command line: as it is, `$` and `%` doubled (systemd expands neither then); one with
/// space, a quote, a backslash or a lone `;` is refused (a pin's arguments are words).
fn word(text: &str) -> Result<String, String> {
    let odd = |c: char| c.is_whitespace() || c.is_control() || c == '"' || c == '\'' || c == '\\';
    if text.is_empty() || text == ";" || text.chars().any(odd) {
        return Err(format!("{text:?}: an argument of a unit is one word without quotes or backslashes"));
    }
    Ok(text.replace('$', "$$").replace('%', "%%"))
}

/// A path in a unit file (`%` doubled).
fn unit_path(path: &Path) -> Result<String, String> {
    let text = path.to_str().ok_or("a path that is not UTF-8")?;
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{text}: a path of a unit has no spaces"));
    }
    Ok(text.replace('%', "%%"))
}

/// The runner's unit (spec 4.5): one sandboxed process, `oy service-runner`, that runs every service of the node.
/// Nothing in it is a service's: what runs it reads from the pins and Oy's plan. With the system's
/// manager it runs as user `oy-svc` (whose group Oy's user is in: the runtime directory is shared through it); with
/// this user's own manager as this user, the homes read-only (programs there are found), state and sockets bound in.
pub fn runner_unit(place: &UnitPlace) -> Result<(String, String), String> {
    let system = place.sandbox == Sandbox::System;
    let mode = if system { "system" } else { "user" };
    let state = match system {
        true => PathBuf::from("/var/lib/oy-svc"),
        false => place.state.clone(),
    };
    let mut lines = vec![
        "# Written by Oy (spec 4.5): the runner of this node's services; written again with it, not edited.".into(),
        "[Unit]".into(),
        "Description=Oy services (the runner)".into(),
        String::new(),
        "[Service]".into(),
        format!(
            "ExecStart={} service-runner --mode {mode} --node {} --pins {} --checkout {} --state {} --runtime {}",
            unit_path(&place.oy)?,
            word(&place.node)?,
            unit_path(&place.pins)?,
            unit_path(&place.checkout)?,
            unit_path(&state)?,
            unit_path(&place.runtime)?,
        ),
        "Restart=on-failure".into(),
        "RestartSec=2".into(),
        // Each process a cgroup of its own, with its limits (runner.rs); so not ProtectControlGroups, which would make
        // the delegated tree read-only. The runner's user may write its own subtree only.
        "Delegate=yes".into(),
    ];
    // Oy's sandbox, but the per-process limits (the runner's are the sum) and the cgroup protection (above).
    for line in SANDBOX {
        match line {
            "ProtectControlGroups=yes" => continue,
            "MemoryMax=256M" => lines.push("MemoryMax=2G".into()),
            // Tasks are cheap, memory is what counts: the node's `yo serve` alone may take 2048.
            "TasksMax=128" => lines.push("TasksMax=4096".into()),
            "ProtectHome=tmpfs" if !system => lines.push("ProtectHome=read-only".into()),
            line => lines.push(line.into()),
        }
    }
    match system {
        true => {
            lines.extend(["ProtectProc=invisible", "ProcSubset=pid", "CapabilityBoundingSet="].map(str::to_owned));
            lines.extend(
                ["User=oy-svc", "Group=oy-svc", "StateDirectory=oy-svc", "StateDirectoryMode=0700"].map(str::to_owned),
            );
            lines.push(format!("ReadWritePaths={}", unit_path(&place.runtime)?));
        }
        false => {
            lines.push(format!("BindPaths={}", unit_path(&place.state)?));
            lines.push(format!("BindPaths={}", unit_path(&place.runtime)?));
        }
    }
    lines.push(format!("BindReadOnlyPaths={}", unit_path(&place.checkout)?));
    lines.push(format!("BindReadOnlyPaths={}", unit_path(&place.pins)?));
    // The services call their hubs, and some (a bridge) out: what any of them needs.
    lines.push("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".into());
    lines.push("WorkingDirectory=/".into());
    Ok((format!("{}.service", place.runner()), lines.join("\n") + "\n"))
}

/// This program's path as it was started (the unit's absolute `ExecStart`), else as the kernel says, without the
/// ` (deleted)` it says once an update replaced the file: what `{oy}` names is the file at that path now.
pub fn own_program() -> Option<PathBuf> {
    let started = std::env::args_os().next().map(PathBuf::from).filter(|p| p.is_absolute());
    let exe = || {
        let exe = std::env::current_exe().ok()?;
        let text = exe.to_str()?;
        Some(PathBuf::from(text.strip_suffix(" (deleted)").unwrap_or(text)))
    };
    started.or_else(exe)
}

/// A pin's program that is Oy itself (spec 4.5): every service as `{oy} service-host` and `{oy} service-script`.
pub const OY_PROGRAM: &str = "{oy}";

/// The processes of a service as its pin says, for these arguments: programs resolved (in the checkout, links and
/// all, or the node's own absolute ones), placeholders put in. And the checkout's commit, which the pin's must begin.
pub fn plan_processes(
    name: &str,
    pin: &Pin,
    args: &[String],
    place: &UnitPlace,
) -> Result<(Vec<Planned>, String), String> {
    // Resolved, links included: the program is in the checkout the COMMIT names, not somewhere a link points.
    let checkout = place.checkout.canonicalize().map_err(|e| format!("{}: {e}", place.checkout.display()))?;
    let commit = std::fs::read_to_string(checkout.join("COMMIT")).map_err(|_| "no COMMIT in the checkout")?;
    let commit = commit.trim().to_owned();
    if !commit.starts_with(&pin.commit) {
        return Err(format!("the checkout is at {commit}, the pin says {}", pin.commit));
    }
    // Its folder, links resolved, in the checkout: what its processes are given as `{dir}` is the checkout's.
    if let Some(folder) = &pin.folder {
        // A folder named _… (or below one) is no service: the services repository's _template, never started.
        if Path::new(folder).components().any(|c| c.as_os_str().to_string_lossy().starts_with('_')) {
            return Err(format!("{folder}: a folder named _… is no service"));
        }
        let path = checkout.join(folder).canonicalize().map_err(|e| format!("{folder}: {e}"))?;
        if !path.starts_with(&checkout) || !path.is_dir() {
            return Err(format!("{folder}: not a folder inside the checkout"));
        }
        // Links resolved too: a folder that leads into one named _… is no service either.
        if path
            .strip_prefix(&checkout)
            .is_ok_and(|rel| rel.components().any(|c| c.as_os_str().to_string_lossy().starts_with('_')))
        {
            return Err(format!("{folder}: a folder named _… is no service"));
        }
    }
    let state = place.state_dir(name);
    let runtime = place.runtime_dir(name);
    // A program: absolute (the node's own), or in the checkout, links resolved, never leaving it.
    let resolve = |program: &str| -> Result<PathBuf, String> {
        // `{oy}`: this Oy's own program (`oy service-host`, `oy service-script`): no program of a release beside it.
        if program == OY_PROGRAM {
            let oy = match place.oy.as_os_str().is_empty() {
                true => own_program().ok_or_else(|| format!("{OY_PROGRAM}: this program's path is not known"))?,
                false => place.oy.clone(),
            };
            return oy.canonicalize().map_err(|e| format!("{OY_PROGRAM}: {e}"));
        }
        let path = if program.starts_with('/') { PathBuf::from(program) } else { checkout.join(program) };
        let path = path.canonicalize().map_err(|e| format!("{}: {e}", path.display()))?;
        if !program.starts_with('/') && !path.starts_with(&checkout) {
            return Err("the program leaves the checkout".into());
        }
        Ok(path)
    };
    let fill = |text: &str| {
        let mut out = text
            .replace("{checkout}", &checkout.to_string_lossy())
            .replace("{state}", &state.to_string_lossy())
            .replace("{runtime}", &runtime.to_string_lossy());
        for (i, arg) in args.iter().enumerate().take(9) {
            out = out.replace(&format!("{{{}}}", i + 1), arg);
        }
        out
    };
    let plan = if pin.processes.is_empty() {
        vec![Planned {
            name: "main".into(),
            program: resolve(&pin.program)?,
            argv: args.to_vec(),
            process: Process::default(),
        }]
    } else {
        let mut plan = Vec::new();
        for (proc, p) in &pin.processes {
            let mut process = p.clone();
            process.env = p.env.iter().map(|(k, v)| (k.clone(), fill(v))).collect();
            plan.push(Planned {
                name: proc.clone(),
                program: resolve(&p.program)?,
                argv: p.argv.iter().map(|a| fill(a)).collect(),
                process,
            });
        }
        plan
    };
    Ok((plan, commit))
}

/// `oy service-units --mode system|user --node NODE --oy BIN --pins DIR --checkout DIR --runtime DIR [--state DIR]
/// --out DIR`: the runner's unit into DIR (`0644`), its name printed. oy-deploy runs it as root on a node.
pub fn write_units(args: &[&str]) -> Result<String, String> {
    const USAGE: &str = "usage: oy service-units --mode system|user --node NODE --oy BIN --pins DIR --checkout DIR \
         --runtime DIR [--state DIR] --out DIR";
    let mut place = UnitPlace {
        sandbox: Sandbox::System,
        node: String::new(),
        checkout: PathBuf::new(),
        state: PathBuf::new(),
        runtime: PathBuf::new(),
        oy: PathBuf::new(),
        pins: PathBuf::new(),
    };
    let mut out = None;
    let mut rest = args;
    while let [flag, tail @ ..] = rest {
        match (*flag, tail) {
            ("--mode", [mode, tail @ ..]) => {
                place.sandbox = match *mode {
                    "system" => Sandbox::System,
                    "user" => Sandbox::User,
                    _ => return Err(USAGE.into()),
                };
                rest = tail;
            }
            ("--node", [v, tail @ ..]) => (place.node, rest) = ((*v).to_owned(), tail),
            ("--oy", [v, tail @ ..]) => (place.oy, rest) = (PathBuf::from(v), tail),
            ("--pins", [v, tail @ ..]) => (place.pins, rest) = (PathBuf::from(v), tail),
            ("--checkout", [v, tail @ ..]) => (place.checkout, rest) = (PathBuf::from(v), tail),
            ("--runtime", [v, tail @ ..]) => (place.runtime, rest) = (PathBuf::from(v), tail),
            ("--state", [v, tail @ ..]) => (place.state, rest) = (PathBuf::from(v), tail),
            ("--out", [v, tail @ ..]) => (out, rest) = (Some(PathBuf::from(v)), tail),
            _ => return Err(USAGE.into()),
        }
    }
    let out = out.ok_or(USAGE)?;
    if [&place.checkout, &place.runtime, &place.oy, &place.pins].iter().any(|p| p.as_os_str().is_empty())
        || place.node.is_empty()
    {
        return Err(USAGE.into());
    }
    let units = vec![runner_unit(&place)?];
    let mut names = Vec::new();
    for (unit, text) in units {
        let path = out.join(&unit);
        // Written beside it and renamed over it in one step: the name always has a unit file (a mask of before, a
        // link to /dev/null, is replaced, never written through, never removed first).
        let new = out.join(format!(".{unit}.new"));
        std::fs::write(&new, text).map_err(|e| format!("{}: {e}", new.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
        std::fs::rename(&new, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        names.push(unit);
    }
    Ok(names.join("\n"))
}

// ---- the instances ----

/// A web call waiting for its instance (`/v1/svc/NAME/hook/…`).
struct HookCall {
    id: String,
    request: Value,
}

/// What the instance answers a web call.
#[derive(Debug, Deserialize, Serialize)]
pub struct HookAnswer {
    pub round: i64,
    #[serde(default = "ok_status")]
    pub status: u16,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    /// More headers, of these only: what a page in a browser needs (CORS) and the referrer policy.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Web calls to services from one address (IPv6 by /64), per minute, at one node: more are `429`.
pub const HOOKS_PER_IP_MINUTE: u32 = 120;

/// The headers an instance may set on its answer to a web call, besides `content_type` and `location`.
const HOOK_HEADERS: [&str; 5] = [
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "referrer-policy",
];

fn ok_status() -> u16 {
    200
}

/// One service on this node: its child, its socket, the web calls for it.
pub struct Instance {
    name: String,
    plan: Arc<RunnerPlan>,
    sandbox: Sandbox,
    /// What the runner says of it (`status.json`).
    status: PathBuf,
    tables: Arc<Tables>,
    hooks: Mutex<VecDeque<HookCall>>,
    /// The web calls waiting for its answer (`None`: it stopped before it got the call).
    hook_waiters: Mutex<HashMap<String, oneshot::Sender<Option<HookAnswer>>>>,
    hook_came: Notify,
    /// Link codes handed to this instance already (each once).
    handed_codes: Mutex<HashSet<String>>,
    run: Mutex<Run>,
    /// The hub (its long polls' waiters wake one asleep), and the supervisor's next turn, now.
    hub: Weak<Hub>,
    turn: Arc<Notify>,
}

/// A service asleep (spec 4.5): none of its processes runs; Oy wakes it for mail to its device here, a web call, a
/// timer, or a link to approve (`Services::wakes`).
struct Asleep {
    /// Waits for mail to the device at this node, as a long poll would.
    waker: tokio::task::JoinHandle<()>,
}

impl Drop for Asleep {
    fn drop(&mut self) {
        self.waker.abort();
    }
}

#[derive(Default)]
struct Run {
    child: Option<tokio::process::Child>,
    /// What it was started with: a change restarts it.
    started_with: Option<String>,
    started_at: Option<Instant>,
    failures: u32,
    next_start: Option<Instant>,
    /// Why it does not run, for `oy service list`.
    why: Option<String>,
    socket: Option<tokio::task::JoinHandle<()>>,
    /// Its process group (the child's pid).
    group: Option<u32>,
    /// The units that must be active while it runs (the runner's).
    watched: Vec<String>,
    /// In the runner's plan.
    in_runner: bool,
    /// The run of the runner it was put in (its unit's `InvocationID`): a runner that started anew (it crashed, was
    /// stopped, restarted, replaced) knows nothing of it, so it is started again, and a status of before is not true.
    runner_id: Option<String>,
    /// It asked to sleep (`/sleep`, its device): stopped at the next turn, then asleep.
    sleep_asked: Option<oyip::DeviceId>,
    asleep: Option<Asleep>,
    /// Stopping to sleep: left alone until it is asleep.
    falling_asleep: bool,
    /// Something for it came while it slept: started at the next turn.
    wake: bool,
    /// Woken (or asked) for something: started now, never held back by `STARTS_AT_ONCE`.
    urgent: bool,
}

impl Run {
    /// Running: its child, or its place in the runner, or asleep (it wakes when something comes).
    fn running(&self) -> bool {
        self.child.is_some() || self.in_runner || self.asleep.is_some()
    }
}

/// The runner's plan (`{runtime}/runner.plan`): which services it runs, with which of their pinned arguments. Oy
/// writes it whole on every change (by rename); the runner reads it twice a second.
pub struct RunnerPlan {
    path: PathBuf,
    /// Each service's arguments and generation (new at every start, unique across Oy's runs): a new one restarts it.
    services: Mutex<BTreeMap<String, (Vec<String>, String)>>,
}

impl RunnerPlan {
    fn clear(&self) -> Result<(), String> {
        self.services.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.set("", None)
    }

    fn set(&self, name: &str, args: Option<&[String]>) -> Result<(), String> {
        let mut services = self.services.lock().unwrap_or_else(PoisonError::into_inner);
        static STARTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        match args {
            Some(args) => {
                let start = STARTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let generation = format!("{}-{}-{start}", now_ms(), std::process::id());
                drop(services.insert(name.to_owned(), (args.to_vec(), generation)))
            }
            None => drop(services.remove(name)),
        }
        let text: serde_json::Map<String, Value> = services
            .iter()
            .map(|(name, (args, generation))| (name.clone(), json!({ "args": args, "gen": generation })))
            .collect();
        let text = json!({ "services": text }).to_string();
        let new = self.path.with_extension("plan.new");
        std::fs::write(&new, text).map_err(|e| format!("{}: {e}", new.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o640)).map_err(|e| e.to_string())?;
        std::fs::rename(&new, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

/// A group of this machine's id.
fn gid_of(group: &str) -> Option<u32> {
    let name = std::ffi::CString::new(group).ok()?;
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16384];
    let mut found: *mut libc::group = std::ptr::null_mut();
    // SAFETY: getgrnam_r writes only into `entry` and `buffer`, whose sizes it is given.
    let status = unsafe { libc::getgrnam_r(name.as_ptr(), &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found) };
    (status == 0 && !found.is_null()).then_some(entry.gr_gid)
}

/// A directory the runner shares with Oy (the system's runner, user `oy-svc`): group `oy-svc`; the root `2750` (the
/// runner reads the plan, adds nothing), a service's `3770` (it writes its sockets and status there, and, sticky,
/// replaces none of Oy's files); else `0700`. Never through a link: one there is refused.
fn shared_dir(path: &Path, sandbox: Sandbox, writable: bool) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_dir()) {
        return Err(format!("{}: not a directory (a link?): refused", path.display()));
    }
    std::fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mode = match sandbox {
        Sandbox::System => {
            let gid = gid_of("oy-svc").ok_or("no group oy-svc (oy-deploy makes it, Oy's user in it)")?;
            let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
            // SAFETY: a path of this process's; the owner stays (-1), only the group changes.
            if unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) } != 0 {
                return Err(format!("{}: {}", path.display(), std::io::Error::last_os_error()));
            }
            if writable {
                0o3770
            } else {
                0o2750
            }
        }
        _ => 0o700,
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// One process as it is started.
#[derive(Debug)]
pub struct Planned {
    pub name: String,
    pub program: PathBuf,
    pub argv: Vec<String>,
    pub process: Process,
}

/// `systemctl` of the manager the sandbox uses.
async fn systemctl(sandbox: Sandbox, args: &[&str]) -> Result<String, String> {
    let mut command = tokio::process::Command::new("systemctl");
    if sandbox == Sandbox::User {
        command.arg("--user");
    }
    let done = command.args(args).output().await.map_err(|e| format!("systemctl: {e}"))?;
    match done.status.success() {
        true => Ok(String::from_utf8_lossy(&done.stdout).trim().to_owned()),
        false => Err(String::from_utf8_lossy(&done.stderr).trim().to_owned()),
    }
}

/// A unit's `ActiveState` (empty: not there) and `InvocationID` (this run of it; empty without one).
async fn unit_run(sandbox: Sandbox, unit: &str) -> (String, String) {
    let shown = systemctl(sandbox, &["show", "-p", "ActiveState", "-p", "InvocationID", unit]).await;
    unit_run_from(&shown.unwrap_or_default())
}

/// `ActiveState` and `InvocationID` of `systemctl show`'s lines, in whatever order.
fn unit_run_from(shown: &str) -> (String, String) {
    let field = |key: &str| {
        shown.lines().find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix('='))).unwrap_or_default().to_owned()
    };
    (field("ActiveState"), field("InvocationID"))
}

/// A unit whose processes may run: not yet, or no longer, inactive.
fn unit_runs(state: &str) -> bool {
    matches!(state, "active" | "activating" | "deactivating" | "reloading")
}

/// Whether a status was said by this run of the runner (`runner`: its unit's `InvocationID`). One of a runner before
/// is not (its processes went with it); one without a run named (a runner that names none) is taken as it is.
fn said_by(status: &Value, runner: Option<&str>) -> bool {
    match (runner.filter(|id| !id.is_empty()), status["runner"].as_str()) {
        (Some(now), Some(said)) => now == said,
        _ => true,
    }
}

/// An environment file for a unit (`EnvironmentFile=`), `0600`: values quoted, so nothing in them is read as more.
fn write_env(path: &Path, env: &BTreeMap<String, String>, mode: u32) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut text = String::new();
    for (key, value) in env {
        if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || value.contains(['\n', '\r', '\0']) {
            return Err(format!("the environment variable {key}: a name of A–Z 0–9 _, a value of one line"));
        }
        text.push_str(&format!("{key}=\"{}\"\n", value.replace('\\', "\\\\").replace('"', "\\\"")));
    }
    // Whole or not at all (a reader never sees half of it), and never through a link: written beside it, by its
    // handle, then renamed over it.
    let new = path.with_extension("env.new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&new)
        .map_err(|e| format!("{}: {e}", new.display()))?;
    file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    // As asked, whatever this process's umask (a runner of another user reads it through its group).
    file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    std::fs::rename(&new, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The uid of a user of this machine.
fn uid_of(user: &str) -> Option<u32> {
    let name = std::ffi::CString::new(user).ok()?;
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16384];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwnam_r writes only into `entry` and `buffer`, whose sizes it is given.
    let status = unsafe { libc::getpwnam_r(name.as_ptr(), &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found) };
    (status == 0 && !found.is_null()).then_some(entry.pw_uid)
}

/// A service socket that takes connections of one user only (its main process's): in a directory others can reach.
struct Checked {
    inner: tokio::net::UnixListener,
    uid: u32,
}

impl axum::serve::Listener for Checked {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) if stream.peer_cred().is_ok_and(|cred| cred.uid() == self.uid) => {
                    return (stream, addr)
                }
                Ok(_) => continue,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// What a row asks of this node (`Services::wanted`).
struct Wanted {
    with: String,
    /// The row's arguments, for the processes' environment.
    args: Vec<String>,
    /// The main process's secrets.
    env: BTreeMap<String, String>,
    plan: Vec<Planned>,
}

/// A signal to a whole process group.
fn kill_group(group: u32, signal: i32) {
    // SAFETY: a signal to a process group this process made (`process_group(0)`: its id is the child's pid).
    unsafe {
        libc::kill(-(group as i32), signal);
    }
}

/// Every process of this user whose environment says it belongs to the instance in `dir` (`OY_SVC_STATE`): what an
/// Oy that was killed left running, killed before the instance starts again.
fn end_left_over(dir: &Path) {
    let mark = format!("OY_SVC_STATE={}", dir.display()).into_bytes();
    let Ok(entries) = std::fs::read_dir("/proc") else { return };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        let Ok(environ) = std::fs::read(entry.path().join("environ")) else { continue };
        if environ.split(|b| *b == 0).any(|var| var == mark.as_slice()) {
            eprintln!("oy: ending pid {pid}, left over from an instance of before in {}", dir.display());
            // SAFETY: a signal to a process of this user that carries this instance's mark.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// Every service of this node.
pub struct Services {
    config: crate::services::ServicesConfig,
    /// The pins now (`config.pins` at start, then as the files say).
    pins: Mutex<BTreeMap<String, Pin>>,
    tables: Arc<Tables>,
    instances: Mutex<BTreeMap<String, Arc<Instance>>>,
    hooks_open: std::sync::atomic::AtomicUsize,
    /// What the runner is to run (spec 4.5), shared with the instances, which take themselves out of it.
    plan: Arc<RunnerPlan>,
    /// The services with an address from outside, as their pins and definitions say: read with the pins, never per
    /// web call.
    externals: Mutex<HashSet<String>>,
    /// The services that never sleep, as their definitions say (`awake = true`): read with the pins too.
    awakes: Mutex<HashSet<String>>,
    /// The services as a list for the web (the API host's `/services`), from the checkout, read with the pins.
    list: Mutex<Arc<oy_svc_host::list::List>>,
    hub: Weak<Hub>,
    /// The supervisor's next turn, now (a service asks to sleep, or one asleep is to wake).
    turn: Arc<Notify>,
    /// The services' pin file as last read with success (its digest): parsed again only when it changed.
    pins_seen: Mutex<Option<PinsSeen>>,
    /// Services started or stopped since the last heartbeat: what that left free is given back (glibc).
    churned: Mutex<bool>,
    /// The services asleep here and their devices (hex), in `{runtime}/asleep.json`: after Oy's restart each sleeps on
    /// at once, none is started only to fall asleep again.
    asleep: Mutex<BTreeMap<String, String>>,
}

impl Services {
    pub fn new(hub: &Arc<Hub>, config: ServicesConfig) -> Option<Arc<Self>> {
        let tables = Arc::new(Tables::new(hub)?);
        let pins = Mutex::new(config.pins.clone());
        let runtime = config.runtime.clone().unwrap_or_else(|| config.state.clone().unwrap_or_default().join("run"));
        let plan = Arc::new(RunnerPlan { path: runtime.join("runner.plan"), services: Mutex::default() });
        let services = Self {
            config,
            pins,
            tables,
            instances: Mutex::default(),
            hooks_open: Default::default(),
            plan,
            externals: Mutex::default(),
            awakes: Mutex::default(),
            list: Mutex::default(),
            hub: Arc::downgrade(hub),
            turn: Arc::default(),
            asleep: Mutex::default(),
            pins_seen: Mutex::default(),
            churned: Mutex::default(),
        };
        let known = std::fs::read_to_string(services.runtime_root().join(ASLEEP_FILE)).unwrap_or_default();
        *services.asleep.lock().unwrap_or_else(PoisonError::into_inner) =
            serde_json::from_str(&known).unwrap_or_default();
        services.read_externals();
        Some(Arc::new(services))
    }

    /// Those of `checkout`, only to be listed: without a mesh, none of them runs.
    #[cfg(test)]
    pub(crate) fn listing(hub: &Arc<Hub>, checkout: &Path) -> Arc<Self> {
        let services = Self {
            config: ServicesConfig { checkout: Some(checkout.to_owned()), ..Default::default() },
            pins: Mutex::default(),
            tables: Arc::new(Tables { store: Arc::new(StoreRef::Hub(Arc::downgrade(hub))), node: "hub-1".into() }),
            instances: Mutex::default(),
            hooks_open: Default::default(),
            plan: Arc::new(RunnerPlan { path: checkout.join("runner.plan"), services: Mutex::default() }),
            externals: Mutex::default(),
            awakes: Mutex::default(),
            list: Mutex::default(),
            hub: Arc::downgrade(hub),
            turn: Arc::default(),
            asleep: Mutex::default(),
            pins_seen: Mutex::default(),
            churned: Mutex::default(),
        };
        services.read_externals();
        Arc::new(services)
    }

    /// Which pinned services declare an address from outside (`pin_external`) and which never sleep (`pin_awake`), read
    /// again with the pins.
    fn read_externals(&self) {
        let pins = self.pins.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let checkout = self.config.checkout.as_deref();
        let names = pins.iter().filter(|(_, pin)| pin_external(pin, checkout)).map(|(name, _)| name.clone()).collect();
        *self.externals.lock().unwrap_or_else(PoisonError::into_inner) = names;
        let names = pins.iter().filter(|(_, pin)| pin_awake(pin, checkout)).map(|(name, _)| name.clone()).collect();
        *self.awakes.lock().unwrap_or_else(PoisonError::into_inner) = names;
        let list = checkout.map(oy_svc_host::list::List::read).unwrap_or_default();
        *self.list.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(list);
    }

    /// The services as the API host lists them (`/services`) and their logos.
    pub fn web_list(&self) -> Arc<oy_svc_host::list::List> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn tables(&self) -> &Tables {
        &self.tables
    }

    fn instance(&self, name: &str) -> Arc<Instance> {
        let mut instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
        instances
            .entry(name.to_owned())
            .or_insert_with(|| {
                Arc::new(Instance {
                    name: name.to_owned(),
                    plan: self.plan.clone(),
                    sandbox: self.config.sandbox,
                    status: self.runtime_dir(name).join("status.json"),
                    tables: self.tables.clone(),
                    hooks: Mutex::default(),
                    hook_waiters: Mutex::default(),
                    hook_came: Notify::new(),
                    handed_codes: Mutex::default(),
                    run: Mutex::default(),
                    hub: self.hub.clone(),
                    turn: self.turn.clone(),
                })
            })
            .clone()
    }

    fn running(&self, name: &str) -> Option<Arc<Instance>> {
        let instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
        instances.get(name).filter(|i| i.lock_run().running()).cloned()
    }

    /// The pin files read again: a pin that came, changed or went counts from now on. One that cannot be read leaves
    /// the pins as they were (said once).
    fn reload_pins(&self, said: &mut Option<String>) -> bool {
        let Some(dir) = &self.config.pin_dir else { return false };
        // Unchanged since it was read last with success (its content, or still none): as it was. Its bytes are
        // compared, never its size or time (a write of the same length within one tick).
        let dir_ = if dir.as_os_str().is_empty() { Path::new(".") } else { dir.as_path() };
        let seen: PinsSeen = match std::fs::read(dir_.join(SERVICES_FILE)) {
            Ok(bytes) => {
                use sha2::{Digest, Sha256};
                Some(Sha256::digest(&bytes).into())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            // Not readable now: read again at the next turn.
            Err(_) => Some([0; 32]),
        };
        if self.pins_seen.lock().unwrap_or_else(PoisonError::into_inner).as_ref() == Some(&seen) {
            return false;
        }
        let mut fresh = ServicesConfig { pins: self.config.config_pins.clone(), ..Default::default() };
        match fresh.read_pin_files(dir) {
            Ok(()) => {
                *said = None;
                *self.pins.lock().unwrap_or_else(PoisonError::into_inner) = fresh.pins;
                // Taken: as read before it was parsed (one written meanwhile differs, and is read at the next turn).
                if seen != Some([0; 32]) {
                    *self.pins_seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(seen);
                }
            }
            Err(error) if said.as_ref() != Some(&error) => {
                eprintln!("oy: services: the pins stay as they were: {error}");
                *said = Some(error);
            }
            Err(_) => {}
        }
        true
    }

    /// The services something woke since the last turn (its waker, a web call), once per turn.
    fn woken(&self) -> HashSet<String> {
        let instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
        instances.values().filter(|i| i.lock_run().wake).map(|i| i.name.clone()).collect()
    }

    /// Asleep, still pinned for this row (its app, its arguments), and nothing for it (`wakes`): it sleeps on without
    /// its row being looked at further. Anything else of its pin (the checkout, a program) counts when it wakes.
    fn sleeps_on(&self, instance: &Instance, app: &str, args: &[String]) -> bool {
        let asleep = {
            let run = instance.lock_run();
            run.asleep.is_some() && !run.wake && run.sleep_asked.is_none()
        };
        let pinned = || {
            let pins = self.pins.lock().unwrap_or_else(PoisonError::into_inner);
            pins.get(&instance.name)
                .is_some_and(|pin| pin.app == app && (args.is_empty() || pin.args.iter().any(|a| a == args)))
        };
        asleep && pinned() && self.wakes(instance).is_none()
    }

    /// What `name`'s row asks of this node: the program, what it is started with (a change restarts it), its
    /// environment; or why it does not run here.
    fn wanted(&self, name: &str, app: &str, args: &[String], enabled: bool) -> Result<Wanted, String> {
        if !enabled {
            return Err("disabled".into());
        }
        let pin = self.pins.lock().unwrap_or_else(PoisonError::into_inner).get(name).cloned();
        let pin = pin.ok_or("not pinned on this node")?;
        if pin.app != app {
            return Err(format!("the row's app {app} is not the pin's {}", pin.app));
        }
        let allowed = if args.is_empty() { true } else { pin.args.iter().any(|a| a == args) };
        if !allowed {
            return Err("the row's args are not among the pin's".into());
        }
        if self.config.checkout.is_none() {
            return Err("no service_checkout".into());
        }
        if self.config.state.is_none() {
            return Err("no service_state".into());
        }
        let (plan, commit) = plan_processes(name, &pin, args, &self.place())?;
        if self.config.sandbox == Sandbox::None && (plan.len() > 1 || plan[0].process.listen) {
            return Err("several processes need service_sandbox = \"user\" or \"system\"".into());
        }
        let env = self.tables.secrets(name).map_err(|e| format!("its secrets: {e}"))?;
        // What it is started with: a change restarts it. The secrets are in it only as a digest.
        use sha2::{Digest, Sha256};
        let secrets = Sha256::digest(serde_json::to_vec(&env).unwrap_or_default());
        let with = format!("{plan:?} {} {}", commit, crate::blobs::hex(&secrets));
        Ok(Wanted { with, env, plan, args: args.to_vec() })
    }

    /// Instances started lately (`STARTING`) that are still in the runner.
    fn starting(&self) -> usize {
        let instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
        instances
            .values()
            .filter(|i| {
                let run = i.lock_run();
                run.in_runner && run.started_at.is_some_and(|at| at.elapsed() < STARTING)
            })
            .count()
    }

    /// Where this node's services live, for their unit files.
    fn place(&self) -> UnitPlace {
        UnitPlace {
            sandbox: self.config.sandbox,
            node: self.tables.node().to_owned(),
            checkout: self.config.checkout.clone().unwrap_or_default(),
            state: self.config.state.clone().unwrap_or_default(),
            runtime: self.runtime_root(),
            oy: own_program().and_then(|p| p.canonicalize().ok()).unwrap_or_default(),
            pins: self.config.pin_dir.clone().unwrap_or_default(),
        }
    }

    /// An instance's own directory (`OY_SVC_STATE`): its unit's state directory, or one in `service_state`.
    fn instance_state(&self, name: &str) -> PathBuf {
        self.place().state_dir(name)
    }

    /// Where the services' sockets and environment files are.
    fn runtime_root(&self) -> PathBuf {
        self.config.runtime.clone().unwrap_or_else(|| self.config.state.clone().unwrap_or_default().join("run"))
    }

    /// A service's sockets (Oy's `oy.sock`, its processes' `PROC.sock`) and its processes' environment files.
    fn runtime_dir(&self, name: &str) -> PathBuf {
        self.runtime_root().join(name)
    }

    /// Where the unit files are: the system's (oy-deploy writes them), or this user's runtime ones (Oy writes them).
    fn units_dir(&self) -> PathBuf {
        if let Some(dir) = &self.config.units {
            return dir.clone();
        }
        match self.config.sandbox {
            Sandbox::System => PathBuf::from("/etc/systemd/system"),
            _ => {
                let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| {
                    // SAFETY: getuid cannot fail.
                    PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }))
                });
                runtime.join("systemd/user")
            }
        }
    }

    /// The uid that may use a service's socket: the runner's (`oy-svc`), or Oy's own without the system's runner.
    fn peer_uid(&self) -> Result<u32, String> {
        match self.config.sandbox {
            // SAFETY: getuid cannot fail.
            Sandbox::User | Sandbox::None => Ok(unsafe { libc::getuid() }),
            Sandbox::System => uid_of("oy-svc").ok_or_else(|| "no user oy-svc".into()),
        }
    }

    /// Runs until the hub stops: starts, restarts and stops the instances as the table and the pins say, and notes
    /// the running ones (`seen_at`).
    pub async fn supervise(self: Arc<Self>, mut closing: tokio::sync::watch::Receiver<bool>) {
        // The web calls other nodes hand to the mesh: taken here where this node's instance runs.
        tokio::spawn(self.clone().take_handed(closing.clone()));
        let mut beat = Instant::now() - HEARTBEAT;
        let mut externals_read: Option<Instant> = None;
        let mut swept = Instant::now();
        let mut said = None;
        // What an Oy of before left in the runner's plan (it was killed): out, the instances start anew.
        if self.config.sandbox != Sandbox::None && self.config.state.is_some() {
            let cleared = shared_dir(&self.runtime_root(), self.config.sandbox, false).and_then(|()| self.plan.clear());
            if let Err(error) = cleared {
                eprintln!("oy: services: the runner's plan: {error}");
            }
        }
        // Units an Oy of before left running (it was killed): stopped, the instances start anew.
        if self.config.sandbox == Sandbox::User {
            let pattern = format!("oy-svc-{}-*", self.tables.node());
            let _ =
                systemctl(self.config.sandbox, &["stop", &format!("{pattern}.service"), &format!("{pattern}.socket")])
                    .await;
        }
        loop {
            if *closing.borrow() {
                break;
            }
            // The pins and definitions read again only when their file changed (a thousand services' are not built
            // anew every turn), and every minute all the same.
            if self.reload_pins(&mut said) || externals_read.is_none_or(|at| at.elapsed() >= EXTERNALS_EVERY) {
                self.read_externals();
                externals_read = Some(Instant::now());
            }
            match self.tables.services() {
                Ok(mut rows) => {
                    let mut listed = HashSet::new();
                    // Those woken first: their start waits for no other service's turn.
                    let woken = self.woken();
                    rows.sort_by_key(|(name, ..)| !woken.contains(name));
                    for (name, app, args, enabled) in rows {
                        listed.insert(name.clone());
                        let instance = self.instance(&name);
                        // Asleep with nothing for it: nothing more of it this turn (its pin, its secrets are read
                        // when it wakes).
                        if enabled && self.sleeps_on(&instance, &app, &args) {
                            continue;
                        }
                        let wanted = self.wanted(&name, &app, &args, enabled);
                        self.clone().steer(&instance, wanted).await;
                    }
                    let gone: Vec<Arc<Instance>> = {
                        let instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
                        instances.values().filter(|i| !listed.contains(&i.name)).cloned().collect()
                    };
                    for instance in gone {
                        self.clone().steer(&instance, Err("removed".into())).await;
                    }
                }
                Err(error) => eprintln!("oy: services: {error}"),
            }
            if beat.elapsed() >= HEARTBEAT {
                beat = Instant::now();
                // What starting and stopping services left free goes back to the system (glibc keeps it otherwise;
                // musl gives back on its own).
                #[cfg(all(target_os = "linux", target_env = "gnu"))]
                if std::mem::take(&mut *self.churned.lock().unwrap_or_else(PoisonError::into_inner)) {
                    // SAFETY: malloc_trim takes no pointers; it only returns free memory.
                    let _ = tokio::task::spawn_blocking(|| unsafe { libc::malloc_trim(0) }).await;
                }
                let names: Vec<String> = {
                    let instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
                    instances
                        .values()
                        .filter(|i| {
                            let (running, in_runner, runner_id) = {
                                let run = i.lock_run();
                                (run.running(), run.in_runner, run.runner_id.clone())
                            };
                            running && (!in_runner || i.runner_running(runner_id.as_deref()))
                        })
                        .map(|i| i.name.clone())
                        .collect()
                };
                if let Err(error) = self.tables.seen_all(&names).await {
                    eprintln!("oy: services: noting {} running: {error}", names.len());
                }
            }
            if swept.elapsed() >= sweep_every() {
                swept = Instant::now();
                if let Err(error) = self.tables.sweep(now_ms()).await {
                    eprintln!("oy: services: sweeping old claims and removed state: {error}");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(SUPERVISE) => {}
                _ = self.turn.notified() => {}
                _ = closing.changed() => {}
            }
        }
        let all: Vec<Arc<Instance>> =
            self.instances.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect();
        for instance in all {
            instance.stop().await;
        }
    }

    /// Whether something for an instance asleep came (spec 4.5): mail to its device here (its waker; a Yo taken at
    /// another node has a copy where the device fetches, `Store::inbox_node`, so every instance hears of it), a web
    /// call, a timer due soon, or a link another instance offers. One that never sleeps is always woken: it slept
    /// before its definition said so.
    fn wakes(&self, instance: &Instance) -> Option<&'static str> {
        let name = &instance.name;
        if instance.lock_run().wake {
            return Some("mail");
        }
        if self.awakes.lock().unwrap_or_else(PoisonError::into_inner).contains(name) {
            return Some("it never sleeps");
        }
        if !instance.hooks.lock().unwrap_or_else(PoisonError::into_inner).is_empty() {
            return Some("a web call");
        }
        let now = now_ms();
        if self.tables.due(name, now + SLEEP_TIMER_MS, 1).map_or(true, |due| !due.is_empty()) {
            return Some("a timer");
        }
        let codes = self.tables.link_codes(name, now).unwrap_or_default();
        let handed = instance.handed_codes.lock().unwrap_or_else(PoisonError::into_inner);
        if codes.iter().any(|code| !handed.contains(code)) {
            return Some("a link");
        }
        None
    }

    /// Waits for mail to `device` at this node, as a long poll does; then the instance wakes at once.
    fn waker(&self, instance: &Arc<Instance>, device: oyip::DeviceId) -> tokio::task::JoinHandle<()> {
        let (hub, instance) = (self.hub.clone(), instance.clone());
        tokio::spawn(async move {
            if let Some(hub) = hub.upgrade() {
                let waiter = hub.waiter(device, crate::db::shared::ALL);
                let came = waiter.notify.notified();
                tokio::pin!(came);
                came.as_mut().enable();
                // Mail that came while it went to sleep wakes it at once.
                let here = hub.db.fetch_here(&device, 1).map_or(true, |mail| !mail.is_empty());
                if !here {
                    came.await;
                }
            }
            instance.lock_run().wake = true;
            instance.turn.notify_one();
        })
    }

    /// Notes (`Some`: its device) or forgets that `name` sleeps here, in `asleep.json` (written whole, by rename).
    fn note_asleep(&self, name: &str, device: Option<&oyip::DeviceId>) {
        let mut asleep = self.asleep.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = match device {
            Some(device) => asleep.insert(name.to_owned(), crate::blobs::hex(device)).is_none(),
            None => asleep.remove(name).is_some(),
        };
        if !changed {
            return;
        }
        let path = self.runtime_root().join(ASLEEP_FILE);
        let new = path.with_extension("json.new");
        let written = std::fs::write(&new, json!(*asleep).to_string()).and_then(|()| std::fs::rename(&new, &path));
        if let Err(error) = written {
            eprintln!("oy: services: {}: {error}", path.display());
        }
    }

    /// An instance that asked to sleep: stopped (its processes go), then asleep with its waker; one asleep that
    /// something came for: no longer asleep (started below, as any). One that slept when Oy stopped sleeps on. Whether
    /// `steer` goes on with it.
    fn sleep_or_wake(self: &Arc<Self>, instance: &Arc<Instance>, wanted: &Result<Wanted, String>) -> bool {
        let (asked, asleep, falling, running) = {
            let mut run = instance.lock_run();
            (run.sleep_asked.take(), run.asleep.is_some(), run.falling_asleep, run.running())
        };
        if falling {
            return false;
        }
        // It slept when Oy stopped: asleep again at once, unless something is there for it.
        if !asleep && !running && wanted.is_ok() {
            let known = self.asleep.lock().unwrap_or_else(PoisonError::into_inner).get(&instance.name).cloned();
            if let Some(device) = known.as_deref().and_then(device_of) {
                if self.wakes(instance).is_none() {
                    let mut run = instance.lock_run();
                    run.asleep = Some(Asleep { waker: self.waker(instance, device) });
                    run.why = Some("asleep".into());
                    return false;
                }
                instance.lock_run().urgent = true;
            }
        }
        if asleep {
            let why = match wanted {
                Ok(_) => match self.wakes(instance) {
                    Some(why) => why,
                    None => return false,
                },
                Err(_) => {
                    self.note_asleep(&instance.name, None);
                    "it is no longer wanted here"
                }
            };
            eprintln!("oy: service {}: woken ({why})", instance.name);
            let mut run = instance.lock_run();
            run.asleep = None;
            run.wake = false;
            run.started_with = None;
            run.urgent = true;
            return true;
        }
        let Some(device) = asked else { return true };
        if wanted.is_err() || !instance.lock_run().in_runner || self.wakes(instance).is_some() {
            // Not asleep after all (something came, a timer is due): its host stopped listening when it asked, so it
            // starts anew, now.
            eprintln!("oy: service {}: not asleep after all, started anew", instance.name);
            let mut run = instance.lock_run();
            run.started_with = None;
            run.urgent = true;
            return true;
        }
        instance.lock_run().falling_asleep = true;
        let (services, instance) = (self.clone(), instance.clone());
        // Not in this turn: stopping waits for the runner, and every other service's turn goes on meanwhile.
        tokio::spawn(async move {
            let stopped = instance.stop().await;
            let mut run = instance.lock_run();
            run.falling_asleep = false;
            if stopped {
                run.asleep = Some(Asleep { waker: services.waker(&instance, device) });
                run.why = Some("asleep".into());
                eprintln!("oy: service {}: asleep", instance.name);
            }
            drop(run);
            if stopped {
                services.note_asleep(&instance.name, Some(&device));
                *services.churned.lock().unwrap_or_else(PoisonError::into_inner) = true;
            }
            instance.turn.notify_one();
        });
        false
    }

    /// Brings one instance to what is wanted: started (with backoff after a failure), restarted on a change, stopped.
    async fn steer(self: Arc<Self>, instance: &Arc<Instance>, wanted: Result<Wanted, String>) {
        if !self.sleep_or_wake(instance, &wanted) {
            return;
        }
        // A child, or a main unit, that ended: what it started goes with it; started again after its backoff.
        let child_ended = {
            let mut run = instance.lock_run();
            match run.child.as_mut().map(|c| c.try_wait()) {
                Some(Ok(Some(status))) => Some(status.to_string()),
                _ => None,
            }
        };
        // One lock, taken and given back here (a second one in the same statement would wait for itself).
        let (watched, runner_id) = {
            let run = instance.lock_run();
            if run.in_runner {
                (run.watched.clone(), run.runner_id.clone())
            } else {
                (Vec::new(), None)
            }
        };
        let mut unit_ended = None;
        for unit in watched {
            let (state, now) = unit_run(self.config.sandbox, &unit).await;
            if !unit_runs(&state) {
                unit_ended = Some(format!("its unit {unit} is {}", if state.is_empty() { "gone" } else { &state }));
                break;
            }
            // The runner started anew: its plan of now has it no more (it went out at the first stop), or it runs
            // it without Oy having started it; out of the plan, and started again after its backoff.
            if runner_id.as_ref().is_some_and(|id| !now.is_empty() && *id != now) {
                unit_ended = Some(format!("its unit {unit} started anew"));
                break;
            }
        }
        if let Some(how) = child_ended.or(unit_ended) {
            if !instance.stop().await {
                return;
            }
            let mut run = instance.lock_run();
            let up = run.started_at.map(|t| t.elapsed()).unwrap_or_default();
            run.failures = if up >= UP_RESETS { 1 } else { run.failures + 1 };
            let wait = BACKOFF_FIRST.saturating_mul(1 << run.failures.saturating_sub(1).min(16)).min(BACKOFF_MOST);
            run.next_start = Some(Instant::now() + wait);
            run.why = Some(format!("ended ({how}), again in {} s", wait.as_secs()));
            eprintln!("oy: service {}: {}", instance.name, run.why.clone().unwrap_or_default());
        }
        match wanted {
            Err(why) => {
                if instance.lock_run().running() {
                    eprintln!("oy: service {}: stopping ({why})", instance.name);
                    if !instance.stop().await {
                        return;
                    }
                }
                instance.lock_run().why = Some(why);
            }
            Ok(wanted) => {
                let (same, waiting) = {
                    let run = instance.lock_run();
                    let same = run.running() && run.started_with.as_deref() == Some(wanted.with.as_str());
                    (same, run.next_start.is_some_and(|t| Instant::now() < t))
                };
                if same || waiting {
                    return;
                }
                let (running, stopped_short) = {
                    let run = instance.lock_run();
                    (run.running(), run.started_with.is_none())
                };
                if running {
                    match stopped_short {
                        // A stop before did not finish (`stop`): asked again.
                        true => eprintln!("oy: service {}: stopping it again before it starts", instance.name),
                        false => {
                            eprintln!("oy: service {}: restarting (its row, pin or secrets changed)", instance.name)
                        }
                    }
                    // Never a second set of processes beside one that did not stop: again at the next turn.
                    if !instance.stop().await {
                        return;
                    }
                }
                // Not a thousand at once: one that nothing woke waits while `STARTS_AT_ONCE` are starting.
                if !std::mem::take(&mut instance.lock_run().urgent) && self.starting() >= STARTS_AT_ONCE {
                    return;
                }
                // Awake now: after a restart of Oy it is started, not taken for asleep.
                self.note_asleep(&instance.name, None);
                *self.churned.lock().unwrap_or_else(PoisonError::into_inner) = true;
                if let Err(why) = self.start(instance, wanted).await {
                    eprintln!("oy: service {}: not started: {why}", instance.name);
                    instance.stop().await;
                    let mut run = instance.lock_run();
                    run.failures += 1;
                    run.next_start = Some(Instant::now() + BACKOFF_MOST.min(BACKOFF_FIRST * 30));
                    run.why = Some(why);
                }
            }
        }
    }

    async fn start(self: &Arc<Self>, instance: &Arc<Instance>, wanted: Wanted) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let name = &instance.name;
        let sandbox = self.config.sandbox;
        let runner = sandbox != Sandbox::None;
        let state = self.instance_state(name);
        let runtime = self.runtime_dir(name);
        let mode = |path: &Path, mode| {
            std::fs::create_dir_all(path)
                .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)))
                .map_err(|e| format!("{}: {e}", path.display()))
        };
        // The runner (another user with the system's manager) shares these with Oy through its group.
        let system = sandbox == Sandbox::System;
        match runner {
            true => {
                shared_dir(&self.runtime_root(), sandbox, false)?;
                shared_dir(&runtime, sandbox, true)?;
            }
            false => {
                mode(&self.runtime_root(), if system { 0o755 } else { 0o700 })?;
                mode(&runtime, if system { 0o755 } else { 0o700 })?;
            }
        }
        if !system {
            mode(&state, 0o700)?;
        }
        // What an instance of before left running (an Oy that was killed): ended first. (The runner's plan was
        // emptied when this Oy started.)
        if sandbox == Sandbox::None {
            end_left_over(&state);
        }
        let socket = runtime.join("oy.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
        let open = if system { 0o666 } else { 0o600 };
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(open)).map_err(|e| e.to_string())?;
        let checked = Checked { inner: listener, uid: self.peer_uid()? };
        let router = socket_router(instance.clone());
        let serving = tokio::spawn(async move {
            if let Err(error) = axum::serve(checked, router).await {
                eprintln!("oy: a service socket: {error}");
            }
        });
        instance.lock_run().socket = Some(serving);
        // The main process's environment: Oy's few, then the secrets (never on a command line).
        let mut env: BTreeMap<String, String> = wanted.env;
        for (key, value) in [
            ("PATH", "/usr/local/bin:/usr/bin:/bin".to_owned()),
            ("HOME", state.to_string_lossy().into_owned()),
            ("OY_SVC_NAME", name.clone()),
            ("OY_SVC_NODE", self.tables.node().to_owned()),
            ("OY_SVC_STATE", state.to_string_lossy().into_owned()),
            ("OY_SVC_SOCKET", socket.to_string_lossy().into_owned()),
            ("OY_SVC_HUB", self.config.hub_url.clone().unwrap_or_default()),
        ] {
            env.insert(key.into(), value);
        }
        if sandbox == Sandbox::None {
            let p = &wanted.plan[0];
            env.extend(p.process.env.clone());
            return self.spawn(instance, &p.program, &p.argv, env, &state, &wanted.with);
        }
        // What changes from start to start goes in environment files: the row's arguments, Oy's few and, of main
        // only, the secrets. The pin's own environment is never overridden from here.
        let mut args: BTreeMap<String, String> = BTreeMap::new();
        args.insert("OY_ARGS".into(), wanted.args.join(" "));
        for (i, arg) in wanted.args.iter().enumerate().take(9) {
            args.insert(format!("OY_ARG_{}", i + 1), arg.clone());
        }
        let file_mode = if runner && system { 0o640 } else { 0o600 };
        for p in &wanted.plan {
            let mut own: BTreeMap<String, String> = match p.name.as_str() {
                "main" => env.clone(),
                _ => [("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())].into(),
            };
            own.extend(args.clone());
            own.retain(|key, _| !p.process.env.contains_key(key));
            write_env(&runtime.join(format!("{}.env", p.name)), &own, file_mode)?;
        }
        // In the runner's plan, the runner's unit there and running: it starts the service's processes.
        let unit = self.runner_unit_ready(&self.place()).await?;
        instance.plan.set(name, Some(&wanted.args))?;
        let _ = std::fs::remove_file(&instance.status);
        {
            let mut run = instance.lock_run();
            run.in_runner = true;
            run.watched = vec![unit.clone()];
        }
        systemctl(sandbox, &["start", &unit]).await.map_err(|e| format!("starting {unit}: {e}"))?;
        eprintln!("oy: service {name}: in the runner ({unit})");
        let (_, runner_id) = unit_run(sandbox, &unit).await;
        let mut run = instance.lock_run();
        run.runner_id = (!runner_id.is_empty()).then_some(runner_id);
        run.started_with = Some(wanted.with);
        run.started_at = Some(Instant::now());
        run.next_start = None;
        run.why = None;
        Ok(())
    }

    /// Unit files as they are to be: written here (this user's own manager; a change reloads it, and restarts a unit
    /// that runs), or, the system's, checked: oy-deploy writes them, and Oy refuses one that is not what it would be.
    async fn units_ready(&self, files: &[(String, String)]) -> Result<(), String> {
        let sandbox = self.config.sandbox;
        let dir = self.units_dir();
        match sandbox {
            Sandbox::User => {
                std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                let mut changed = Vec::new();
                for (file, text) in files {
                    let path = dir.join(file);
                    if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
                        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
                        changed.push(file.clone());
                    }
                }
                if !changed.is_empty() {
                    systemctl(sandbox, &["daemon-reload"]).await?;
                    let mut args = vec!["try-restart"];
                    args.extend(changed.iter().map(String::as_str));
                    let _ = systemctl(sandbox, &args).await;
                }
            }
            _ => {
                for (file, text) in files {
                    let path = dir.join(file);
                    if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
                        return Err(format!("{} is not as Oy would write it: oy-deploy writes it", path.display()));
                    }
                }
            }
        }
        Ok(())
    }

    /// The runner's unit, ready (`units_ready`): its name.
    async fn runner_unit_ready(&self, place: &UnitPlace) -> Result<String, String> {
        let (unit, text) = runner_unit(place)?;
        self.units_ready(&[(unit.clone(), text)]).await?;
        Ok(unit)
    }

    /// Without a sandbox: a plain child in a process group of its own.
    fn spawn(
        &self,
        instance: &Arc<Instance>,
        program: &Path,
        argv: &[String],
        env: BTreeMap<String, String>,
        state: &Path,
        with: &str,
    ) -> Result<(), String> {
        let mut command = tokio::process::Command::new(program);
        command
            .args(argv)
            .env_clear()
            .envs(env)
            .current_dir(state)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            // A process group of its own: stopped, it is stopped with all it started.
            .process_group(0);
        // The child ends with this process, also when it is killed; started after it died, it does not run at all.
        let parent = std::process::id();
        // SAFETY: prctl and getppid are async-signal-safe and touch only the child being started.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|e| format!("{}: {e}", program.display()))?;
        for (pipe, label) in [(child.stdout.take().map(Pipe::Out), "out"), (child.stderr.take().map(Pipe::Err), "err")]
        {
            let Some(pipe) = pipe else { continue };
            let name = instance.name.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut lines = match pipe {
                    Pipe::Out(p) => Box::new(tokio::io::BufReader::new(p).lines()) as Box<dyn LineSource>,
                    Pipe::Err(p) => Box::new(tokio::io::BufReader::new(p).lines()) as Box<dyn LineSource>,
                };
                while let Some(line) = lines.next().await {
                    eprintln!("oy: service {name} ({label}): {line}");
                }
            });
        }
        eprintln!("oy: service {}: started (pid {})", instance.name, child.id().unwrap_or(0));
        let mut run = instance.lock_run();
        run.group = child.id();
        run.child = Some(child);
        run.started_with = Some(with.to_owned());
        run.started_at = Some(Instant::now());
        run.next_start = None;
        run.why = None;
        Ok(())
    }

    /// `oy service list`: the rows, and what runs here.
    pub fn list(&self) -> rusqlite::Result<Value> {
        let rows = self.tables.services()?;
        let mut out = Vec::new();
        for (name, app, args, enabled) in rows {
            let here = {
                let instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
                instances.get(&name).map(|i| {
                    let run = i.lock_run();
                    match run.running() {
                        true if run.asleep.is_some() => json!({"running": true, "asleep": true,
                                       "failures": run.failures}),
                        true if run.in_runner => json!({"running": true, "runner": run.watched,
                                       "status": i.runner_status(run.runner_id.as_deref()),
                                       "failures": run.failures}),
                        true => json!({"running": true, "pid": run.child.as_ref().and_then(|c| c.id()),
                                       "failures": run.failures}),
                        false => json!({"running": false, "why": run.why, "failures": run.failures}),
                    }
                })
            };
            out.push(json!({
                "name": name, "app": app, "args": args, "enabled": enabled,
                "pinned": self.pins.lock().unwrap_or_else(PoisonError::into_inner).contains_key(&name),
                "sandbox": format!("{:?}", self.config.sandbox).to_lowercase(),
                "here": here, "instances": self.tables.instances(&name)?,
                "secrets": self.tables.secret_names(&name)?, "timers": self.tables.timers(&name)?,
            }));
        }
        Ok(json!({"node": self.tables.node(), "services": out}))
    }

    /// Whether `name` has an address from outside (spec 4.5): its pin says so, or its definition in the checkout
    /// (`FOLDER/NAME.toml`, `external = true`). A service not pinned here has none.
    pub fn external(&self, name: &str) -> bool {
        self.externals.lock().unwrap_or_else(PoisonError::into_inner).contains(name)
    }

    /// `/v1/svc/NAME/hook/…` on the hub: handed to this node's instance, its answer once its claim is done. A service
    /// that declares no address from outside has none (`404`).
    pub async fn hook(&self, name: &str, method: &Method, uri: &Uri, headers: &HeaderMap, body: Bytes) -> Response {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.external(name) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if self.hooks_open.fetch_add(1, Relaxed) >= HOOKS_OPEN_MAX {
            self.hooks_open.fetch_sub(1, Relaxed);
            return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        }
        // Local first: this node's instance; none running here, the mesh's (`hand_over`).
        let answer = match self.running(name) {
            Some(instance) => instance.web_call(method, uri, headers, body).await,
            None => self.hand_over(name, method, uri, headers, body).await,
        };
        self.hooks_open.fetch_sub(1, Relaxed);
        answer
    }

    /// A web call for a service that runs on no instance here: into the synced `service_hook`, where a node whose
    /// instance runs takes it (`take_handed`), and its answer back from there. `503` (try again) when none took it in
    /// time; it is gone from the table either way.
    async fn hand_over(&self, name: &str, method: &Method, uri: &Uri, headers: &HeaderMap, body: Bytes) -> Response {
        let unavailable = || (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        if body.len() > HANDED_BODY_MAX {
            return unavailable();
        }
        let Some(id) = hook_id() else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
        let request = hook_request(&id, method, uri, headers, &body);
        let until = now_ms() + HOOK_WAIT.as_millis() as u64;
        let put = statement(
            "INSERT INTO service_hook(id, service, origin, request, until, answer) VALUES(?1, ?2, ?3, ?4, ?5, NULL)",
            params![id, name, self.tables.node, request.to_string(), until as i64],
        );
        let written = match put {
            Ok(put) => match self.tables.batch(vec![put]).await {
                Ok(_) if hand_unknown() => Err(rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "a test's: the outcome is unknown",
                )))),
                written => written.map(drop),
            },
            Err(error) => Err(error),
        };
        // Not written: try again. Not known whether (the leader gone before its answer): it may be there, now or a
        // moment later, and another node may run it, so never a `503` at once: waited for and withdrawn as any other.
        let unsure = match written {
            Ok(()) => false,
            Err(error) if outcome_unknown(&error) => true,
            Err(_) => return unavailable(),
        };
        let started = Instant::now();
        let (mut answer, mut withdrawn) = (None, false);
        while started.elapsed() < HOOK_WAIT {
            tokio::time::sleep(HANDED_POLL).await;
            // A read that fails a moment (the node busy, a leader election): looked again at the next turn.
            if let Ok(Some(text)) = self.tables.handed_answer(&id) {
                answer = serde_json::from_str::<HookAnswer>(&text).ok();
                break;
            }
            // Nobody took it yet (no instance runs anywhere): this node claims it itself, as done, so that no node
            // takes it any more (a claim is one per call); whoever holds the claim then decides. Another node's: its
            // answer is waited for. This node's: none runs it, the caller may try again (`503`).
            if started.elapsed() < HANDED_UNTAKEN {
                continue;
            }
            // Whose claim it is, as this node's copy has it: this node's (a withdrawal written before, its check
            // failed): withdrawn; another node's: its answer is waited for; none, or a read that failed: (again) now.
            match self.tables.claim_row(name, &id) {
                Ok(Some(claim)) if claim.node == self.tables.node => {
                    withdrawn = true;
                    break;
                }
                Ok(Some(_)) => continue,
                _ => {}
            }
            {
                let mine = statement(
                    "INSERT OR IGNORE INTO service_claim(service, id, node, round, lease, until, done)
                     VALUES(?1, ?2, ?3, 1, 0, ?4, 1)",
                    params![name, id, self.tables.node, (now_ms() + LEASE_MS) as i64],
                );
                let written = match mine {
                    Ok(_) if withdraw_fails() => Err(rusqlite::Error::InvalidQuery),
                    Ok(mine) => self.tables.batch(vec![mine]).await.map(drop),
                    Err(error) => Err(error),
                };
                let holder = match written {
                    Ok(()) if verify_fails() => Err(rusqlite::Error::InvalidQuery),
                    Ok(()) => self.tables.fresh().await.and_then(|()| self.tables.claim_row(name, &id)),
                    Err(error) => Err(error),
                };
                // This node's: withdrawn. Another node's: its answer is waited for. A write or a read that failed (a
                // leader election), or none to be seen yet: tried again at the next turn (INSERT OR IGNORE, safe to
                // repeat), so a moment's failure never reads as "taken".
                if let Ok(Some(claim)) = holder {
                    if claim.node == self.tables.node {
                        withdrawn = true;
                        break;
                    }
                }
            }
        }
        // Its row goes; once that delete is in the mesh no node can take it (a node's claim needs the row, open).
        let mut gone = false;
        for _ in 0..5 {
            let delete = statement("DELETE FROM service_hook WHERE id = ?1", params![id]);
            match delete {
                Ok(delete) => match self.tables.batch(vec![delete]).await {
                    Ok(_) => {
                        gone = true;
                        break;
                    }
                    Err(error) => eprintln!("oy: service {name}: the handed web call's row, again: {error}"),
                },
                Err(_) => break,
            }
            tokio::time::sleep(HANDED_POLL).await;
        }
        if answer.is_none() && !withdrawn && gone {
            // Not withdrawn in time: whoever holds the claim now holds it for good (its row is gone). None, or this
            // node's: nobody ran it, nor will. (None, and not known whether the row was written: it may still come.)
            for _ in 0..5 {
                match self.tables.fresh().await.and_then(|()| self.tables.claim_row(name, &id)) {
                    Ok(None) => withdrawn = !unsure,
                    Ok(Some(claim)) => withdrawn = claim.node == self.tables.node,
                    Err(_) => {
                        tokio::time::sleep(HANDED_POLL).await;
                        continue;
                    }
                }
                break;
            }
        }
        if !gone {
            eprintln!("oy: service {name}: a handed web call stays until it is swept");
        }
        match answer {
            Some(answer) => hook_response(answer),
            // Nobody ran it, nor will: try again.
            None if withdrawn => unavailable(),
            // Another node took it and did not answer in time, or it cannot be told: perhaps done.
            None => StatusCode::GATEWAY_TIMEOUT.into_response(),
        }
    }

    /// Takes the web calls other nodes handed to the mesh for a service whose instance runs here (one node takes each:
    /// its claim), and writes their answers back; the rows whose time is over are swept. Until the hub stops.
    pub async fn take_handed(self: Arc<Self>, mut closing: tokio::sync::watch::Receiver<bool>) {
        let taken: Arc<Mutex<HashSet<String>>> = Arc::default();
        let mut swept = Instant::now();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(HANDED_POLL) => {}
                _ = closing.changed() => {}
            }
            if *closing.borrow() {
                return;
            }
            let now = now_ms();
            let calls = match self.tables.handed(now) {
                Ok(calls) => calls,
                Err(_) => continue,
            };
            for (id, service, request) in calls {
                let Some(instance) = self.running(&service).filter(|_| self.external(&service)) else { continue };
                if !taken.lock().unwrap_or_else(PoisonError::into_inner).insert(id.clone()) {
                    continue;
                }
                let (tables, taken) = (self.tables.clone(), taken.clone());
                tokio::spawn(async move {
                    let request = serde_json::from_str::<Value>(&request).unwrap_or(Value::Null);
                    if let Ok(answer) = instance.answer_handed(&id, request).await {
                        let text = serde_json::to_string(&answer).unwrap_or_default();
                        let put = statement("UPDATE service_hook SET answer = ?2 WHERE id = ?1", params![id, text]);
                        if let Ok(put) = put {
                            if let Err(error) = tables.batch(vec![put]).await {
                                eprintln!("oy: service {service}: the answer to a handed web call: {error}");
                            }
                        }
                    }
                    // Kept a while longer than the call: a second look at the same row takes it no more.
                    tokio::time::sleep(HOOK_WAIT).await;
                    taken.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                });
            }
            // What a node that went away left: out, now and then (by one node: the others find nothing to do).
            if swept.elapsed() >= Duration::from_secs(60) {
                swept = Instant::now();
                if self.tables.handed_stale(now).unwrap_or(false) {
                    let sweep = statement("DELETE FROM service_hook WHERE until < ?1", params![(now - 60_000) as i64]);
                    if let Ok(sweep) = sweep {
                        let _ = self.tables.batch(vec![sweep]).await;
                    }
                }
            }
        }
    }

    /// The admin socket's `service` commands (`oy service …`).
    pub async fn admin(&self, args: &[&str]) -> std::io::Result<String> {
        use std::io::{Error, ErrorKind};
        let wrong = |text: &str| Error::new(ErrorKind::InvalidInput, text.to_owned());
        let sql = |e: rusqlite::Error| Error::other(e.to_string());
        match args {
            ["list"] => Ok(self.list().map_err(sql)?.to_string()),
            ["add", name, app, rest @ ..] => {
                if !name_ok(name) {
                    return Err(wrong("a service is named by 2–16 of a–z, 0–9 and -, a letter first"));
                }
                let args: Vec<String> = rest.iter().map(|s| (*s).to_owned()).collect();
                self.tables.add(name, app, &args).await.map_err(sql)?;
                Ok(format!("ok: {name} added; every node that pins it starts it"))
            }
            ["args", name, rest @ ..] => {
                let args: Vec<String> = rest.iter().map(|s| (*s).to_owned()).collect();
                match self.tables.set_args(name, &args).await.map_err(sql)? {
                    true => Ok(format!("ok: {name} restarts with its new arguments")),
                    false => Err(Error::new(ErrorKind::NotFound, format!("no service {name}"))),
                }
            }
            [what @ ("enable" | "disable"), name] => {
                match self.tables.enable(name, *what == "enable").await.map_err(sql)? {
                    true => Ok(format!("ok: {name} {what}d")),
                    false => Err(Error::new(ErrorKind::NotFound, format!("no service {name}"))),
                }
            }
            ["remove", name, rest @ ..] => {
                let purge = match rest {
                    [] => false,
                    ["--purge"] => true,
                    _ => return Err(wrong("usage: oy service remove NAME [--purge]")),
                };
                match self.tables.remove(name, purge).await.map_err(sql)? {
                    true if purge => Ok(format!("ok: {name} removed, with its state, timers and secrets")),
                    true => Ok(format!("ok: {name} removed; its state, timers and secrets stay (--purge)")),
                    false => Err(Error::new(ErrorKind::NotFound, format!("no service {name}"))),
                }
            }
            ["secret", "set", service, name, value] => {
                // Before its `add` too: a service is set up with its secrets first.
                if !name_ok(service) {
                    return Err(wrong("a service is named by 2–16 of a–z, 0–9 and -, a letter first"));
                }
                if !secret_name_ok(name) {
                    return Err(wrong("a secret's name: 1–64 of A–Z, 0–9 and _, a letter first, not OY_…"));
                }
                if value.is_empty() || value.len() > VALUE_MAX || value.contains(['\n', '\0']) {
                    return Err(wrong("a secret: one line of 1–4096 bytes"));
                }
                self.tables.set_secret(service, name, value).await.map_err(sql)?;
                Ok(format!("ok: {service} gets {name}; its instances restart"))
            }
            ["secret", "rm", service, name] => match self.tables.remove_secret(service, name).await.map_err(sql)? {
                true => Ok(format!("ok: {name} of {service} removed; its instances restart")),
                false => Err(Error::new(ErrorKind::NotFound, format!("{service} has no secret {name}"))),
            },
            ["secret", "ls", service] => Ok(self.tables.secret_names(service).map_err(sql)?.join("\n")),
            _ => Err(wrong(USAGE)),
        }
    }
}

pub const USAGE: &str = "usage: oy service list | add NAME APP [ARG ...] | args NAME [ARG ...] | enable NAME | \
     disable NAME | remove NAME [--purge] | secret set SERVICE NAME (the value on stdin) | secret rm SERVICE NAME | \
     secret ls SERVICE";

enum Pipe {
    Out(tokio::process::ChildStdout),
    Err(tokio::process::ChildStderr),
}

/// Lines of a child's output.
trait LineSource: Send {
    fn next(&mut self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>>;
}

impl<R: tokio::io::AsyncBufRead + Unpin + Send> LineSource for tokio::io::Lines<R> {
    fn next(&mut self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>> {
        Box::pin(async move { self.next_line().await.ok().flatten() })
    }
}

impl Instance {
    fn lock_run(&self) -> std::sync::MutexGuard<'_, Run> {
        self.run.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the runner says of this service (`status.json`), if this run of it (`runner`, its unit's
    /// `InvocationID`) said anything: a status a runner before left is not true any more.
    fn runner_status(&self, runner: Option<&str>) -> Option<Value> {
        let status: Value = serde_json::from_str(&std::fs::read_to_string(&self.status).ok()?).ok()?;
        said_by(&status, runner).then_some(status)
    }

    /// Whether the runner runs its processes now, all of them.
    fn runner_running(&self, runner: Option<&str>) -> bool {
        self.runner_status(runner).is_some_and(|s| s["running"] == true)
    }

    /// Whether any process of it may still be alive in the runner (stopping waits for none): the runner's unit runs,
    /// and this run of it says so. A unit that no longer runs took every process with it (its whole cgroup).
    async fn runner_alive(&self) -> bool {
        let Some(unit) = self.lock_run().watched.first().cloned() else {
            return self.runner_status(None).is_some_and(|s| s["alive"] == true);
        };
        let (state, now) = unit_run(self.sandbox, &unit).await;
        unit_runs(&state) && self.runner_status(Some(&now)).is_some_and(|s| s["alive"] == true)
    }

    /// Stops the child: `SIGTERM`, then `SIGKILL` after `STOP_GRACE`; its socket closes.
    /// Whether it stopped (a unit that did not is kept, and stopped again by the next call).
    async fn stop(&self) -> bool {
        // Asleep: nothing runs; its waker goes.
        self.lock_run().asleep = None;
        let in_runner = std::mem::take(&mut self.lock_run().in_runner);
        if in_runner {
            // Out of the plan; the runner stops its processes (SIGTERM, SIGKILL after its grace) and says so.
            if let Err(error) = self.plan.set(&self.name, None) {
                eprintln!("oy: service {}: out of the runner's plan: {error}", self.name);
                let mut run = self.lock_run();
                run.in_runner = true;
                // Out of the plan Oy holds (a later write takes it out of the file too): stopped again first.
                run.started_with = None;
                return false;
            }
            // Until the runner says it stopped them (it stops a service's processes at once, SIGKILL after its
            // grace); not said in time: kept, the next stop asks again.
            let until = Instant::now() + STOP_GRACE + Duration::from_secs(5);
            let mut alive = self.runner_alive().await;
            while alive && Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(200)).await;
                alive = self.runner_alive().await;
            }
            if alive {
                eprintln!("oy: service {}: the runner did not stop it in time", self.name);
                let mut run = self.lock_run();
                run.in_runner = true;
                // Not what was started any more: the next turn stops it again before anything starts.
                run.started_with = None;
                return false;
            }
        }
        let (child, socket, group) = {
            let mut run = self.lock_run();
            run.started_with = None;
            run.watched.clear();
            run.runner_id = None;
            (run.child.take(), run.socket.take(), run.group.take())
        };
        if let Some(mut child) = child {
            if let Some(group) = group {
                kill_group(group, libc::SIGTERM);
            }
            if tokio::time::timeout(STOP_GRACE, child.wait()).await.is_err() {
                let _ = child.kill().await;
            }
        }
        // Whatever of its group is left.
        if let Some(group) = group {
            kill_group(group, libc::SIGKILL);
        }
        if let Some(socket) = socket {
            socket.abort();
        }
        // Web calls waiting for it: one it never got, the caller tries again; one it took may have run (`wait_answer`).
        let untaken = std::mem::take(&mut *self.hooks.lock().unwrap_or_else(PoisonError::into_inner));
        let mut waiters = std::mem::take(&mut *self.hook_waiters.lock().unwrap_or_else(PoisonError::into_inner));
        for call in untaken {
            if let Some(waiter) = waiters.remove(&call.id) {
                let _ = waiter.send(None);
            }
        }
        drop(waiters);
        true
    }

    async fn web_call(&self, method: &Method, uri: &Uri, headers: &HeaderMap, body: Bytes) -> Response {
        let Some(id) = hook_id() else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
        let request = hook_request(&id, method, uri, headers, &body);
        match self.answer_call(&id, request).await {
            Ok(answer) => hook_response(answer),
            Err(refused) => refused,
        }
    }

    /// A web call (`request`, as the instance gets it) answered by this instance: its claim first (round 1, this
    /// node's: another node's claim on it refuses it, `503`), then it waits for the instance's answer.
    async fn answer_call(&self, id: &str, request: Value) -> Result<HookAnswer, Response> {
        let unavailable = || (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        // Its claim, round 1, this node's: written before the instance sees it, so its done write is fenced too.
        let claim = statement(
            "INSERT OR ABORT INTO service_claim(service, id, node, round, lease, until, done) VALUES(?1, ?2, ?3, 1, 0, ?4, 0)",
            params![self.name, id, self.tables.node, (now_ms() + LEASE_MS) as i64],
        );
        let written = match claim {
            Ok(claim) => self.tables.batch(vec![claim]).await,
            Err(error) => Err(error),
        };
        if written.is_err() {
            return Err(unavailable());
        }
        self.wait_answer(id, request).await
    }

    /// A web call another node handed to the mesh: claimed only while its row is there, unanswered (the node it came
    /// to may have withdrawn it, its own claim, or answered the caller already), and only if the claim is this node's.
    async fn answer_handed(&self, id: &str, request: Value) -> Result<HookAnswer, Response> {
        let unavailable = || (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        let claim = statement(
            "INSERT OR ABORT INTO service_claim(service, id, node, round, lease, until, done)
             SELECT ?1, ?2, ?3, 1, 0, ?4, 0 WHERE EXISTS (SELECT 1 FROM service_hook WHERE id = ?2 AND answer IS NULL)",
            params![self.name, id, self.tables.node, (now_ms() + LEASE_MS) as i64],
        );
        let written = match claim {
            Ok(claim) => self.tables.batch(vec![claim]).await.map(drop),
            Err(error) => Err(error),
        };
        let mine = match written {
            Ok(()) => self.tables.fresh().await.and_then(|()| self.tables.claim_row(&self.name, id)),
            Err(error) => Err(error),
        };
        match mine {
            Ok(Some(claim)) if claim.node == self.tables.node && !claim.done => self.wait_answer(id, request).await,
            _ => Err(unavailable()),
        }
    }

    /// The call to this instance, its answer awaited (HOOK_WAIT). Without one: `503`, try again, only if the instance
    /// never got the call, nor will; one it took may have run: `504`.
    async fn wait_answer(&self, id: &str, request: Value) -> Result<HookAnswer, Response> {
        let unavailable = || (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        let id = id.to_owned();
        let (tx, rx) = oneshot::channel();
        self.hook_waiters.lock().unwrap_or_else(PoisonError::into_inner).insert(id.clone(), tx);
        self.hooks.lock().unwrap_or_else(PoisonError::into_inner).push_back(HookCall { id: id.clone(), request });
        self.hook_came.notify_waiters();
        // Asleep: woken for it at once (and started before the others), which then takes the call.
        let asleep = {
            let mut run = self.lock_run();
            run.wake |= run.asleep.is_some();
            run.asleep.is_some()
        };
        if asleep {
            self.turn.notify_one();
        }
        let answer = tokio::time::timeout(HOOK_WAIT, rx).await;
        self.hook_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        let untaken = {
            let mut hooks = self.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            let before = hooks.len();
            hooks.retain(|h| h.id != id);
            hooks.len() < before
        };
        match answer {
            Ok(Ok(Some(answer))) => Ok(answer),
            Ok(Ok(None)) => Err(unavailable()),
            _ if untaken => Err(unavailable()),
            _ => Err(StatusCode::GATEWAY_TIMEOUT.into_response()),
        }
    }
}

/// A web call's id: 16 random bytes in hex.
fn hook_id() -> Option<String> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).ok()?;
    Some(crate::blobs::hex(&id))
}

/// The headers by which a proxy says whom it speaks for: none goes on to a service. A sender cannot have signed them,
/// they are written on the way.
const ADDRESS_HEADERS: [&str; 9] = [
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "cf-pseudo-ipv4",
    "forwarded",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-forwarded-for",
    "x-real-ip",
];

/// A web call as its instance gets it: the path after `/v1/svc/NAME/hook/`, the query, the headers but the caller's
/// cookies and address, the body as text (when it is) and in base64.
fn hook_request(id: &str, method: &Method, uri: &Uri, headers: &HeaderMap, body: &Bytes) -> Value {
    let path = uri.path().splitn(6, '/').nth(5).unwrap_or("").to_owned();
    let kept: BTreeMap<String, String> = headers
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "cookie" | "authorization-proxy"))
        .filter(|(name, _)| !ADDRESS_HEADERS.contains(&name.as_str()))
        .filter_map(|(name, value)| Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned())))
        .collect();
    let text = std::str::from_utf8(body).ok().map(str::to_owned);
    json!({
        "id": id, "round": 1, "method": method.as_str(), "path": path, "query": uri.query(),
        "headers": kept, "body": text, "body_b64": oyip::b64(body),
    })
}

/// The instance's answer as the caller gets it: its status, type, place to go, the headers it may set, never cached.
fn hook_response(answer: HookAnswer) -> Response {
    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    let mut response = (status, answer.body.unwrap_or_default()).into_response();
    let headers = response.headers_mut();
    if let Some(value) = answer.content_type.and_then(|v| v.parse().ok()) {
        headers.insert(axum::http::header::CONTENT_TYPE, value);
    }
    if let Some(value) = answer.location.and_then(|v| v.parse().ok()) {
        headers.insert(axum::http::header::LOCATION, value);
    }
    for (name, value) in &answer.headers {
        let name = name.to_ascii_lowercase();
        if let (true, Ok(name), Ok(value)) = (
            HOOK_HEADERS.contains(&name.as_str()),
            axum::http::HeaderName::try_from(name.as_str()),
            axum::http::HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
    headers.insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    response
}

// ---- the socket ----

type Inst = State<Arc<Instance>>;

fn socket_router(instance: Arc<Instance>) -> Router {
    Router::new()
        .route("/claim", post(post_claim))
        .route("/claim/renew", post(post_renew))
        .route("/claim/done", post(post_done))
        .route("/state/{key}", get(get_state).put(put_state))
        .route("/state", get(list_state))
        .route("/timers/due", get(get_due))
        .route("/timers/{id}", axum::routing::put(put_timer).delete(delete_timer))
        .route("/hook", get(get_hook))
        .route("/hook/{id}", post(post_hook))
        .route("/link", post(post_link))
        .route("/link-approve", post(post_link_approve))
        .route("/instance", post(post_instance))
        .route("/sleep", post(post_sleep))
        .with_state(instance)
}

fn refused(refusal: Refused) -> Response {
    match refusal {
        Refused::Lost => (StatusCode::CONFLICT, Json(json!({"lost": true}))).into_response(),
        Refused::Moved { key, value, version } => {
            (StatusCode::PRECONDITION_FAILED, Json(json!({"key": key, "value": value, "version": version})))
                .into_response()
        }
        Refused::TimerGone(id) => (StatusCode::GONE, Json(json!({"timer": id, "gone": true}))).into_response(),
        Refused::Full => {
            (StatusCode::INSUFFICIENT_STORAGE, Json(json!({"error": "over the service's limits"}))).into_response()
        }
        Refused::Later(why) => {
            (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")], Json(json!({"error": why}))).into_response()
        }
        Refused::Bad(why) => (StatusCode::BAD_REQUEST, Json(json!({"error": why}))).into_response(),
    }
}

fn bad(why: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": why}))).into_response()
}

#[derive(Deserialize)]
struct ClaimBody {
    id: String,
    #[serde(flatten)]
    trigger: Trigger,
}

async fn post_claim(State(i): Inst, Json(body): Json<ClaimBody>) -> Response {
    if !claim_id_ok(&body.id) {
        return bad("id: 32 hex digits");
    }
    match i.tables.claim(&i.name, &body.id, &body.trigger, now_ms()).await {
        Ok(Claimed::Held { round, until }) => Json(json!({"round": round, "until": until})).into_response(),
        Ok(Claimed::Done { round }) => Json(json!({"round": round, "done": true})).into_response(),
        Ok(Claimed::Local { by }) => Json(json!({"local": true, "by": by})).into_response(),
        Ok(Claimed::Wait(ms)) => (StatusCode::ACCEPTED, Json(json!({"retry_ms": ms}))).into_response(),
        Ok(Claimed::Taken) => (StatusCode::CONFLICT, Json(json!({"done": true}))).into_response(),
        Ok(Claimed::Expired) => (StatusCode::GONE, Json(json!({"expired": true}))).into_response(),
        Err(refusal) => refused(refusal),
    }
}

#[derive(Deserialize)]
struct RoundBody {
    id: String,
    round: i64,
}

async fn post_renew(State(i): Inst, Json(body): Json<RoundBody>) -> Response {
    if !claim_id_ok(&body.id) {
        return bad("id: 32 hex digits");
    }
    match i.tables.renew(&i.name, &body.id, body.round).await {
        Ok(until) => Json(json!({"until": until})).into_response(),
        Err(Refused::Lost) => match i.tables.claim_row(&i.name, &body.id) {
            Ok(Some(c)) if c.done && c.node == i.tables.node && c.round == body.round => {
                Json(json!({"done": true})).into_response()
            }
            _ => refused(Refused::Lost),
        },
        Err(refusal) => refused(refusal),
    }
}

#[derive(Deserialize)]
struct DoneBody {
    id: String,
    /// 0 with `local`.
    #[serde(default)]
    round: i64,
    /// Local first: the claim and its done in one write, after the answer; the message's inbox id.
    #[serde(default)]
    local: bool,
    #[serde(default)]
    inbox: Option<u64>,
    #[serde(default)]
    state: Vec<StateChange>,
    #[serde(default)]
    timers: Vec<TimerChange>,
}

async fn post_done(State(i): Inst, Json(body): Json<DoneBody>) -> Response {
    if !claim_id_ok(&body.id) {
        return bad("id: 32 hex digits");
    }
    let done = match (body.local, body.inbox) {
        (true, Some(inbox)) => i.tables.done_local(&i.name, &body.id, inbox, &body.state, &body.timers).await,
        (true, None) => return bad("local: its inbox id"),
        (false, _) => i.tables.done(&i.name, &body.id, body.round, &body.state, &body.timers).await,
    };
    match done {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(refusal) => refused(refusal),
    }
}

async fn get_state(State(i): Inst, UrlPath(key): UrlPath<String>) -> Response {
    match i.tables.state(&i.name, &key) {
        Ok((Some(value), version)) => Json(json!({"value": value, "version": version})).into_response(),
        Ok((None, version)) => (StatusCode::NOT_FOUND, Json(json!({"version": version}))).into_response(),
        Err(error) => refused(Refused::Later(error.to_string())),
    }
}

#[derive(Deserialize)]
struct PutState {
    value: Option<String>,
    version: i64,
}

async fn put_state(State(i): Inst, UrlPath(key): UrlPath<String>, Json(body): Json<PutState>) -> Response {
    let change = StateChange { key, value: body.value, version: body.version };
    match i.tables.put_state(&i.name, &change).await {
        Ok(version) => Json(json!({"version": version})).into_response(),
        Err(Refused::Moved { value, version, .. }) => {
            (StatusCode::CONFLICT, Json(json!({"value": value, "version": version}))).into_response()
        }
        Err(refusal) => refused(refusal),
    }
}

async fn list_state(State(i): Inst, uri: Uri) -> Response {
    let prefix = query(&uri, "prefix").unwrap_or_default();
    match i.tables.state_keys(&i.name, &prefix, 1000) {
        Ok(keys) => Json(json!({"keys": keys})).into_response(),
        Err(error) => refused(Refused::Later(error.to_string())),
    }
}

fn query(uri: &Uri, name: &str) -> Option<String> {
    uri.query()?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.replace('+', " ")).map(|v| percent_decode(&v))
    })
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn wait_of(uri: &Uri) -> Duration {
    Duration::from_secs(query(uri, "wait").and_then(|w| w.parse().ok()).unwrap_or(0u64).min(WAIT_MAX_S))
}

async fn get_due(State(i): Inst, uri: Uri) -> Response {
    let deadline = Instant::now() + wait_of(&uri);
    loop {
        match i.tables.due(&i.name, now_ms(), 100) {
            Ok(due) if !due.is_empty() => return Json(json!({"timers": due})).into_response(),
            Ok(_) if Instant::now() >= deadline => return StatusCode::NO_CONTENT.into_response(),
            Ok(_) => tokio::time::sleep(Duration::from_millis(250)).await,
            Err(error) => return refused(Refused::Later(error.to_string())),
        }
    }
}

#[derive(Deserialize)]
struct PutTimer {
    due: u64,
    #[serde(default)]
    data: Option<String>,
}

async fn put_timer(State(i): Inst, UrlPath(id): UrlPath<String>, Json(body): Json<PutTimer>) -> Response {
    let change = TimerChange { id, due: Some(body.due), data: body.data, generation: None };
    match i.tables.put_timer(&i.name, &change).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(refusal) => refused(refusal),
    }
}

async fn delete_timer(State(i): Inst, UrlPath(id): UrlPath<String>) -> Response {
    let change = TimerChange { id, due: None, data: None, generation: None };
    match i.tables.put_timer(&i.name, &change).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(refusal) => refused(refusal),
    }
}

async fn get_hook(State(i): Inst, uri: Uri) -> Response {
    let deadline = tokio::time::Instant::now() + wait_of(&uri);
    loop {
        let came = i.hook_came.notified();
        tokio::pin!(came);
        came.as_mut().enable();
        if let Some(call) = i.hooks.lock().unwrap_or_else(PoisonError::into_inner).pop_front() {
            return Json(call.request).into_response();
        }
        if tokio::time::timeout_at(deadline, came).await.is_err() {
            return StatusCode::NO_CONTENT.into_response();
        }
    }
}

async fn post_hook(State(i): Inst, UrlPath(id): UrlPath<String>, Json(answer): Json<HookAnswer>) -> Response {
    // Only once its claim is done in that round: an answer goes with what it changed, never before.
    match i.tables.claim_row(&i.name, &id) {
        Ok(Some(c)) if c.done && c.node == i.tables.node && c.round == answer.round => {}
        Ok(_) => {
            return (StatusCode::CONFLICT, Json(json!({"error": "its claim is not done in this round"})))
                .into_response()
        }
        Err(error) => return refused(Refused::Later(error.to_string())),
    }
    let waiter = i.hook_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
    match waiter.map(|tx| tx.send(Some(answer))) {
        Some(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => StatusCode::GONE.into_response(),
    }
}

#[derive(Deserialize)]
struct LinkBody {
    code: String,
}

async fn post_link(State(i): Inst, Json(body): Json<LinkBody>) -> Response {
    if !text_ok(&body.code, 512) {
        return bad("code: a link code");
    }
    match i.tables.offer_link(&i.name, &body.code).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(Refused::Later(error.to_string())),
    }
}

async fn post_link_approve(State(i): Inst, uri: Uri) -> Response {
    let deadline = Instant::now() + wait_of(&uri);
    loop {
        match i.tables.link_codes(&i.name, now_ms()) {
            Ok(codes) => {
                let mut handed = i.handed_codes.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(code) = codes.into_iter().find(|c| !handed.contains(c)) {
                    handed.insert(code.clone());
                    return Json(json!({"code": code})).into_response();
                }
            }
            Err(error) => return refused(Refused::Later(error.to_string())),
        }
        if Instant::now() >= deadline {
            return StatusCode::NO_CONTENT.into_response();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[derive(Deserialize)]
struct InstanceBody {
    device: u8,
}

async fn post_instance(State(i): Inst, Json(body): Json<InstanceBody>) -> Response {
    match i.tables.linked(&i.name, body.device).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(Refused::Later(error.to_string())),
    }
}

#[derive(Deserialize)]
struct SleepBody {
    /// Its device's id at the hub (hex): mail to it here wakes it.
    device_id: String,
}

/// The instance has nothing to do and asks to sleep (spec 4.5): stopped at the next turn, its processes gone, and
/// woken when something comes. `409` while something is there for it (it goes on), or when it cannot sleep (not in
/// the runner).
async fn post_sleep(State(i): Inst, Json(body): Json<SleepBody>) -> Response {
    let Some(device) = device_of(&body.device_id) else { return bad("device_id: 32 hex digits") };
    if !i.lock_run().in_runner {
        return (StatusCode::CONFLICT, Json(json!({"error": "not in the runner"}))).into_response();
    }
    let hooks = !i.hooks.lock().unwrap_or_else(PoisonError::into_inner).is_empty();
    let mail = match i.hub.upgrade() {
        Some(hub) => hub.db.fetch_here(&device, 1).map_or(true, |mail| !mail.is_empty()),
        None => true,
    };
    if hooks || mail {
        return (StatusCode::CONFLICT, Json(json!({"error": "something is there for it"}))).into_response();
    }
    i.lock_run().sleep_asked = Some(device);
    i.turn.notify_one();
    StatusCode::NO_CONTENT.into_response()
}

/// Whether a pin's service has an address from outside: the pin says so, or its definition in the checkout.
fn pin_external(pin: &Pin, checkout: Option<&Path>) -> bool {
    pin.external || pin_says(pin, checkout, oy_svc_host::external)
}

/// Whether a pin's service never sleeps: its definition in the checkout says so.
fn pin_awake(pin: &Pin, checkout: Option<&Path>) -> bool {
    pin_says(pin, checkout, oy_svc_host::awake)
}

/// What `asked` says of the pin's folder in the checkout; `false` without one.
fn pin_says(pin: &Pin, checkout: Option<&Path>, asked: fn(&Path) -> bool) -> bool {
    match (&pin.folder, checkout) {
        // Its folder, links resolved, inside the checkout, as `plan_processes` takes it.
        (Some(folder), Some(checkout)) if dir_ok(folder) => {
            match (checkout.canonicalize(), checkout.join(folder).canonicalize()) {
                (Ok(root), Ok(dir)) => dir.starts_with(&root) && asked(&dir),
                _ => false,
            }
        }
        _ => false,
    }
}

/// The hub's route for web calls to a service (`/v1/svc/{name}/hook/{*rest}`): `404` for a service that is not here
/// or declares no address from outside, `429` past `HOOKS_PER_IP_MINUTE` from one address.
pub(crate) async fn hook_route(
    State(hub): State<Arc<Hub>>,
    UrlPath((name, _rest)): UrlPath<(String, String)>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // The limit first, whatever the name: a `429` tells nothing of which services there are.
    let peer = peer.map_or(std::net::SocketAddr::from(([127, 0, 0, 1], 0)), |p| (p.0).0);
    let key = format!("svc-hook:{}", hub.ip(peer, &headers));
    if !hub.limiter.allow(key, HOOKS_PER_IP_MINUTE, Duration::from_secs(60)) {
        return (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "60")], "").into_response();
    }
    let Some(services) = hub.services.get().filter(|_| name_ok(&name)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    services.hook(&name, &method, &uri, &headers, body).await
}

/// The services' API host (`service_api_host`): on it, `/NAME/REST` is the service's web call
/// (`/v1/svc/NAME/hook/REST`) and every other path `404`, so none of the hub's own routes answers there. Another host
/// passes as it is. One rule for every service: a new one needs nothing of the tunnel.
pub(crate) async fn api_host(
    State(hub): State<Arc<Hub>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(host) = hub.config.services.api_host.as_deref() else { return next.run(request).await };
    // More than one `Host`: none is believed.
    if request.headers().get_all(axum::http::header::HOST).iter().nth(1).is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // The request's own authority first (an absolute URI, HTTP/2's `:authority`), else its `Host`; without a port,
    // without a final dot.
    let asked = request
        .uri()
        .host()
        .map(str::to_owned)
        .or_else(|| request.headers().get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).map(str::to_owned))
        .map(|h| {
            let h = h.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(&*h, |(h, _)| h);
            h.trim_end_matches('.').to_owned()
        });
    if !asked.is_some_and(|h| h.eq_ignore_ascii_case(host.trim_end_matches('.'))) {
        return next.run(request).await;
    }
    // The host's own pages: `/` (where it leads), the list of the services and their logos (as the services' entrance
    // before Oy ran them answered them).
    if let Some(answer) = api_page(&hub, request.method(), request.uri().path()) {
        return answer;
    }
    match api_path(request.uri()) {
        Some(uri) => {
            *request.uri_mut() = uri;
            next.run(request).await
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The API host's own pages, or None for a service's web call: `/` leads to `service_api_home` (`404` without),
/// `/services` is the list of the services in the checkout (anyone's page may read it), `/services/FOLDER.png` a logo.
fn api_page(hub: &Hub, method: &Method, path: &str) -> Option<Response> {
    use axum::http::header;
    if path != "/" && path != "/services" && !path.starts_with("/services/") {
        return None;
    }
    if method != Method::GET && method != Method::HEAD {
        return Some(StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    let list = listed(hub);
    let cached = (header::CACHE_CONTROL, "public, max-age=3600");
    Some(match path {
        "/" => match hub.config.services.api_home.as_deref().and_then(|to| header::HeaderValue::from_str(to).ok()) {
            Some(to) => (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to)]).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        "/services" => {
            let kind = (header::CONTENT_TYPE, "application/json; charset=utf-8");
            ([kind, cached, (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], catalog(&list)).into_response()
        }
        _ => match path.strip_prefix("/services/").and_then(|file| logo(&list, file)) {
            Some(png) => {
                let kind = (header::CONTENT_TYPE, "image/png");
                ([kind, cached, (header::X_CONTENT_TYPE_OPTIONS, "nosniff")], png.clone()).into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        },
    })
}

/// The services of the checkout and their logos; without services, none.
fn listed(hub: &Hub) -> Arc<oy_svc_host::list::List> {
    hub.services.get().map(|s| s.web_list()).unwrap_or_default()
}

fn catalog(list: &oy_svc_host::list::List) -> String {
    if list.json.is_empty() {
        "[]".to_owned()
    } else {
        list.json.clone()
    }
}

/// The logo `file` names (`FOLDER.png`).
fn logo<'a>(list: &'a oy_svc_host::list::List, file: &str) -> Option<&'a Vec<u8>> {
    list.logos.get(file.strip_suffix(".png")?)
}

/// `GET /v1/services`: `/services` of the API host for the apps (spec 4.5), so inside OHTTP only.
pub(crate) async fn get_catalog(
    State(hub): crate::request::Hubs,
    axum::extract::ConnectInfo(peer): crate::request::Peer,
    headers: HeaderMap,
) -> crate::error::Res<String> {
    hub.limit_anonymous(peer, &headers)?;
    Ok(catalog(&listed(&hub)))
}

/// `GET /v1/services/FOLDER.png`: a logo, `404` for none or one larger than an app gets.
pub(crate) async fn get_logo(
    State(hub): crate::request::Hubs,
    axum::extract::ConnectInfo(peer): crate::request::Peer,
    UrlPath(file): UrlPath<String>,
    headers: HeaderMap,
) -> crate::error::Res<Vec<u8>> {
    hub.limit_anonymous(peer, &headers)?;
    let list = listed(&hub);
    let png = logo(&list, &file).filter(|png| png.len() <= oyip::net::limits::MAX_SERVICE_LOGO);
    png.cloned().ok_or_else(|| crate::error::refuse(StatusCode::NOT_FOUND))
}

/// `/NAME/REST?QUERY` on the API host as the hub's `/v1/svc/NAME/hook/REST?QUERY`; None for anything else.
fn api_path(uri: &Uri) -> Option<Uri> {
    let (name, rest) = uri.path().strip_prefix('/')?.split_once('/')?;
    if !name_ok(name) {
        return None;
    }
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    format!("/v1/svc/{name}/hook/{rest}{query}").parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_s_program_may_be_oy_itself() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("COMMIT"), "abcdef1\n").unwrap();
        std::fs::create_dir(dir.path().join("ping")).unwrap();
        let process = |argv: &[&str]| Process {
            program: OY_PROGRAM.into(),
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
            ..Process::default()
        };
        let pin = Pin {
            app: "demo".into(),
            processes: [("main".to_owned(), process(&["service-host", "{checkout}/ping"]))].into(),
            commit: "abcdef1".into(),
            folder: Some("ping".into()),
            ..Pin::default()
        };
        // The runner's place: no oy named, its own program.
        let mut place = UnitPlace {
            sandbox: Sandbox::User,
            node: "hub-1".into(),
            checkout: dir.path().to_owned(),
            state: dir.path().join("state"),
            runtime: dir.path().join("run"),
            oy: PathBuf::new(),
            pins: dir.path().to_owned(),
        };
        let (plan, _) = plan_processes("ping", &pin, &[], &place).unwrap();
        assert_eq!(plan[0].program, std::env::current_exe().unwrap().canonicalize().unwrap(), "the runner's own");
        assert!(plan[0].argv[1].ends_with("/ping"));
        place.oy = dir.path().join("COMMIT");
        assert_eq!(plan_processes("ping", &pin, &[], &place).unwrap().0[0].program, place.oy.canonicalize().unwrap());
    }

    #[test]
    fn the_api_host_s_paths_are_a_service_s_web_calls_and_nothing_else() {
        let path = |p: &str| api_path(&p.parse().unwrap()).map(|u| u.to_string());
        assert_eq!(path("/ifttt/connect?state=7").as_deref(), Some("/v1/svc/ifttt/hook/connect?state=7"));
        assert_eq!(path("/ifttt/ifttt/v1/status").as_deref(), Some("/v1/svc/ifttt/hook/ifttt/v1/status"));
        assert_eq!(path("/ifttt/").as_deref(), Some("/v1/svc/ifttt/hook/"));
        // Never the hub's own route: `/v1/…` there is a web call of a service named v1 (none declares it: `404`).
        assert_eq!(path("/v1/inbox/x").as_deref(), Some("/v1/svc/v1/hook/inbox/x"));
        for bad in ["/", "/ifttt", "/IFTTT/x", "/a/x", "/../x"] {
            assert_eq!(path(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn on_the_api_host_only_a_service_answers() {
        use tower::ServiceExt;
        let mut config = crate::config::Config::for_tests();
        config.services.api_host = Some("api.example.org".into());
        let hub = Hub::new(config, Arc::new(crate::push::Recorder::default())).unwrap();
        let ask = |host: &str, path: &str| {
            axum::http::Request::get(path).header("host", host).body(axum::body::Body::empty()).unwrap()
        };
        let status = |r: axum::http::Request<axum::body::Body>| {
            let router = hub.router();
            async move { router.oneshot(r).await.unwrap().status() }
        };
        // The hub's own routes are not there; a service not here is `404` (nothing of it is told).
        assert_eq!(status(ask("api.example.org", "/")).await, StatusCode::NOT_FOUND);
        assert_eq!(status(ask("api.example.org:443", "/v1/inbox")).await, StatusCode::NOT_FOUND);
        assert_eq!(status(ask("API.example.org", "/ifttt/connect")).await, StatusCode::NOT_FOUND);
        // Another host is the hub as it was.
        assert_eq!(status(ask("hub.example.org", "/")).await, StatusCode::OK);
        // A final dot, or the host in the request's own URI (absolute form; HTTP/2's authority), is that host.
        assert_eq!(status(ask("api.example.org.", "/")).await, StatusCode::NOT_FOUND);
        assert_eq!(status(ask("hub.example.org", "http://api.example.org/v1/inbox")).await, StatusCode::NOT_FOUND);
        assert_eq!(status(ask("api.example.org", "http://hub.example.org/")).await, StatusCode::OK);
        // Its own pages: the list (none here), no logo, and `/` leads nowhere without `service_api_home`.
        let answer = hub.router().oneshot(ask("api.example.org", "/services")).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(answer.headers()["access-control-allow-origin"], "*");
        let body = axum::body::to_bytes(answer.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"[]");
        assert_eq!(status(ask("api.example.org", "/services/ping.png")).await, StatusCode::NOT_FOUND);
        let post = axum::http::Request::post("/services").header("host", "api.example.org");
        let post = post.body(axum::body::Body::empty()).unwrap();
        assert_eq!(status(post).await, StatusCode::METHOD_NOT_ALLOWED);
        let mut config = crate::config::Config::for_tests();
        config.services.api_host = Some("api.example.org".into());
        config.services.api_home = Some("https://example.org/services".into());
        let home = Hub::new(config, Arc::new(crate::push::Recorder::default())).unwrap();
        let answer = home.router().oneshot(ask("api.example.org", "/")).await.unwrap();
        assert_eq!(answer.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(answer.headers()["location"], "https://example.org/services");
    }

    /// Whatever header says where a web call came from, however it is written and however often, the service does not get
    /// it, nor does a call handed to another node carry it (`hand_over` writes this very request). All else goes along,
    /// what a sender signs with too: the body to the byte.
    #[test]
    fn a_web_call_tells_a_service_nothing_of_the_caller_s_address() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("X-Forwarded-For", "192.0.2.7"),
            ("x-forwarded-for", "192.0.2.7, 198.51.100.4"),
            ("Forwarded", "for=192.0.2.7;proto=https"),
            ("FORWARDED", "for=\"[2001:db8:77::1]\""),
            ("X-Real-IP", "192.0.2.7"),
            ("True-Client-IP", "192.0.2.7"),
            ("CF-Connecting-IP", "192.0.2.7"),
            ("cf-connecting-ip", "192.0.2.7"),
            ("CF-Connecting-IPv6", "2001:db8:77::1"),
            ("Cf-Pseudo-IPv4", "192.0.2.7"),
            ("X-Client-IP", "192.0.2.7"),
            ("X-Cluster-Client-IP", "192.0.2.7"),
            ("Cookie", "a=b"),
            ("Authorization", "Bearer key"),
            ("X-Hub-Signature-256", "sha256=00ff"),
            ("Content-Type", "application/json"),
            ("X-Forwarded-Proto", "https"),
        ] {
            headers.append(axum::http::HeaderName::try_from(name).unwrap(), value.parse().unwrap());
        }
        let uri: Uri = "/v1/svc/ping/hook/a/b?c=d".parse().unwrap();
        let body = Bytes::from_static(b"{\"a\" : 1}\n");
        let request = hook_request("00", &Method::POST, &uri, &headers, &body);
        let kept: Vec<&str> = request["headers"].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(kept, ["authorization", "content-type", "x-forwarded-proto", "x-hub-signature-256"]);
        let text = request.to_string();
        assert!(!text.contains("192.0.2.") && !text.contains("198.51.100.") && !text.contains("2001:db8"), "{text}");
        assert_eq!((request["path"].as_str(), request["query"].as_str()), (Some("a/b"), Some("c=d")));
        assert_eq!(request["body_b64"], oyip::b64(&body));
    }

    #[test]
    fn only_a_service_that_says_so_has_an_address_from_outside() {
        let dir = tempfile::tempdir().unwrap();
        let def = |folder: &str, text: &str| {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
            std::fs::write(dir.path().join(folder).join(format!("{folder}.toml")), text).unwrap();
        };
        let base = "about = \"a\"\ntriggers = [\"yo\"]\n";
        def("ping", &format!("names = [\"PING\"]\n{base}"));
        def("hooked", &format!("names = [\"HOOKED\"]\n{base}external = true\n"));
        def("wrong", &format!("names = [\"OTHER\"]\n{base}external = true\n"));
        let pin = |folder: Option<&str>, external| Pin { folder: folder.map(Into::into), external, ..Pin::default() };
        let at = Some(dir.path());
        assert!(!pin_external(&pin(Some("ping"), false), at));
        assert!(pin_external(&pin(Some("hooked"), false), at));
        assert!(!pin_external(&pin(Some("hooked"), false), None), "no checkout");
        assert!(!pin_external(&pin(Some("wrong"), false), at), "a definition that does not read");
        assert!(!pin_external(&pin(Some("gone"), false), at));
        // A definition that is a link (to one that says so) is none; nor a folder that links out of the checkout.
        std::fs::create_dir(dir.path().join("linked")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("hooked/hooked.toml"), dir.path().join("linked/linked.toml"))
            .unwrap();
        assert!(!pin_external(&pin(Some("linked"), false), at));
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(outside.path().join("out")).unwrap();
        std::fs::write(outside.path().join("out/out.toml"), format!("names = [\"OUT\"]\n{base}external = true\n"))
            .unwrap();
        std::os::unix::fs::symlink(outside.path().join("out"), dir.path().join("out")).unwrap();
        assert!(oy_svc_host::external(&outside.path().join("out")), "it says so where it is");
        assert!(!pin_external(&pin(Some("out"), false), at), "but not inside the checkout");
        assert!(!pin_external(&pin(Some("../hooked"), false), at));
        assert!(pin_external(&pin(None, true), at), "a pin of the configuration");
        assert!(!pin_external(&pin(None, false), at));
        // Which never sleeps is read the same way; without the word it sleeps.
        def("up", &format!("names = [\"UP\"]\n{base}awake = true\n"));
        assert!(pin_awake(&pin(Some("up"), false), at) && !pin_awake(&pin(Some("ping"), false), at));
        assert!(!pin_external(&pin(Some("up"), false), at) && !pin_awake(&pin(None, true), at));
    }

    #[test]
    fn an_inbox_id_names_its_node_and_time() {
        // As `db::inbox` makes them: 50 µs ticks since 2026-01-01 above 4 bits of sequence, the node's tag below.
        const EPOCH_50US: u64 = 1_767_225_600 * 20_000;
        let ms = 1_800_000_000_123u64;
        let id = ((ms * 20 - EPOCH_50US) << 4 | 3) << 10 | 7;
        assert_eq!(inbox_origin(id), (7, ms));
    }

    #[test]
    fn names_programs_and_secrets_are_checked() {
        assert!(name_ok("ping") && name_ok("yo-gpt2") && !name_ok("p") && !name_ok("Ping") && !name_ok("2go"));
        assert!(program_ok("yo/ping/run") && !program_ok("/bin/sh") && !program_ok("../x") && !program_ok("a/../b"));
        assert!(secret_name_ok("OPENAI_API_KEY") && !secret_name_ok("OY_SVC_NAME") && !secret_name_ok("lower"));
        assert!(claim_id_ok(&"0a".repeat(16)) && !claim_id_ok(&"0A".repeat(16)) && !claim_id_ok("00"));
    }

    /// An inbox id as `node` (its tag) gives one at `ms` (`db::inbox`).
    fn inbox_at(tag: u64, ms: u64) -> u64 {
        const EPOCH_50US: u64 = 1_767_225_600 * 20_000;
        (((ms * 20 - EPOCH_50US) << 4) << 10) | tag
    }

    /// A message's origin is named as the mesh names its number (`node_number`): a node of a free name (`hub-fra`)
    /// answers first what came in at it, as a `hub-N` node does; a number no node claimed reads as `hub-N`.
    #[test]
    fn a_named_node_is_the_origin_of_its_messages() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Db::test_mesh_named(dir.path(), "hub-fra", Some(8)));
        db.note_features().unwrap();
        assert_eq!(db.claim_number().unwrap(), None);
        let here = Tables { store: Arc::new(StoreRef::Db(db.clone())), node: "hub-fra".into() };
        let store = db.murm.as_ref().unwrap();
        store.wait(here.seen("bot")).unwrap();
        let now = now_ms();
        assert_eq!(here.inbox_origin(inbox_at(8, now)).unwrap(), ("hub-fra".to_owned(), now));
        assert_eq!(here.inbox_origin(inbox_at(3, now)).unwrap(), ("hub-3".to_owned(), now));
        let first = Trigger { inbox: Some(inbox_at(8, now)), timer: None, local: true };
        assert_eq!(
            store.wait(here.claim("bot", &"cd".repeat(16), &first, now)),
            Ok(Claimed::Local { by: now + LOCAL_MS })
        );
    }

    /// Local first (spec 4.5): a message that came in at this node may be answered at once, its claim written with its
    /// done after, in one write; another node waits for that done 15 s, not 3; one write of the origin's alone, never
    /// over another's claim. Too late for it, or a node of a release before in the mesh: claimed as before.
    #[test]
    fn a_message_is_answered_first_where_it_came_in_and_claimed_with_its_done() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Db::test_mesh(dir.path()));
        let here = Tables { store: Arc::new(StoreRef::Db(db.clone())), node: "hub-0".into() };
        let there = Tables { store: Arc::new(StoreRef::Db(db.clone())), node: "hub-1".into() };
        let store = db.murm.as_ref().unwrap();
        db.note_features().unwrap();
        store.wait(here.seen("bot")).unwrap();
        let now = now_ms();
        let (id, inbox) = ("ab".repeat(16), inbox_at(0, now));
        let first = Trigger { inbox: Some(inbox), timer: None, local: true };
        let plain = Trigger { inbox: Some(inbox), timer: None, local: false };

        assert_eq!(store.wait(here.claim("bot", &id, &first, now)), Ok(Claimed::Local { by: now + LOCAL_MS }));
        assert_eq!(here.claim_row("bot", &id).unwrap(), None, "nothing written before the answer");
        // Another node: not after 3 s, only once the origin's done could be there.
        assert!(matches!(store.wait(there.claim("bot", &id, &plain, now + 4_000)), Ok(Claimed::Wait(_))));
        assert!(matches!(store.wait(there.claim("bot", &id, &first, now + 14_000)), Ok(Claimed::Wait(_))));
        // Only the origin writes a local done.
        assert!(matches!(store.wait(there.done_local("bot", &id, inbox, &[], &[])), Err(Refused::Bad(_))));
        let kept = StateChange { key: "kept:x".into(), value: Some("[1]".into()), version: 0 };
        assert_eq!(store.wait(here.done_local("bot", &id, inbox, std::slice::from_ref(&kept), &[])), Ok(()));
        let row = here.claim_row("bot", &id).unwrap().expect("its claim");
        assert_eq!((row.node.as_str(), row.round, row.done), ("hub-0", 1, true));
        assert_eq!(here.state("bot", "kept:x").unwrap(), (Some("[1]".into()), 1), "its changes with it");
        assert_eq!(store.wait(there.claim("bot", &id, &plain, now + 20_000)), Ok(Claimed::Taken));
        assert_eq!(store.wait(here.claim("bot", &id, &first, now + 1_000)), Ok(Claimed::Done { round: 1 }));
        // Written again (a start after a crash): done already, nothing changes.
        assert_eq!(store.wait(here.done_local("bot", &id, inbox, &[], &[])), Ok(()));

        // Another node claimed it meanwhile (a partition longer than 15 s): the origin's done is refused.
        let (late, inbox2) = ("cd".repeat(16), inbox_at(0, now));
        let plain2 = Trigger { inbox: Some(inbox2), timer: None, local: false };
        assert!(matches!(
            store.wait(there.claim("bot", &late, &plain2, now + 15_001)),
            Ok(Claimed::Held { round: 1, .. })
        ));
        assert_eq!(store.wait(here.done_local("bot", &late, inbox2, &[], &[])), Err(Refused::Lost));

        // Past its time to answer first: claimed at once, as before.
        let (old, inbox3) = ("ef".repeat(16), inbox_at(0, now - LOCAL_MS - 1));
        let first3 = Trigger { inbox: Some(inbox3), timer: None, local: true };
        assert!(matches!(store.wait(here.claim("bot", &old, &first3, now)), Ok(Claimed::Held { round: 1, .. })));

        // A member of a release before (level 1): nobody answers first, and the others wait 3 s as it does.
        let member = store.handle.members().into_iter().find(|m| m.name == "hub-0").unwrap().id.to_string();
        let before = statement(
            "INSERT OR REPLACE INTO node_feature(node, member, fetch_all, at) VALUES ('hub-0', ?1, 1, ?2)",
            params![member, now as i64],
        )
        .unwrap();
        store.wait(store.batch(vec![before])).unwrap();
        let (mixed, inbox4) = ("0a".repeat(16), inbox_at(0, now));
        let plain4 = Trigger { inbox: Some(inbox4), timer: None, local: false };
        assert!(matches!(store.wait(there.claim("bot", &mixed, &plain4, now + 3_001)), Ok(Claimed::Held { .. })));
        let (mixed, inbox5) = ("0b".repeat(16), inbox_at(0, now));
        let first5 = Trigger { inbox: Some(inbox5), timer: None, local: true };
        assert!(matches!(store.wait(here.claim("bot", &mixed, &first5, now)), Ok(Claimed::Held { round: 1, .. })));
    }

    /// A removed state row keeps its key and version for a day, then goes through the leader; the service's floor keeps
    /// its version, so a writer holding that or any older version is refused as before, the row's own or another
    /// absent key's. A row a node of before removed (no time) gets one and goes a day later.
    #[test]
    fn a_removed_state_row_goes_after_a_day_and_an_old_version_never_holds_again() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Db::test_mesh(dir.path()));
        let tables = Tables { store: Arc::new(StoreRef::Db(db.clone())), node: "hub-0".into() };
        let store = db.murm.as_ref().unwrap();
        let put = |key: &str, value: Option<&str>, version: i64| {
            let change = StateChange { key: key.into(), value: value.map(Into::into), version };
            store.wait(tables.put_state("bot", &change))
        };
        let row = |key: &str| -> Option<(Option<String>, i64, Option<i64>)> {
            tables
                .read(|c| {
                    c.query_row(
                        "SELECT value, version, gone_at FROM service_state WHERE service='bot' AND key=?1",
                        [key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                })
                .unwrap()
        };
        let moved = |result: Result<i64, Refused>| match result {
            Err(Refused::Moved { version, .. }) => version,
            other => panic!("not refused as moved: {other:?}"),
        };
        assert_eq!(put("kept:alice", Some("[1]"), 0).unwrap(), 1);
        assert_eq!(put("kept:alice", Some("[1,2]"), 1).unwrap(), 2);
        assert_eq!(put("other", Some("x"), 0).unwrap(), 1);
        assert_eq!(put("kept:alice", None, 2).unwrap(), 3);
        let (value, version, gone_at) = row("kept:alice").unwrap();
        assert_eq!((value, version), (None, 3), "a tombstone: its key and version");
        let removed = gone_at.expect("its time") as u64;
        assert!(removed.abs_diff(now_ms()) < 60_000);

        // Within the day: the row stays.
        let swept = store.wait(tables.sweep(removed + 3_600_000)).unwrap();
        assert_eq!(swept.state, 0);
        assert_eq!(tables.state("bot", "kept:alice").unwrap(), (None, 3));

        // A day later: gone, its version the floor.
        let day = removed + 24 * 3_600_000 + 1;
        assert_eq!(store.wait(tables.sweep(day)).unwrap().state, 1);
        assert!(row("kept:alice").is_none(), "no key left");
        assert_eq!(tables.state("bot", "kept:alice").unwrap(), (None, 3));
        assert_eq!(tables.state("bot", "never").unwrap(), (None, 3), "every absent key has the floor");
        assert_eq!(tables.state("bot", "other").unwrap(), (Some("x".into()), 1), "a row with a value stays");
        assert_eq!(tables.state("elsewhere", "x").unwrap(), (None, 0), "another service's floor is its own");

        // A stale writer: any version it read before is refused, also 0 (read before the key was there).
        for stale in [0, 1, 2] {
            assert_eq!(moved(put("kept:alice", Some("[9]"), stale)), 3, "version {stale}");
        }
        assert_eq!(moved(put("never", Some("y"), 0)), 3);
        assert!(row("kept:alice").is_none(), "nothing written back");
        // The current version holds: the next after the floor.
        assert_eq!(put("kept:alice", Some("[3]"), 3).unwrap(), 4);
        assert_eq!(row("kept:alice").unwrap(), (Some("[3]".into()), 4, None), "a value has no removal time");
        assert_eq!(moved(put("kept:alice", None, 3)), 4);

        // A tombstone a node of before wrote (no time): timed at the next sweep, gone a day after that.
        let old = statement(
            "INSERT INTO service_state(service, key, value, version) VALUES('bot', 'rem:bob', NULL, 7)",
            params![],
        )
        .unwrap();
        store.wait(tables.batch(vec![old])).unwrap();
        assert_eq!(store.wait(tables.sweep(day)).unwrap().state, 0);
        assert_eq!(row("rem:bob").unwrap(), (None, 7, Some(day as i64)));
        assert_eq!(store.wait(tables.sweep(day + 24 * 3_600_000 + 1)).unwrap().state, 1);
        assert!(row("rem:bob").is_none());
        assert_eq!(tables.state("bot", "never").unwrap(), (None, 7), "the floor only rises");
        assert_eq!(moved(put("rem:bob", Some("z"), 3)), 7);

        // A node of before (a rolling update): its compare and set knows no floor, its upsert no removal time. A key it
        // read absent at 0 before rows went is still refused (the trigger), nothing written.
        let old_put = |key: &str, value: Option<&str>, version: i64| {
            let batch = vec![
                statement(
                    "INSERT INTO service_guard(ok) SELECT coalesce((SELECT version FROM service_state
                     WHERE service='bot' AND key=?1), 0)=?2",
                    params![key, version],
                )
                .unwrap(),
                statement(
                    "INSERT INTO service_state(service, key, value, version) VALUES('bot', ?1, ?2, ?3)
                     ON CONFLICT(service, key) DO UPDATE SET value=excluded.value, version=excluded.version",
                    params![key, value, version + 1],
                )
                .unwrap(),
                statement("DELETE FROM service_guard", params![]).unwrap(),
            ];
            store.wait(tables.batch(batch)).map(drop)
        };
        assert!(old_put("never", Some("y"), 0).is_err(), "below the floor");
        assert!(row("never").is_none());
        // It sets a value on a removed row and removes it again: timed anew, not by the first removal.
        assert_eq!(put("rem:carol", Some("r"), 7).unwrap(), 8);
        assert_eq!(put("rem:carol", None, 8).unwrap(), 9);
        assert!(row("rem:carol").unwrap().2.is_some());
        old_put("rem:carol", Some("again"), 9).unwrap();
        assert_eq!(row("rem:carol").unwrap(), (Some("again".into()), 10, None), "a value has no removal time");
        old_put("rem:carol", None, 10).unwrap();
        assert_eq!(row("rem:carol").unwrap(), (None, 11, None));
        let later = now_ms() + 3 * 24 * 3_600_000;
        assert_eq!(store.wait(tables.sweep(later)).unwrap().state, 0, "kept a day from its own removal");
        assert_eq!(row("rem:carol").unwrap(), (None, 11, Some(later as i64)));
        // A row that is there it changes as before; a new key it cannot make until it runs this release.
        old_put("rem:carol", Some("x"), 11).unwrap();
        assert_eq!(row("rem:carol").unwrap(), (Some("x".into()), 12, None));
        assert!(old_put("fresh", Some("f"), 0).is_err());
        assert_eq!(put("fresh", Some("f"), 7).unwrap(), 8);

        // `--purge`: the floor goes with the service's state.
        assert!(!store.wait(tables.remove("bot", true)).unwrap(), "no service row, its tables emptied");
        assert_eq!(tables.state("bot", "never").unwrap(), (None, 0));
    }

    #[test]
    fn a_timer_set_again_is_a_new_occurrence() {
        let first = timer_claim("bot", "t1", 1);
        assert_eq!(first, timer_claim("bot", "t1", 1));
        assert_ne!(first, timer_claim("bot", "t1", 2));
        assert_ne!(first, timer_claim("other", "t1", 1));
        assert_eq!(first.len(), 32);
    }

    pub(super) const SERVICES: &str = r#"
app = "yo"
commit = "abcdef1"
services = { ping = "yo/ping", ifttt = "partner/ifttt" }
[process.script]
program = "/usr/bin/python3"
argv = ["-I", "{checkout}/runner.py", "{checkout}/{dir}/{name}.py"]
listen = true
[process.main]
program = "/opt/yo/yo-services"
argv = ["{checkout}/{dir}"]
env = { YO_STATE = "{state}/account" }
"#;

    #[test]
    fn every_service_of_the_pins_file_starts_the_same_way_its_folder_put_in() {
        let dir = std::env::temp_dir().join(format!("oy-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(SERVICES_FILE), SERVICES).unwrap();
        let mut config = ServicesConfig::default();
        config.read_pin_files(&dir).unwrap();
        let ifttt = &config.pins["ifttt"];
        assert_eq!((ifttt.app.as_str(), ifttt.commit.as_str()), ("yo", "abcdef1"));
        assert!(ifttt.args.is_empty(), "a row takes no arguments: its folder is the pins file's");
        assert_eq!(ifttt.processes["script"].argv[2], "{checkout}/partner/ifttt/ifttt.py");
        assert_eq!(ifttt.processes["main"].argv, ["{checkout}/partner/ifttt"]);
        assert_eq!(config.pins["ping"].processes["main"].env["YO_STATE"], "{state}/account");
        // Pinned twice (in the hub's config too): refused.
        let mut twice = ServicesConfig::default();
        twice.pins.insert("ping".into(), config.pins["ping"].clone());
        assert!(twice.read_pin_files(&dir).is_err());
        // A folder outside the checkout, a key of before (a limit of its own): refused.
        for bad in [SERVICES.replace("yo/ping", "../ping"), SERVICES.replace("listen = true", "properties = []")] {
            std::fs::write(dir.join(SERVICES_FILE), bad).unwrap();
            assert!(ServicesConfig::default().read_pin_files(&dir).is_err());
        }
        // No service is called runner: its unit would be the runner's.
        std::fs::write(dir.join(SERVICES_FILE), SERVICES.replace("ping =", "runner =")).unwrap();
        assert!(ServicesConfig::default().read_pin_files(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_service_s_folder_that_links_out_of_the_checkout_is_not_started() {
        let root = std::env::temp_dir().join(format!("oy-folder-{}", std::process::id()));
        let (checkout, elsewhere) = (root.join("checkout"), root.join("elsewhere"));
        std::fs::create_dir_all(checkout.join("yo/ping")).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(checkout.join("COMMIT"), "abcdef1234\n").unwrap();
        let pins = root.join("pins");
        std::fs::create_dir_all(&pins).unwrap();
        std::fs::write(pins.join(SERVICES_FILE), SERVICES.replace("\"/opt/yo/yo-services\"", "\"/bin/true\"")).unwrap();
        let mut config = ServicesConfig::default();
        config.read_pin_files(&pins).unwrap();
        let place = UnitPlace {
            sandbox: Sandbox::User,
            node: "hub-1".into(),
            checkout: checkout.clone(),
            state: root.join("state"),
            runtime: root.join("run"),
            oy: "/bin/true".into(),
            pins,
        };
        assert!(plan_processes("ping", &config.pins["ping"], &[], &place).is_ok());
        std::fs::remove_dir(checkout.join("yo/ping")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, checkout.join("yo/ping")).unwrap();
        let refused = plan_processes("ping", &config.pins["ping"], &[], &place).unwrap_err();
        assert!(refused.contains("not a folder inside the checkout"), "{refused}");
        // A folder named _… is never started, even when it is a real folder of the checkout.
        std::fs::create_dir_all(checkout.join("_template")).unwrap();
        let mut pin = config.pins["ping"].clone();
        pin.folder = Some("_template".into());
        let refused = plan_processes("ping", &pin, &[], &place).unwrap_err();
        assert!(refused.contains("a folder named _… is no service"), "{refused}");
        // Nor a folder that is a link to one.
        std::os::unix::fs::symlink(checkout.join("_template"), checkout.join("alias")).unwrap();
        pin.folder = Some("alias".into());
        let refused = plan_processes("ping", &pin, &[], &place).unwrap_err();
        assert!(refused.contains("a folder named _… is no service"), "{refused}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_done_write_checks_its_sizes_before_it_goes() {
        let big = StateChange { key: "k".into(), value: Some("x".repeat(VALUE_MAX + 1)), version: 0 };
        assert!(matches!(state_writes("bot", &[big]), Err(Refused::Bad(_))));
        let twice = StateChange { key: "k".into(), value: None, version: 0 };
        assert!(matches!(state_writes("bot", &[twice.clone(), twice]), Err(Refused::Bad(_))));
        let timer = TimerChange { id: String::new(), due: Some(1), data: None, generation: None };
        assert!(matches!(timer_writes("bot", "hub-1", &[timer]), Err(Refused::Bad(_))));
    }
}

#[cfg(test)]
mod units {
    use super::*;

    fn place(sandbox: Sandbox) -> UnitPlace {
        UnitPlace {
            sandbox,
            node: "hub-1".into(),
            checkout: "/opt/oy-services".into(),
            state: "/srv/state".into(),
            runtime: "/run/oy/services".into(),
            oy: "/opt/yo/oy".into(),
            pins: "/etc/oy-services".into(),
        }
    }

    #[test]
    fn a_status_a_runner_before_left_is_not_true_any_more() {
        let old = json!({"running": true, "alive": true, "runner": "aaaa"});
        assert!(said_by(&old, Some("aaaa")), "this run's own");
        assert!(!said_by(&old, Some("bbbb")), "a runner that started anew did not say it");
        assert!(said_by(&old, None) && said_by(&old, Some("")), "no run known: taken as it is");
        assert!(said_by(&json!({"alive": true}), Some("bbbb")), "a runner that names no run");
    }

    /// `bot` in the runner's plan (`{dir}/runner.plan`), its status saying a runner `old` runs it; its runner's unit is
    /// none that exists (it no longer runs).
    fn in_a_gone_runner(dir: &Path, plan_at: &Path) -> Instance {
        std::fs::create_dir_all(dir.join("bot")).unwrap();
        let plan = Arc::new(RunnerPlan { path: plan_at.to_owned(), services: Mutex::default() });
        let _ = plan.set("bot", Some(&[]));
        let status = dir.join("bot").join("status.json");
        std::fs::write(&status, json!({"running": true, "alive": true, "runner": "old"}).to_string()).unwrap();
        Instance {
            name: "bot".into(),
            plan,
            sandbox: Sandbox::User,
            status,
            tables: Arc::new(Tables { store: Arc::new(StoreRef::Hub(std::sync::Weak::new())), node: "hub-1".into() }),
            hooks: Mutex::default(),
            hook_waiters: Mutex::default(),
            hook_came: Notify::new(),
            handed_codes: Mutex::default(),
            run: Mutex::new(Run {
                in_runner: true,
                watched: vec!["oy-svc-none-such-runner-for-a-test.service".into()],
                runner_id: Some("old".into()),
                started_with: Some("x".into()),
                ..Default::default()
            }),
            hub: std::sync::Weak::new(),
            turn: Arc::default(),
        }
    }

    #[tokio::test]
    async fn a_stop_that_did_not_finish_is_asked_again() {
        // The plan cannot be written: not stopped, and not taken as what runs (the next turn stops it again).
        let temp = tempfile::tempdir().unwrap();
        let instance = in_a_gone_runner(temp.path(), &temp.path().join("missing").join("runner.plan"));
        assert!(!instance.stop().await);
        let run = instance.lock_run();
        assert!(run.in_runner && run.started_with.is_none());
    }

    #[tokio::test]
    async fn a_service_in_a_runner_that_started_anew_is_stopped_at_once() {
        // The runner's unit is not there (no such unit for this test): its processes went with it. Its status says
        // they run: a stop does not wait for it, and the service is out of the plan.
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let instance = in_a_gone_runner(dir, &dir.join("runner.plan"));
        assert!(std::fs::read_to_string(dir.join("runner.plan")).unwrap().contains("bot"));
        let started = Instant::now();
        assert!(instance.stop().await, "stopped");
        assert!(started.elapsed() < STOP_GRACE, "without waiting for a status of a runner before");
        let run = instance.lock_run();
        assert!(!run.in_runner && run.started_with.is_none() && run.runner_id.is_none());
        assert!(!std::fs::read_to_string(dir.join("runner.plan")).unwrap().contains("bot"));
    }

    /// This node's instance stops in the middle of a web call: the caller may send again (`503`) only what the instance
    /// never got; what it took may have run (`504`).
    #[tokio::test]
    async fn a_web_call_the_stopping_instance_took_is_a_504_one_it_never_got_a_503() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let instance = Arc::new(in_a_gone_runner(dir, &dir.join("runner.plan")));
        let call = |id: &'static str| {
            let instance = instance.clone();
            tokio::spawn(async move { instance.wait_answer(id, json!({"id": id})).await })
        };
        let waits = |n: usize| {
            let instance = instance.clone();
            async move {
                while instance.hook_waiters.lock().unwrap().len() < n || instance.hooks.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        let taken = call("taken");
        waits(1).await;
        let got = get_hook(State(instance.clone()), "/hook".parse().unwrap()).await;
        assert_eq!(got.status(), StatusCode::OK, "the instance has it");
        let waiting = call("waiting");
        waits(2).await;
        assert!(instance.stop().await);
        let status = |answer: Result<HookAnswer, Response>| answer.err().map(|r| r.status());
        assert_eq!(status(waiting.await.unwrap()), Some(StatusCode::SERVICE_UNAVAILABLE), "never got it: try again");
        assert_eq!(status(taken.await.unwrap()), Some(StatusCode::GATEWAY_TIMEOUT), "perhaps done");
        // What was answered 503 the next start of it does not get.
        assert!(instance.hooks.lock().unwrap().is_empty());
        let next = get_hook(State(instance.clone()), "/hook?wait=0".parse().unwrap()).await;
        assert_eq!(next.status(), StatusCode::NO_CONTENT);
    }

    #[test]
    fn a_unit_s_run_is_read_from_systemctl_show() {
        let shown = "InvocationID=0f1e2d3c\nActiveState=active\n";
        assert_eq!(unit_run_from(shown), ("active".into(), "0f1e2d3c".into()));
        assert_eq!(unit_run_from("ActiveState=inactive\nInvocationID=\n"), ("inactive".into(), String::new()));
        assert_eq!(unit_run_from(""), (String::new(), String::new()));
        assert!(unit_runs("deactivating") && !unit_runs("failed") && !unit_runs("inactive") && !unit_runs(""));
    }

    #[test]
    fn a_unit_s_words_are_never_expanded_by_systemd() {
        assert_eq!(word("a$b%c").unwrap(), "a$$b%%c");
        for bad in ["a b", "a\"b", "a'b", "a\\b", ";", ""] {
            assert!(word(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn oy_service_units_writes_the_runner_s_unit() {
        let dir = std::env::temp_dir().join(format!("oy-units-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.to_str().unwrap().to_owned();
        let write = || {
            write_units(&[
                "--mode",
                "system",
                "--node",
                "hub-1",
                "--oy",
                "/opt/yo/oy",
                "--pins",
                "/etc/oy-services",
                "--checkout",
                "/opt/oy-services",
                "--runtime",
                "/run/oy/services",
                "--out",
                &out,
            ])
        };
        assert_eq!(write().unwrap(), "oy-svc-runner.service");
        assert!(write_units(&["--mode", "root", "--out", &out]).is_err());
        // Written again after it was masked: in place of the link, not into /dev/null.
        std::fs::remove_file(dir.join("oy-svc-runner.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("oy-svc-runner.service")).unwrap();
        write().unwrap();
        assert!(!dir.join("oy-svc-runner.service").is_symlink());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_runner_s_unit_is_one_sandbox_for_all_and_names_nothing_of_a_service() {
        let (name, text) = runner_unit(&place(Sandbox::System)).unwrap();
        assert_eq!(name, "oy-svc-runner.service");
        for line in [
            "ExecStart=/opt/yo/oy service-runner --mode system --node hub-1 --pins /etc/oy-services --checkout \
             /opt/oy-services --state /var/lib/oy-svc --runtime /run/oy/services",
            "User=oy-svc",
            "StateDirectory=oy-svc",
            "Delegate=yes",
            "ProtectSystem=strict",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "ReadWritePaths=/run/oy/services",
            "MemoryMax=2G",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} in\n{text}");
        }
        assert!(!text.contains("ProtectControlGroups"), "the runner writes its delegated cgroups");
        assert!(!text.contains("ping") && !text.contains("EnvironmentFile"), "nothing of a service in it");
        let (name, text) = runner_unit(&place(Sandbox::User)).unwrap();
        assert_eq!(name, "oy-svc-hub-1-runner.service");
        assert!(text.contains("\nProtectHome=read-only\n") && text.contains("\nBindPaths=/srv/state\n"));
        assert!(!text.contains("User="));
    }
}
