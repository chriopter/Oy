//! Services on the mesh (spec 4.5): every node runs its own instance of each service the operator pinned, as a
//! linked device of the service's one account; the synced tables say which services run, which instance handles a
//! trigger (a message, a timer, a web call), and what the service remembers. Oy starts and watches the instances
//! itself, and serves each a Unix socket of its own (`OY_SVC_SOCKET`).
use crate::murmur::{statement, Statement, Store};
use crate::{now_ms, Hub};
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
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
/// What clocks may be apart: a claim is taken over only this long after its `until`.
pub const CLOCK_MARGIN_MS: u64 = 2_000;
/// A message older than this is not claimed any more.
pub const MESSAGE_AGE_MS: u64 = 10 * 60_000;
/// Claim rows are deleted this long after their `until`.
pub const CLAIM_KEPT_MS: u64 = 24 * 3_600_000;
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
const HOOKS_OPEN_MAX: usize = 64;
const WAIT_MAX_S: u64 = 60;
/// Restart backoff: from 1 s, doubling, to 5 min; reset after 10 min up.
const BACKOFF_FIRST: Duration = Duration::from_secs(1);
const BACKOFF_MOST: Duration = Duration::from_secs(300);
const UP_RESETS: Duration = Duration::from_secs(600);
const STOP_GRACE: Duration = Duration::from_secs(10);

/// `[services.NAME]` (in the hub's config or a `NAME.oy-service.toml` beside it): what this node's operator lets
/// run. The synced table names services and their arguments, never a program.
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
    /// `KEY=VALUE` lines for the instance's environment, this node's own: they override the mesh's secrets.
    #[serde(default)]
    pub env_file: Option<PathBuf>,
    /// Units of its own (one per process, user `oy-svc-NAME`) instead of a place in the shared runner: for a service
    /// that is not our own code. Unused today.
    #[serde(default)]
    pub isolate: bool,
}

/// One process of a service (`[services.NAME.process.PROC]`), each a transient systemd unit of its own. `main` is the
/// instance: it gets the service socket, the state and the secrets; the others only what they are given here.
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
    /// Started by its socket `{runtime}/PROC.sock` (fd 3, `LISTEN_FDS=1`), only `main` may connect.
    #[serde(default)]
    pub listen: bool,
    #[serde(default)]
    pub network: Network,
    /// More systemd properties for its unit (`Key=Value`), the operator's: on top of Oy's own sandbox.
    #[serde(default)]
    pub properties: Vec<String>,
}

/// What a process may reach.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// This machine only (its hub); with `service_sandbox = "system"` enforced by address.
    #[default]
    Localhost,
    /// Anywhere (a service that calls out).
    Any,
    /// Nothing: a network of its own.
    None,
}

/// How Oy starts the processes of a service (`service_sandbox`).
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Sandbox {
    /// Units of the system manager that oy-deploy writes from the pins (`oy service-units`), each process as user
    /// `oy-svc-NAME` (main) or a dynamic user, with the full sandbox. Oy may only start and stop those units.
    #[default]
    System,
    /// Units of Oy's user's own manager, which Oy writes itself: what an unprivileged sandbox has (no users, no address
    /// filter).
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
    /// The pins of the configuration file itself, and the directory of the `NAME.oy-service.toml` files: read again
    /// while it runs, so a pin that comes, changes or goes takes effect without a restart.
    pub config_pins: BTreeMap<String, Pin>,
    pub pin_dir: Option<PathBuf>,
    pub sandbox: Sandbox,
    /// Where the services' sockets and environment files are (`service_runtime`, default `run` in `service_state`).
    pub runtime: Option<PathBuf>,
    /// Where their unit files are (`service_units`): default the system's, or this user's runtime ones.
    pub units: Option<PathBuf>,
}

/// A `NAME.oy-service.toml`: one `[services.NAME]`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinFile {
    services: BTreeMap<String, Pin>,
}

impl ServicesConfig {
    /// The pins of every `*.oy-service.toml` in `dir`, added to `pins`; a name pinned twice is an error.
    pub fn read_pin_files(&mut self, dir: &Path) -> Result<(), String> {
        // A config named without a directory (`--config oy.toml`) is in the working directory.
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        let Ok(entries) = std::fs::read_dir(dir) else { return self.check() };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".oy-service.toml")))
            .collect();
        files.sort();
        for path in files {
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let file: PinFile = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            for (name, pin) in file.services {
                if self.pins.insert(name.clone(), pin).is_some() {
                    return Err(format!("{}: service {name} is pinned twice", path.display()));
                }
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
                    let properties = p.properties.iter().all(|line| {
                        line.split_once('=')
                            .is_some_and(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric()))
                            && !line.contains(['\n', '\0'])
                    });
                    // `oy` is Oy's socket's name (`oy.sock`) beside the processes'.
                    if !named || !program || !properties || (proc == "main" && p.listen) || proc == "oy" {
                        return Err(format!(
                            "[services.{name}.process.{proc}]: a name of a–z 0–9 -, a program, Key=Value properties; main never listens"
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
    const NAMES: [&str; 13] = [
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

/// The node and the time (ms) an inbox id was given at (`db::inbox`: the time in its upper bits, the node's tag in
/// its lowest ten): a message's origin (spec 4.5).
pub fn inbox_origin(id: u64) -> (String, u64) {
    const EPOCH_50US: u64 = 1_767_225_600 * 20_000;
    let tag = id & 1023;
    let tick = (id >> 10) >> 4;
    (format!("hub-{tag}"), (tick + EPOCH_50US) / 20)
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

/// A row of `service`: name, app, args, enabled.
pub type ServiceRow = (String, String, Vec<String>, bool);
/// A timer: due, the node that set it, its generation, its data.
type TimerRow = (u64, String, i64, Option<String>);

/// The synced tables of the services, as one node sees and writes them.
pub struct Tables {
    store: Arc<StoreRef>,
    node: String,
}

/// The store, behind the hub (which owns it).
pub struct StoreRef(Weak<Hub>);

impl StoreRef {
    fn with<T>(&self, f: impl FnOnce(&Store) -> T) -> Option<T> {
        let hub = self.0.upgrade()?;
        hub.db.murm.as_ref().map(f)
    }
}

impl Tables {
    pub fn new(hub: &Arc<Hub>) -> Option<Self> {
        let node = hub.db.murm.as_ref()?.node_id().to_owned();
        Some(Self { store: Arc::new(StoreRef(Arc::downgrade(hub))), node })
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    fn read<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let conn = self.store.with(|s| s.read()).ok_or(rusqlite::Error::InvalidQuery)??;
        f(&conn)
    }

    async fn batch(&self, statements: Vec<Statement>) -> rusqlite::Result<Vec<murmur::WriteResult>> {
        let hub = self.store.0.upgrade().ok_or(rusqlite::Error::InvalidQuery)?;
        let store = hub.db.murm.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
        store.batch(statements).await
    }

    async fn fresh(&self) -> rusqlite::Result<()> {
        let hub = self.store.0.upgrade().ok_or(rusqlite::Error::InvalidQuery)?;
        let store = hub.db.murm.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
        store.fresh().await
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
            for table in ["service_claim", "service_state", "service_timer", "service_secret", "service_instance"] {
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
        let sql = "INSERT INTO service_instance(service, node, seen_at) VALUES(?1, ?2, ?3)
                   ON CONFLICT(service, node) DO UPDATE SET seen_at=excluded.seen_at";
        {
            let stmt = statement(sql, params![service, self.node, now_ms() as i64])?;
            self.batch(vec![stmt]).await
        }
        .map(drop)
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
            return Ok(Some(inbox_origin(inbox)));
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
                        let others_from = at + FALLBACK_MS;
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
                // ran), lost, a version moved, a limit. (a write of unknown outcome that ran), lost, a version moved, a limit.
                match self.claim_row(service, id).map_err(|e| Refused::Later(e.to_string()))? {
                    Some(c) if c.done && c.node == self.node && c.round == round => return Ok(()),
                    Some(c) if c.node != self.node || c.round != round || c.done => return Err(Refused::Lost),
                    None => return Err(Refused::Lost),
                    Some(_) => {}
                }
                if later(&error) {
                    return Err(Refused::Later(error.to_string()));
                }
                for change in state {
                    let (value, version) =
                        self.state(service, &change.key).map_err(|e| Refused::Later(e.to_string()))?;
                    if version != change.version {
                        return Err(Refused::Moved { key: change.key.clone(), value, version });
                    }
                }
                for change in timers {
                    if let Some(generation) = change.generation {
                        let row = self.timer_row(service, &change.id).map_err(|e| Refused::Later(e.to_string()))?;
                        if row.is_none_or(|(_, _, g, _)| g != generation) {
                            return Err(Refused::TimerGone(change.id.clone()));
                        }
                    }
                }
                Err(Refused::Full)
            }
        }
    }

    // -- state --

    /// A state row: its value (none: absent) and version (0: never written).
    pub fn state(&self, service: &str, key: &str) -> rusqlite::Result<(Option<String>, i64)> {
        self.read(|c| {
            c.query_row(
                "SELECT value, version FROM service_state WHERE service=?1 AND key=?2",
                params![service, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map(|row| row.unwrap_or((None, 0)))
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

    /// Claims past `CLAIM_KEPT_MS` go.
    pub async fn sweep(&self, now: u64) -> rusqlite::Result<u64> {
        let sql = "DELETE FROM service_claim WHERE until<?1";
        Ok({
            let stmt = statement(sql, params![now.saturating_sub(CLAIM_KEPT_MS) as i64])?;
            self.batch(vec![stmt]).await
        }?[0]
            .changes)
    }
}

/// A statement that fails the whole write unless its query is true (`service_guard`'s check).
fn guard(query: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Statement, Refused> {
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
        out.push(guard(
            "SELECT coalesce((SELECT version FROM service_state WHERE service=?1 AND key=?2), 0)=?3",
            params![service, change.key, change.version],
        )?);
        // A removed key keeps its row (value NULL) and its version: an old version never holds again.
        out.push(
            statement(
                "INSERT INTO service_state(service, key, value, version) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(service, key) DO UPDATE SET value=excluded.value, version=excluded.version",
                params![service, change.key, change.value, change.version + 1],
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

/// An argument of a process: its placeholders put in (`{checkout}`, `{state}`, `{runtime}` now, `{1}`…`{9}` as
/// `${OY_ARG_N}`, from its environment file at each start).
fn unit_arg(arg: &str, place: &UnitPlace, name: &str) -> Result<String, String> {
    let text = arg
        .replace("{checkout}", &place.checkout.to_string_lossy())
        .replace("{state}", &place.state_dir(name).to_string_lossy())
        .replace("{runtime}", &place.runtime_dir(name).to_string_lossy());
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find('{') {
        let n = rest[at + 1..].chars().next().filter(|c| ('1'..='9').contains(c));
        match (n, rest.get(at + 2..at + 3)) {
            (Some(n), Some("}")) => {
                if at > 0 {
                    out.push_str(&word(&rest[..at])?);
                }
                out.push_str(&format!("${{OY_ARG_{n}}}"));
                rest = &rest[at + 3..];
            }
            _ => {
                out.push_str(&word(&rest[..=at])?);
                rest = &rest[at + 1..];
            }
        }
    }
    if !rest.is_empty() {
        out.push_str(&word(rest)?);
    }
    Ok(out)
}

/// An environment value of a unit: placeholders put in, quoted (`\` and `"` escaped, `%` doubled).
fn unit_env(value: &str, place: &UnitPlace, name: &str) -> Result<String, String> {
    if value.contains(['\n', '\r', '\0']) || (1..=9).any(|n| value.contains(&format!("{{{n}}}"))) {
        return Err(format!("{value:?}: an environment value is one line, without the row's arguments"));
    }
    let text = value
        .replace("{checkout}", &place.checkout.to_string_lossy())
        .replace("{state}", &place.state_dir(name).to_string_lossy())
        .replace("{runtime}", &place.runtime_dir(name).to_string_lossy());
    Ok(text.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%"))
}

/// The unit files of a service as its pin says (name, text): a service unit per process, a socket unit for one that
/// listens. oy-deploy writes them, root's, for the system (`oy service-units`); Oy writes them for this user's own
/// systemd, and with the system's only checks that they are these. What changes from start to start (the row's
/// arguments, the secrets) comes from each process's environment file, `{runtime}/PROC.env`.
pub fn unit_files(name: &str, pin: &Pin, place: &UnitPlace) -> Result<Vec<(String, String)>, String> {
    let system = place.sandbox == Sandbox::System;
    let processes: Vec<(String, Process)> = match pin.processes.is_empty() {
        true => vec![("main".into(), Process { program: pin.program.clone(), ..Process::default() })],
        false => pin.processes.iter().map(|(n, p)| (n.clone(), p.clone())).collect(),
    };
    for args in &pin.args {
        for arg in args {
            word(arg)?;
        }
    }
    let header =
        format!("# Written from the pin of the Oy service {name} (Oy spec 4.5); written again with it, not edited.");
    let (state, runtime) = (place.state_dir(name), place.runtime_dir(name));
    let mut out = Vec::new();
    for (proc, p) in &processes {
        let main = proc == "main";
        let unit = place.unit(name, proc);
        let program = match p.program.starts_with('/') {
            true => PathBuf::from(&p.program),
            false => place.checkout.join(&p.program),
        };
        let mut exec = vec![unit_path(&program)?];
        match pin.processes.is_empty() {
            // One program: the row's arguments, as many as it has (each one word).
            true => exec.push("$OY_ARGS".into()),
            false => {
                for arg in &p.argv {
                    exec.push(unit_arg(arg, place, name)?);
                }
            }
        }
        let mut lines = vec![
            header.clone(),
            "[Unit]".into(),
            format!("Description=Oy service {name} ({proc})"),
            String::new(),
            "[Service]".into(),
            format!("ExecStart={}", exec.join(" ")),
            format!("EnvironmentFile=-{}", unit_path(&runtime.join(format!("{proc}.env")))?),
        ];
        for (key, value) in &p.env {
            if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!("{key}: an environment variable of A–Z 0–9 _"));
            }
            lines.push(format!("Environment=\"{key}={}\"", unit_env(value, place, name)?));
        }
        lines.extend(SANDBOX.map(str::to_owned));
        if system {
            lines.extend(["ProtectProc=invisible", "ProcSubset=pid", "CapabilityBoundingSet="].map(str::to_owned));
            match main {
                true => lines.extend([
                    format!("User=oy-svc-{name}"),
                    format!("StateDirectory=oy-svc/{name}"),
                    "StateDirectoryMode=0700".into(),
                ]),
                false => lines.push("DynamicUser=yes".into()),
            }
        } else if main {
            lines.push(format!("BindPaths={}", unit_path(&state)?));
        }
        match main {
            true => {
                lines.push(format!("WorkingDirectory={}", unit_path(&state)?));
                lines.push(format!("BindPaths={}", unit_path(&runtime)?));
            }
            false => lines.push("WorkingDirectory=/".into()),
        }
        // The checkout and the program, wherever they are (a tmpfs over the homes, a /tmp of its own).
        lines.push(format!("BindReadOnlyPaths={}", unit_path(&place.checkout)?));
        if p.program.starts_with('/') && !p.program.starts_with("/usr/") {
            lines.push(format!("BindReadOnlyPaths={}", unit_path(&program)?));
        }
        match p.network {
            Network::Localhost => {
                lines.push("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".into());
                if system {
                    lines.extend(["IPAddressDeny=any", "IPAddressAllow=localhost"].map(str::to_owned));
                }
            }
            Network::Any => lines.push("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".into()),
            Network::None => lines.extend(["PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX"].map(str::to_owned)),
        }
        // The operator's own, on top.
        for property in &p.properties {
            if property.contains(['\n', '\r', '\0']) || !property.contains('=') {
                return Err(format!("{property:?}: a property is one Key=Value line"));
            }
            lines.push(property.clone());
        }
        out.push((format!("{unit}.service"), lines.join("\n") + "\n"));
        if p.listen {
            let mut socket = vec![
                header.clone(),
                "[Unit]".into(),
                format!("Description=Oy service {name} ({proc}), its socket"),
                String::new(),
                "[Socket]".into(),
                format!("ListenStream={}", unit_path(&runtime.join(format!("{proc}.sock")))?),
                "SocketMode=0600".into(),
            ];
            if system {
                socket.push(format!("SocketUser=oy-svc-{name}"));
            }
            socket.push(format!("Service={unit}.service"));
            out.push((format!("{unit}.socket"), socket.join("\n") + "\n"));
        }
    }
    Ok(out)
}

/// The runner's unit (spec 4.5): one sandboxed process, `oy service-runner`, that runs every service of the node but
/// an isolated one. Nothing in it is a service's: what runs it reads from the pins and Oy's plan. With the system's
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
            "TasksMax=128" => lines.push("TasksMax=1024".into()),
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
    let state = place.state_dir(name);
    let runtime = place.runtime_dir(name);
    // A program: absolute (the node's own), or in the checkout, links resolved, never leaving it.
    let resolve = |program: &str| -> Result<PathBuf, String> {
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
/// --out DIR PIN_FILE …`: the runner's unit and an isolated pin's units into DIR (`0644`), their names printed, one a
/// line. oy-deploy runs it as root on a node.
pub fn write_units(args: &[&str]) -> Result<String, String> {
    const USAGE: &str = "usage: oy service-units --mode system|user --node NODE --oy BIN --pins DIR --checkout DIR \
         --runtime DIR [--state DIR] --out DIR [PIN_FILE ...]";
    let mut place = UnitPlace {
        sandbox: Sandbox::System,
        node: String::new(),
        checkout: PathBuf::new(),
        state: PathBuf::new(),
        runtime: PathBuf::new(),
        oy: PathBuf::new(),
        pins: PathBuf::new(),
    };
    let (mut out, mut files) = (None, Vec::new());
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
            (file, tail) if !file.starts_with("--") => {
                files.push(PathBuf::from(file));
                rest = tail;
            }
            _ => return Err(USAGE.into()),
        }
    }
    let out = out.ok_or(USAGE)?;
    if [&place.checkout, &place.runtime, &place.oy, &place.pins].iter().any(|p| p.as_os_str().is_empty())
        || place.node.is_empty()
    {
        return Err(USAGE.into());
    }
    // The runner's, always; an isolated pin's own.
    let mut units = vec![runner_unit(&place)?];
    for file in files {
        let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let pins: PinFile = toml::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
        let config = ServicesConfig { pins: pins.services, ..Default::default() };
        config.check()?;
        for (name, pin) in config.pins.iter().filter(|(_, pin)| pin.isolate) {
            units.extend(unit_files(name, pin, &place)?);
        }
    }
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
#[derive(Debug, Deserialize)]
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
    sandbox: Sandbox,
    plan: Arc<RunnerPlan>,
    /// What the runner says of it (`status.json`).
    status: PathBuf,
    tables: Arc<Tables>,
    hooks: Mutex<VecDeque<HookCall>>,
    hook_waiters: Mutex<HashMap<String, oneshot::Sender<HookAnswer>>>,
    hook_came: Notify,
    /// Link codes handed to this instance already (each once).
    handed_codes: Mutex<HashSet<String>>,
    run: Mutex<Run>,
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
    /// Its units (with a sandbox), and the main one's.
    units: Vec<String>,
    main_unit: Option<String>,
    /// The units that must be active while it runs.
    watched: Vec<String>,
    /// In the runner's plan.
    in_runner: bool,
}

impl Run {
    /// Running, or units of it that did not stop yet.
    fn running(&self) -> bool {
        self.child.is_some() || self.main_unit.is_some() || !self.units.is_empty() || self.in_runner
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

/// A unit's `ActiveState` (empty: not there).
async fn unit_state(sandbox: Sandbox, unit: &str) -> String {
    systemctl(sandbox, &["show", "-p", "ActiveState", "--value", unit]).await.unwrap_or_default()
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
    /// The pin and the row's arguments, for the unit files and their environment.
    pin: Pin,
    args: Vec<String>,
    /// The main process's secrets and its node's `env_file`.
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
}

impl Services {
    pub fn new(hub: &Arc<Hub>, config: ServicesConfig) -> Option<Arc<Self>> {
        let tables = Arc::new(Tables::new(hub)?);
        let pins = Mutex::new(config.pins.clone());
        let runtime = config.runtime.clone().unwrap_or_else(|| config.state.clone().unwrap_or_default().join("run"));
        let plan = Arc::new(RunnerPlan { path: runtime.join("runner.plan"), services: Mutex::default() });
        Some(Arc::new(Self { config, pins, tables, instances: Mutex::default(), hooks_open: Default::default(), plan }))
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
                    sandbox: self.config.sandbox,
                    plan: self.plan.clone(),
                    status: self.runtime_dir(name).join("status.json"),
                    tables: self.tables.clone(),
                    hooks: Mutex::default(),
                    hook_waiters: Mutex::default(),
                    hook_came: Notify::new(),
                    handed_codes: Mutex::default(),
                    run: Mutex::default(),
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
    fn reload_pins(&self, said: &mut Option<String>) {
        let Some(dir) = &self.config.pin_dir else { return };
        let mut fresh = ServicesConfig { pins: self.config.config_pins.clone(), ..Default::default() };
        match fresh.read_pin_files(dir) {
            Ok(()) => {
                *said = None;
                *self.pins.lock().unwrap_or_else(PoisonError::into_inner) = fresh.pins;
            }
            Err(error) if said.as_ref() != Some(&error) => {
                eprintln!("oy: services: the pins stay as they were: {error}");
                *said = Some(error);
            }
            Err(_) => {}
        }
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
        let mut env = self.tables.secrets(name).map_err(|e| format!("its secrets: {e}"))?;
        if let Some(file) = &pin.env_file {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                if let Some((key, value)) = line.split_once('=') {
                    env.insert(key.trim().to_owned(), value.trim().to_owned());
                }
            }
        }
        // What it is started with: a change restarts it. The secrets are in it only as a digest.
        use sha2::{Digest, Sha256};
        let secrets = Sha256::digest(serde_json::to_vec(&env).unwrap_or_default());
        let with = format!("{plan:?} {} {} {}", commit, pin.isolate, crate::blobs::hex(&secrets));
        Ok(Wanted { with, env, plan, pin, args: args.to_vec() })
    }

    /// Where this node's services live, for their unit files.
    fn place(&self) -> UnitPlace {
        UnitPlace {
            sandbox: self.config.sandbox,
            node: self.tables.node().to_owned(),
            checkout: self.config.checkout.clone().unwrap_or_default(),
            state: self.config.state.clone().unwrap_or_default(),
            runtime: self.runtime_root(),
            oy: std::env::current_exe().and_then(|p| p.canonicalize()).unwrap_or_default(),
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

    /// The uid that may use a service's socket: its main's (`oy-svc-NAME`), or Oy's own without system units.
    fn peer_uid(&self, name: &str) -> Result<u32, String> {
        match self.config.sandbox {
            // SAFETY: getuid cannot fail.
            Sandbox::User | Sandbox::None => Ok(unsafe { libc::getuid() }),
            Sandbox::System => {
                let pinned = self.pins.lock().unwrap_or_else(PoisonError::into_inner).get(name).map(|p| p.isolate);
                let user = match pinned {
                    Some(true) => format!("oy-svc-{name}"),
                    _ => "oy-svc".into(),
                };
                uid_of(&user).ok_or_else(|| format!("no user {user}"))
            }
        }
    }

    /// Runs until the hub stops: starts, restarts and stops the instances as the table and the pins say, and notes
    /// the running ones (`seen_at`).
    pub async fn supervise(self: Arc<Self>, mut closing: tokio::sync::watch::Receiver<bool>) {
        let mut beat = Instant::now() - HEARTBEAT;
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
            self.reload_pins(&mut said);
            match self.tables.services() {
                Ok(rows) => {
                    let mut listed = HashSet::new();
                    for (name, app, args, enabled) in rows {
                        listed.insert(name.clone());
                        let instance = self.instance(&name);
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
                let names: Vec<String> = {
                    let instances = self.instances.lock().unwrap_or_else(PoisonError::into_inner);
                    instances
                        .values()
                        .filter(|i| {
                            let in_runner = i.lock_run().in_runner;
                            i.lock_run().running() && (!in_runner || i.runner_running())
                        })
                        .map(|i| i.name.clone())
                        .collect()
                };
                for name in names {
                    if let Err(error) = self.tables.seen(&name).await {
                        eprintln!("oy: service {name}: noting it runs: {error}");
                    }
                }
            }
            if swept.elapsed() >= Duration::from_secs(3600) {
                swept = Instant::now();
                if let Err(error) = self.tables.sweep(now_ms()).await {
                    eprintln!("oy: services: sweeping old claims: {error}");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(SUPERVISE) => {}
                _ = closing.changed() => {}
            }
        }
        let all: Vec<Arc<Instance>> =
            self.instances.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect();
        for instance in all {
            instance.stop().await;
        }
    }

    /// Brings one instance to what is wanted: started (with backoff after a failure), restarted on a change, stopped.
    async fn steer(self: Arc<Self>, instance: &Arc<Instance>, wanted: Result<Wanted, String>) {
        // A child, or a main unit, that ended: what it started goes with it; started again after its backoff.
        let child_ended = {
            let mut run = instance.lock_run();
            match run.child.as_mut().map(|c| c.try_wait()) {
                Some(Ok(Some(status))) => Some(status.to_string()),
                _ => None,
            }
        };
        // One lock, taken and given back here (a second one in the same statement would wait for itself).
        let watched = {
            let run = instance.lock_run();
            if run.main_unit.is_some() || run.in_runner {
                run.watched.clone()
            } else {
                Vec::new()
            }
        };
        let mut unit_ended = None;
        for unit in watched {
            let state = unit_state(self.config.sandbox, &unit).await;
            if !matches!(state.as_str(), "active" | "activating" | "deactivating" | "reloading") {
                unit_ended = Some(format!("its unit {unit} is {}", if state.is_empty() { "gone" } else { &state }));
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
                if instance.lock_run().running() {
                    eprintln!("oy: service {}: restarting (its row, pin or secrets changed)", instance.name);
                    // Never a second set of processes beside one that did not stop: again at the next turn.
                    if !instance.stop().await {
                        return;
                    }
                }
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
        let isolate = wanted.pin.isolate;
        let runner = sandbox != Sandbox::None && !isolate;
        let state = self.instance_state(name);
        let runtime = self.runtime_dir(name);
        let mode = |path: &Path, mode| {
            std::fs::create_dir_all(path)
                .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)))
                .map_err(|e| format!("{}: {e}", path.display()))
        };
        // The runner (another user with the system's manager) shares these with Oy through its group; an isolated
        // service's units reach Oy's socket through them (the socket checks who connects).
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
        match sandbox {
            // What an instance of before left running (an Oy that was killed): ended first.
            Sandbox::None => end_left_over(&state),
            // Its units as an Oy of before left them (it was killed): stopped first. (The runner's plan was emptied
            // when this Oy started.)
            _ if isolate => {
                let place = self.place();
                let mut units = Vec::new();
                for (file, _) in unit_files(name, &wanted.pin, &place)? {
                    units.push(file);
                }
                let mut args = vec!["stop"];
                args.extend(units.iter().map(String::as_str));
                let _ = systemctl(sandbox, &args).await;
            }
            _ => {}
        }
        let socket = runtime.join("oy.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
        let open = if system { 0o666 } else { 0o600 };
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(open)).map_err(|e| e.to_string())?;
        let checked = Checked { inner: listener, uid: self.peer_uid(name)? };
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
        let place = self.place();
        if runner {
            // In the runner's plan, the runner's unit there and running: it starts the service's processes.
            let unit = self.runner_unit_ready(&place).await?;
            instance.plan.set(name, Some(&wanted.args))?;
            let _ = std::fs::remove_file(&instance.status);
            {
                let mut run = instance.lock_run();
                run.in_runner = true;
                run.watched = vec![unit.clone()];
            }
            systemctl(sandbox, &["start", &unit]).await.map_err(|e| format!("starting {unit}: {e}"))?;
            eprintln!("oy: service {name}: in the runner ({unit})");
            let mut run = instance.lock_run();
            run.started_with = Some(wanted.with);
            run.started_at = Some(Instant::now());
            run.next_start = None;
            run.why = None;
            return Ok(());
        }
        // An isolated service: its own units, written here (this user's own), or checked against what oy-deploy wrote
        // (the system's): Oy creates none of the system's and sets nothing of them, it only starts and stops them.
        let files = unit_files(name, &wanted.pin, &place)?;
        self.units_ready(&files).await?;
        let mut plan = wanted.plan;
        plan.sort_by_key(|p| (p.name == "main", !p.process.listen));
        let mut starting = Vec::new();
        {
            let mut run = instance.lock_run();
            for p in &plan {
                let unit = place.unit(name, &p.name);
                run.units.push(format!("{unit}.service"));
                // Watched: main and every helper (one started by its socket: the socket).
                let first = match p.process.listen {
                    true => {
                        run.units.push(format!("{unit}.socket"));
                        format!("{unit}.socket")
                    }
                    false => format!("{unit}.service"),
                };
                run.watched.push(first.clone());
                starting.push(first);
            }
        }
        for unit in &starting {
            systemctl(sandbox, &["start", unit]).await.map_err(|e| format!("starting {unit}: {e}"))?;
        }
        eprintln!("oy: service {name}: started ({} units)", plan.len());
        let mut run = instance.lock_run();
        run.main_unit = Some(format!("{}.service", place.unit(name, "main")));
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
                        true if run.in_runner => json!({"running": true, "runner": run.watched,
                                       "status": i.runner_status(), "failures": run.failures}),
                        true => json!({"running": true, "pid": run.child.as_ref().and_then(|c| c.id()),
                                       "units": run.units, "failures": run.failures}),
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

    /// `/v1/svc/NAME/hook/…` on the hub: handed to this node's instance, its answer once its claim is done.
    pub async fn hook(&self, name: &str, method: &Method, uri: &Uri, headers: &HeaderMap, body: Bytes) -> Response {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(instance) = self.running(name) else {
            return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        };
        if self.hooks_open.fetch_add(1, Relaxed) >= HOOKS_OPEN_MAX {
            self.hooks_open.fetch_sub(1, Relaxed);
            return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        }
        let answer = instance.web_call(method, uri, headers, body).await;
        self.hooks_open.fetch_sub(1, Relaxed);
        answer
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

    /// What the runner says of this service (`status.json`), if it said anything.
    fn runner_status(&self) -> Option<Value> {
        serde_json::from_str(&std::fs::read_to_string(&self.status).ok()?).ok()
    }

    /// Whether the runner runs its processes now, all of them.
    fn runner_running(&self) -> bool {
        self.runner_status().is_some_and(|s| s["running"] == true)
    }

    /// Whether any process of it is still alive in the runner (stopping waits for none).
    fn runner_alive(&self) -> bool {
        self.runner_status().is_some_and(|s| s["alive"] == true)
    }

    /// Stops the child: `SIGTERM`, then `SIGKILL` after `STOP_GRACE`; its socket closes.
    /// Whether it stopped (a unit that did not is kept, and stopped again by the next call).
    async fn stop(&self) -> bool {
        let in_runner = std::mem::take(&mut self.lock_run().in_runner);
        if in_runner {
            // Out of the plan; the runner stops its processes (SIGTERM, SIGKILL after its grace) and says so.
            if let Err(error) = self.plan.set(&self.name, None) {
                eprintln!("oy: service {}: out of the runner's plan: {error}", self.name);
                self.lock_run().in_runner = true;
                return false;
            }
            // Until the runner says it stopped them (it stops a service's processes at once, SIGKILL after its
            // grace); not said in time: kept, the next stop asks again.
            let until = Instant::now() + STOP_GRACE + Duration::from_secs(5);
            while self.runner_alive() && Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if self.runner_alive() {
                eprintln!("oy: service {}: the runner did not stop it in time", self.name);
                self.lock_run().in_runner = true;
                return false;
            }
        }
        let (child, socket, group, units) = {
            let mut run = self.lock_run();
            run.started_with = None;
            run.main_unit = None;
            run.watched.clear();
            (run.child.take(), run.socket.take(), run.group.take(), std::mem::take(&mut run.units))
        };
        if !units.is_empty() {
            let sandbox = self.sandbox;
            let mut args = vec!["stop"];
            args.extend(units.iter().map(String::as_str));
            if let Err(error) = systemctl(sandbox, &args).await {
                // Kept, so the next stop tries again (a running instance is never forgotten).
                eprintln!("oy: service {}: stopping its units: {error}", self.name);
                let mut run = self.lock_run();
                run.units = units.clone();
                run.why = Some(format!("its units did not stop: {error}"));
                return false;
            }
            if sandbox == Sandbox::User {
                let mut reset = vec!["reset-failed"];
                reset.extend(units.iter().map(String::as_str));
                let _ = systemctl(sandbox, &reset).await;
            }
        }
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
        // Web calls waiting for it: the caller tries again.
        self.hooks.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.hook_waiters.lock().unwrap_or_else(PoisonError::into_inner).clear();
        true
    }

    async fn web_call(&self, method: &Method, uri: &Uri, headers: &HeaderMap, body: Bytes) -> Response {
        let mut id = [0u8; 16];
        if getrandom::fill(&mut id).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let id = crate::blobs::hex(&id);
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
            return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response();
        }
        let path = uri.path().splitn(6, '/').nth(5).unwrap_or("").to_owned();
        let kept: BTreeMap<String, String> = headers
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "cookie" | "authorization-proxy" | "cf-connecting-ip"))
            .filter_map(|(name, value)| Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned())))
            .collect();
        let text = std::str::from_utf8(&body).ok().map(str::to_owned);
        let request = json!({
            "id": id, "round": 1, "method": method.as_str(), "path": path, "query": uri.query(),
            "headers": kept, "body": text, "body_b64": oyip::b64(&body),
        });
        let (tx, rx) = oneshot::channel();
        self.hook_waiters.lock().unwrap_or_else(PoisonError::into_inner).insert(id.clone(), tx);
        self.hooks.lock().unwrap_or_else(PoisonError::into_inner).push_back(HookCall { id: id.clone(), request });
        self.hook_came.notify_waiters();
        let answer = tokio::time::timeout(HOOK_WAIT, rx).await;
        self.hook_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        self.hooks.lock().unwrap_or_else(PoisonError::into_inner).retain(|h| h.id != id);
        match answer {
            Ok(Ok(answer)) => {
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
            Ok(Err(_)) => (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], "").into_response(),
            Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
        }
    }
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
    round: i64,
    #[serde(default)]
    state: Vec<StateChange>,
    #[serde(default)]
    timers: Vec<TimerChange>,
}

async fn post_done(State(i): Inst, Json(body): Json<DoneBody>) -> Response {
    if !claim_id_ok(&body.id) {
        return bad("id: 32 hex digits");
    }
    match i.tables.done(&i.name, &body.id, body.round, &body.state, &body.timers).await {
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
    match waiter.map(|tx| tx.send(answer)) {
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

/// The hub's route for web calls to a service (`/v1/svc/{name}/hook/{*rest}`).
pub(crate) async fn hook_route(
    State(hub): State<Arc<Hub>>,
    UrlPath((name, _rest)): UrlPath<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match hub.services.get() {
        Some(services) if name_ok(&name) => services.hook(&name, &method, &uri, &headers, body).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inbox_id_names_its_node_and_time() {
        // As `db::inbox` makes them: 50 µs ticks since 2026-01-01 above 4 bits of sequence, the node's tag below.
        const EPOCH_50US: u64 = 1_767_225_600 * 20_000;
        let ms = 1_800_000_000_123u64;
        let id = ((ms * 20 - EPOCH_50US) << 4 | 3) << 10 | 7;
        assert_eq!(inbox_origin(id), ("hub-7".to_owned(), ms));
    }

    #[test]
    fn names_programs_and_secrets_are_checked() {
        assert!(name_ok("ping") && name_ok("yo-gpt2") && !name_ok("p") && !name_ok("Ping") && !name_ok("2go"));
        assert!(program_ok("yo/ping/run") && !program_ok("/bin/sh") && !program_ok("../x") && !program_ok("a/../b"));
        assert!(secret_name_ok("OPENAI_API_KEY") && !secret_name_ok("OY_SVC_NAME") && !secret_name_ok("lower"));
        assert!(claim_id_ok(&"0a".repeat(16)) && !claim_id_ok(&"0A".repeat(16)) && !claim_id_ok("00"));
    }

    #[test]
    fn a_timer_set_again_is_a_new_occurrence() {
        let first = timer_claim("bot", "t1", 1);
        assert_eq!(first, timer_claim("bot", "t1", 1));
        assert_ne!(first, timer_claim("bot", "t1", 2));
        assert_ne!(first, timer_claim("other", "t1", 1));
        assert_eq!(first.len(), 32);
    }

    #[test]
    fn pins_come_from_files_beside_the_config_and_are_checked() {
        let dir = std::env::temp_dir().join(format!("oy-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pin =
            "[services.ping]\napp = \"yo\"\nprogram = \"yo/ping/run\"\nargs = [[\"--fast\"]]\ncommit = \"abcdef1\"\n";
        std::fs::write(dir.join("ping.oy-service.toml"), pin).unwrap();
        let mut config = ServicesConfig::default();
        config.read_pin_files(&dir).unwrap();
        assert_eq!(config.pins["ping"].args, vec![vec!["--fast".to_owned()]]);
        // Pinned twice: refused.
        std::fs::write(dir.join("again.oy-service.toml"), pin).unwrap();
        assert!(ServicesConfig::default().read_pin_files(&dir).is_err());
        std::fs::remove_file(dir.join("again.oy-service.toml")).unwrap();
        // A program outside the checkout: refused.
        std::fs::write(dir.join("ping.oy-service.toml"), pin.replace("yo/ping/run", "../../bin/sh")).unwrap();
        assert!(ServicesConfig::default().read_pin_files(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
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

    fn pin() -> Pin {
        let text = r#"
[services.ping]
app = "yo"
commit = "abcdef1"
args = [["yo/ping", "ping"]]
[services.ping.process.script]
program = "/usr/bin/python3"
argv = ["-I", "{checkout}/runner.py", "{checkout}/{1}/{2}.py"]
listen = true
network = "none"
properties = ["MemoryMax=128M", "PrivateIPC=yes"]
[services.ping.process.main]
program = "/opt/yo/yo-services"
argv = ["{checkout}/{1}"]
env = { YO_STATE = "{state}/account", SCRIPT_SOCKET = "{runtime}/script.sock" }
"#;
        toml::from_str::<PinFile>(text).unwrap().services.remove("ping").unwrap()
    }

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
    fn system_units_bake_the_sandbox_in_and_take_only_arguments_and_secrets_from_outside() {
        let files: BTreeMap<String, String> =
            unit_files("ping", &pin(), &place(Sandbox::System)).unwrap().into_iter().collect();
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            ["oy-svc-ping.service", "oy-svc-ping_script.service", "oy-svc-ping_script.socket"]
        );
        let main = &files["oy-svc-ping.service"];
        for line in [
            "ExecStart=/opt/yo/yo-services /opt/oy-services/${OY_ARG_1}",
            "EnvironmentFile=-/run/oy/services/ping/main.env",
            "Environment=\"SCRIPT_SOCKET=/run/oy/services/ping/script.sock\"",
            "Environment=\"YO_STATE=/var/lib/oy-svc/ping/account\"",
            "User=oy-svc-ping",
            "StateDirectory=oy-svc/ping",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "ProtectProc=invisible",
            "CapabilityBoundingSet=",
            "ProtectSystem=strict",
            "NoNewPrivileges=yes",
            "BindReadOnlyPaths=/opt/yo/yo-services",
        ] {
            assert!(main.lines().any(|l| l == line), "{line} in\n{main}");
        }
        let script = &files["oy-svc-ping_script.service"];
        assert!(script.contains(
            "ExecStart=/usr/bin/python3 -I /opt/oy-services/runner.py /opt/oy-services/${OY_ARG_1}/${OY_ARG_2}.py"
        ));
        assert!(script.contains("\nDynamicUser=yes\n") && script.contains("\nPrivateNetwork=yes\n"));
        assert!(script.ends_with("MemoryMax=128M\nPrivateIPC=yes\n"), "the pin's on top, last");
        assert!(!script.contains("BindReadOnlyPaths=/usr/bin/python3"));
        let socket = &files["oy-svc-ping_script.socket"];
        assert!(socket
            .contains("ListenStream=/run/oy/services/ping/script.sock\nSocketMode=0600\nSocketUser=oy-svc-ping\n"));
        assert!(socket.contains("Service=oy-svc-ping_script.service"));
    }

    #[test]
    fn user_units_have_what_an_unprivileged_sandbox_has_and_a_node_in_their_names() {
        let files = unit_files("ping", &pin(), &place(Sandbox::User)).unwrap();
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["oy-svc-hub-1-ping.service", "oy-svc-hub-1-ping_script.service", "oy-svc-hub-1-ping_script.socket"]
        );
        let main = &files[0].1;
        assert!(main.contains("\nBindPaths=/srv/state/ping\n") && main.contains("\nProtectHome=tmpfs\n"));
        for absent in ["User=", "DynamicUser", "StateDirectory", "IPAddressDeny", "ProtectProc", "SocketUser"] {
            assert!(files.iter().all(|(_, text)| !text.contains(absent)), "{absent}");
        }
    }

    #[test]
    fn one_program_takes_the_row_s_arguments_and_nothing_is_expanded_by_systemd() {
        let pin = Pin {
            app: "demo".into(),
            program: "bin/bot".into(),
            args: vec![vec!["serve".into()]],
            commit: "abcdef1".into(),
            ..Pin::default()
        };
        let files = unit_files("bot", &pin, &place(Sandbox::System)).unwrap();
        assert!(files[0].1.contains("\nExecStart=/opt/oy-services/bin/bot $OY_ARGS\n"));
        assert_eq!(word("a$b%c").unwrap(), "a$$b%%c");
        for bad in ["a b", "a\"b", "a'b", "a\\b", ";", ""] {
            assert!(word(bad).is_err(), "{bad:?}");
        }
        let spaced = Pin { args: vec![vec!["two words".into()]], ..pin.clone() };
        assert!(unit_files("bot", &spaced, &place(Sandbox::System)).is_err(), "an allowed argument is one word");
        let mut odd = pin;
        odd.processes.insert(
            "main".into(),
            Process {
                program: "/x".into(),
                properties: vec!["A=1\nExecStartPre=/bin/sh".into()],
                ..Process::default()
            },
        );
        odd.program.clear();
        assert!(unit_files("bot", &odd, &place(Sandbox::System)).is_err(), "a property is one line");
    }

    #[test]
    fn oy_service_units_writes_the_runner_and_an_isolated_pin_s_units() {
        let dir = std::env::temp_dir().join(format!("oy-units-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pin = "[services.bot]\napp = \"demo\"\nprogram = \"bin/bot\"\nargs = [[\"serve\"]]\ncommit = \"abcdef1\"\n";
        let file = dir.join("bot.oy-service.toml");
        std::fs::write(&file, pin).unwrap();
        let out = dir.to_str().unwrap().to_owned();
        let write = |file: &Path| {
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
                file.to_str().unwrap(),
            ])
        };
        // A pin of the runner's: its unit only.
        assert_eq!(write(&file).unwrap(), "oy-svc-runner.service");
        assert!(!dir.join("oy-svc-bot.service").exists());
        // Isolated: its own unit beside the runner's.
        std::fs::write(&file, format!("{pin}isolate = true\n")).unwrap();
        assert_eq!(write(&file).unwrap(), "oy-svc-runner.service\noy-svc-bot.service");
        assert!(std::fs::read_to_string(dir.join("oy-svc-bot.service")).unwrap().contains("User=oy-svc-bot"));
        assert!(write_units(&["--mode", "root", "--out", &out]).is_err());
        // Written again after it was masked: in place of the link, not into /dev/null.
        std::fs::remove_file(dir.join("oy-svc-runner.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("oy-svc-runner.service")).unwrap();
        write(&file).unwrap();
        assert!(!dir.join("oy-svc-runner.service").is_symlink());
        // No service is called runner: its unit would be the runner's.
        std::fs::write(&file, pin.replace("services.bot", "services.runner")).unwrap();
        assert!(write(&file).is_err());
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
