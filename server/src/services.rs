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
    /// Transient units of the system manager, each process as user `oy-svc-NAME` (main) or a dynamic user, with the
    /// full sandbox. Oy needs the right to start `oy-svc-*` units (oy-deploy installs it).
    #[default]
    System,
    /// Transient units of Oy's user's own manager: what an unprivileged sandbox has (no users, no address filter).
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
            if !name_ok(name) {
                return Err(format!("[services.{name}]: a service is named by 2–16 of a–z, 0–9 and -, a letter first"));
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
                    if !named || !program || !properties || (proc == "main" && p.listen) {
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
}

impl Run {
    /// Running, or units of it that did not stop yet.
    fn running(&self) -> bool {
        self.child.is_some() || self.main_unit.is_some() || !self.units.is_empty()
    }
}

/// One process as it is started.
#[derive(Debug)]
struct Planned {
    name: String,
    program: PathBuf,
    argv: Vec<String>,
    process: Process,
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
fn write_env(path: &Path, env: &BTreeMap<String, String>) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut text = String::new();
    for (key, value) in env {
        if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || value.contains(['\n', '\r', '\0']) {
            return Err(format!("the environment variable {key}: a name of A–Z 0–9 _, a value of one line"));
        }
        text.push_str(&format!("{key}=\"{}\"\n", value.replace('\\', "\\\\").replace('"', "\\\"")));
    }
    let _ = std::fs::remove_file(path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(text.as_bytes()).map_err(|e| e.to_string())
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
}

impl Services {
    pub fn new(hub: &Arc<Hub>, config: ServicesConfig) -> Option<Arc<Self>> {
        let tables = Arc::new(Tables::new(hub)?);
        let pins = Mutex::new(config.pins.clone());
        Some(Arc::new(Self { config, pins, tables, instances: Mutex::default(), hooks_open: Default::default() }))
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
        let checkout = self.config.checkout.as_ref().ok_or("no service_checkout")?;
        // Resolved, links included: the program is in the checkout the COMMIT names, not somewhere a link points.
        let checkout = checkout.canonicalize().map_err(|e| format!("{}: {e}", checkout.display()))?;
        let commit = std::fs::read_to_string(checkout.join("COMMIT")).map_err(|_| "no COMMIT in the checkout")?;
        if !commit.trim().starts_with(&pin.commit) {
            return Err(format!("the checkout is at {}, the pin says {}", commit.trim(), pin.commit));
        }
        if self.config.state.is_none() {
            return Err("no service_state".into());
        }
        let state = self.instance_state(name);
        let runtime = self.runtime_dir(name);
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
        let with = format!("{plan:?} {} {}", commit.trim(), crate::blobs::hex(&secrets));
        Ok(Wanted { with, env, plan })
    }

    /// An instance's own directory (`OY_SVC_STATE`): the system's state directory of its unit, or one in `service_state`.
    fn instance_state(&self, name: &str) -> PathBuf {
        match self.config.sandbox {
            Sandbox::System => PathBuf::from("/var/lib/oy-svc").join(format!("{}-{name}", self.tables.node())),
            _ => self.config.state.clone().unwrap_or_default().join(name),
        }
    }

    /// Where the services' sockets and environment files are.
    fn runtime_root(&self) -> PathBuf {
        self.config.runtime.clone().unwrap_or_else(|| self.config.state.clone().unwrap_or_default().join("run"))
    }

    /// A service's sockets: Oy's (`oy.sock`) and its processes' (`PROC.sock`).
    fn runtime_dir(&self, name: &str) -> PathBuf {
        self.runtime_root().join(name)
    }

    /// The unit of a process (`oy-svc-NODE-NAME`, `oy-svc-NODE-NAME-PROC`): one name per node, several nodes may share
    /// a machine.
    fn unit(&self, name: &str, proc: &str) -> String {
        match proc {
            "main" => format!("oy-svc-{}-{name}", self.tables.node()),
            // `_` is in no service's or process's name: no two of them meet in one unit name.
            _ => format!("oy-svc-{}-{name}_{proc}", self.tables.node()),
        }
    }

    /// The sandbox of one process's unit: Oy's own, then the pin's properties.
    fn properties(&self, name: &str, p: &Planned, state: &Path, runtime: &Path) -> Vec<String> {
        let system = self.config.sandbox == Sandbox::System;
        let main = p.name == "main";
        let mut out: Vec<String> = [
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
        ]
        .map(str::to_owned)
        .to_vec();
        out.push(format!("Description=Oy service {name} ({})", p.name));
        if system {
            out.extend(["ProtectProc=invisible", "ProcSubset=pid", "CapabilityBoundingSet="].map(str::to_owned));
            if main {
                out.push(format!("User=oy-svc-{name}"));
                out.push(format!("StateDirectory=oy-svc/{}-{name}", self.tables.node()));
                out.push("StateDirectoryMode=0700".into());
            } else {
                out.push("DynamicUser=yes".into());
            }
        } else if main {
            out.push(format!("BindPaths={}", state.display()));
        }
        if main {
            out.push(format!("WorkingDirectory={}", state.display()));
            // Its socket's directory, wherever `service_runtime` is (a tmpfs over the homes, a /tmp of its own).
            out.push(format!("BindPaths={}", runtime.display()));
        } else {
            out.push("WorkingDirectory=/".into());
        }
        // The checkout and the program, wherever they are (a tmpfs over the homes, a /tmp of its own).
        if let Some(checkout) = self.config.checkout.as_ref().and_then(|c| c.canonicalize().ok()) {
            out.push(format!("BindReadOnlyPaths={}", checkout.display()));
            if !p.program.starts_with(&checkout) && !p.program.starts_with("/usr") {
                out.push(format!("BindReadOnlyPaths={}", p.program.display()));
            }
        }
        match p.process.network {
            Network::Localhost => {
                out.push("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".into());
                if system {
                    out.extend(["IPAddressDeny=any", "IPAddressAllow=localhost"].map(str::to_owned));
                }
            }
            Network::Any => out.push("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".into()),
            Network::None => out.extend(["PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX"].map(str::to_owned)),
        }
        out.extend(p.process.properties.iter().cloned());
        out
    }

    /// The uid that may use a service's socket: its main's (`oy-svc-NAME`), or Oy's own without system units.
    fn peer_uid(&self, name: &str) -> Result<u32, String> {
        match self.config.sandbox {
            // SAFETY: getuid cannot fail.
            Sandbox::User | Sandbox::None => Ok(unsafe { libc::getuid() }),
            Sandbox::System => uid_of(&format!("oy-svc-{name}")).ok_or_else(|| format!("no user oy-svc-{name}")),
        }
    }

    /// Runs until the hub stops: starts, restarts and stops the instances as the table and the pins say, and notes
    /// the running ones (`seen_at`).
    pub async fn supervise(self: Arc<Self>, mut closing: tokio::sync::watch::Receiver<bool>) {
        let mut beat = Instant::now() - HEARTBEAT;
        let mut swept = Instant::now();
        let mut said = None;
        // Units an Oy of before left running (it was killed): stopped, the instances start anew.
        if self.config.sandbox != Sandbox::None {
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
                    instances.values().filter(|i| i.lock_run().running()).map(|i| i.name.clone()).collect()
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
            if run.main_unit.is_some() {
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
        let state = self.instance_state(name);
        let runtime = self.runtime_dir(name);
        let mode = |path: &Path, mode| {
            std::fs::create_dir_all(path)
                .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)))
                .map_err(|e| format!("{}: {e}", path.display()))
        };
        // System units of other users reach Oy's socket through these (the socket checks who connects).
        mode(&self.runtime_root(), if sandbox == Sandbox::System { 0o755 } else { 0o700 })?;
        mode(&runtime, if sandbox == Sandbox::System { 0o755 } else { 0o700 })?;
        if sandbox != Sandbox::System {
            mode(&state, 0o700)?;
        }
        match sandbox {
            // What an instance of before left running (an Oy that was killed): ended first.
            Sandbox::None => end_left_over(&state),
            _ => {
                let main = self.unit(name, "main");
                let _ = systemctl(sandbox, &["stop", &format!("{main}.service"), &format!("{main}_*")]).await;
            }
        }
        let socket = runtime.join("oy.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
        let open = if sandbox == Sandbox::System { 0o666 } else { 0o600 };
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
        // Units: those started by their sockets first, main last.
        let mut plan = wanted.plan;
        plan.sort_by_key(|p| (p.name == "main", !p.process.listen));
        for p in &plan {
            let unit = self.unit(name, &p.name);
            let mut own: BTreeMap<String, String> = match p.name.as_str() {
                "main" => env.clone(),
                _ => [("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())].into(),
            };
            own.extend(p.process.env.clone());
            let file = self.runtime_root().join(format!("{unit}.env"));
            write_env(&file, &own)?;
            let mut command = tokio::process::Command::new("systemd-run");
            if sandbox == Sandbox::User {
                command.arg("--user");
            }
            command.args(["--quiet", "--collect", &format!("--unit={unit}")]);
            for property in self.properties(name, p, &state, &runtime) {
                command.arg("-p").arg(property);
            }
            command.arg("-p").arg(format!("EnvironmentFile={}", file.display()));
            if p.process.listen {
                command.arg(format!(
                    "--socket-property=ListenStream={}",
                    runtime.join(format!("{}.sock", p.name)).display()
                ));
                command.arg("--socket-property=SocketMode=0600");
                if sandbox == Sandbox::System {
                    command.arg(format!("--socket-property=SocketUser=oy-svc-{name}"));
                }
            }
            // Literal arguments: systemd would expand `$NAME` in them (a secret, even); `$$` is a `$`.
            command.arg("--").arg(&p.program).args(p.argv.iter().map(|a| a.replace('$', "$$")));
            let done = command.output().await.map_err(|e| format!("systemd-run: {e}"))?;
            {
                let mut run = instance.lock_run();
                run.units.push(format!("{unit}.service"));
                // Watched: main and every helper (one started by its socket: the socket).
                match p.process.listen {
                    true => {
                        run.units.push(format!("{unit}.socket"));
                        run.watched.push(format!("{unit}.socket"));
                    }
                    false => run.watched.push(format!("{unit}.service")),
                }
            }
            if !done.status.success() {
                return Err(format!("systemd-run {unit}: {}", String::from_utf8_lossy(&done.stderr).trim()));
            }
        }
        eprintln!("oy: service {name}: started ({} units)", plan.len());
        let mut run = instance.lock_run();
        run.main_unit = Some(format!("{}.service", self.unit(name, "main")));
        run.started_with = Some(wanted.with);
        run.started_at = Some(Instant::now());
        run.next_start = None;
        run.why = None;
        Ok(())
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

    /// Stops the child: `SIGTERM`, then `SIGKILL` after `STOP_GRACE`; its socket closes.
    /// Whether it stopped (a unit that did not is kept, and stopped again by the next call).
    async fn stop(&self) -> bool {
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
            let mut reset = vec!["reset-failed"];
            reset.extend(units.iter().map(String::as_str));
            let _ = systemctl(sandbox, &reset).await;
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
