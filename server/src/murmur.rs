//! Embedded Murmur node and hub storage.
use crate::config::MurmurConfig;
use murmur::Node;
use rusqlite::Connection;
use std::{future::Future, time::Duration};

pub(crate) fn sql_err(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(e.into())
}
/// Whether an error of `Node::start`/`Node::join` is a refusal for good: starting again with the same data dir, key
/// and join authorization cannot succeed, the operator has to act (a data dir restored from an older copy, a node
/// removed from the mesh, a key that was a member, an authorization expired, for another key or by an operator key
/// the mesh does not pin, a missing node key). Murmur says so with `ErrorKind::PermissionDenied` (oy14/murmur-api-final.md, 1;
/// an OS refusal on the data dir has that kind too, and a restart does not fix it either). Only for start and join:
/// a running node's calls can be `PermissionDenied` in passing.
pub(crate) fn refused_for_good(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::PermissionDenied
}

/// A start or join refused for good (`refused_for_good`), as `Store::start` hands it on: told apart from every other
/// startup failure by its type, not by where it came from.
#[derive(Debug)]
pub struct RefusedForGood(pub std::io::Error);

impl std::fmt::Display for RefusedForGood {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for RefusedForGood {}

/// Whether a database error is a start or join refused for good.
pub(crate) fn is_refused_for_good(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::ToSqlConversionFailure(cause) if cause.is::<RefusedForGood>())
}

/// Why the node stopped on its own while it ran, `None` while it runs: its data dir is an older copy, or it was
/// removed and has handed over its rows (kind `PermissionDenied`, set for good; oy14/murmur-api-final.md, 2).
pub(crate) fn fault(node: &Node) -> Option<std::io::Error> {
    node.fault()
}

/// What Murmur's refusals of a removed node begin with.
const REMOVED: &str = "removed from the mesh;";
/// What a removed node says as it starts to hand over (`oy-deploy remove` waits for its end).
const HANDING_OVER: &str = "removed from the mesh, handing over before it ends";

/// The marker an operator (or a restore script) leaves in or beside a data dir that came from a backup or snapshot.
pub(crate) const RESTORED_MARKER: &str = "restored-from-backup";

/// What to do with a data dir the hub will not start on: Murmur's own advice for an older copy.
const START_ANEW: &str =
    "remove this member (`oy remove NAME` on the hub that leads), then join anew with a NEW key and an \
     EMPTY data dir (delete the whole data dir, node.key included; `oy node-key new`, and a new join authorization \
     for that key signed with the operator key)";

/// A join authorization (`oy authorize`, Murmur's `Authorization` in its text form): from `YO_MURMUR_JOIN` itself, or
/// from the file `YO_MURMUR_JOIN_FILE` names. Not secret: it admits only the node that holds the key it names.
pub(crate) fn authorization(text: &str) -> std::io::Result<murmur::Authorization> {
    murmur::Authorization::from_text(text).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "{e} (Murmur's invite tokens are gone: a node joins with an operator's join authorization for its \
                 own key, `oy authorize`)"
            ),
        )
    })
}

/// The node key file of a node config: `key` in its data dir (the 32-byte ML-DSA-87 seed, mode 0600).
pub(crate) fn node_key_path(cfg: &murmur::Config) -> std::path::PathBuf {
    cfg.node.data_dir.join(&cfg.node.key)
}

/// The run ledger beside the data dir (`<data_dir>.last-run`, outside it): every run of the data dir's Murmur marks
/// (`synchronized.db`, table `marks`: a random run id and its counter, counted up every 30 s and on disk before any
/// member hears of it) as this hub last saw them. A data dir restored from a backup or snapshot has an older counter
/// for one of them, or lacks a run. Outside the data dir, so restoring the data dir alone does not restore it.
fn ledger_path(dir: &std::path::Path) -> std::path::PathBuf {
    let mut name = dir.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".last-run");
    dir.with_file_name(name)
}

/// The data dir's Murmur marks: run -> counter (none before its first start).
fn marks(dir: &std::path::Path) -> std::io::Result<std::collections::BTreeMap<u64, u64>> {
    let path = dir.join("synchronized.db");
    if !path.exists() {
        return Ok(Default::default());
    }
    let other = std::io::Error::other;
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(other)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(other)?;
    let tables: i64 =
        db.query_row("SELECT count(*) FROM sqlite_schema WHERE name='marks'", [], |r| r.get(0)).map_err(other)?;
    if tables == 0 {
        return Ok(Default::default());
    }
    let mut stmt = db.prepare("SELECT run,seq FROM marks").map_err(other)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))
        .map_err(other)?
        .collect::<rusqlite::Result<_>>()
        .map_err(other);
    rows
}

/// Writes the data dir's marks to its ledger (`ledger_path`), atomically: at start once the node runs, then every
/// minute (`Hub::watch_node`).
pub(crate) fn record_runs(dir: &std::path::Path) -> std::io::Result<()> {
    let marks = marks(dir)?;
    if marks.is_empty() {
        return Ok(());
    }
    let text: String = marks.iter().map(|(run, seq)| format!("{run:x} {seq:x}\n")).collect();
    let path = ledger_path(dir);
    let fresh = path.with_extension("last-run.new");
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&fresh)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(fresh, path)
}

/// Refuses, for good, a start the operator tools forbid because Murmur cannot tell (or it breaks the mesh):
/// - a data dir marked `restored-from-backup` (in it or beside it), but for `append.db`'s own mark (yo_store.rs);
/// - a data dir older than its last recorded run (`ledger_path`): restored from a backup or snapshot;
/// - a `node.key` without the data it belongs to (no `synchronized.db`) on a start that does not join: a lost disk
///   with the key kept or copied back. A join with a lone key is how every node but the founder begins (`oy node-key
///   new`, then the authorization for it); one whose key was a member is refused by the mesh's leader ("was a member").
///
/// Not caught: the data dir and the ledger restored together (a whole-machine or whole-volume snapshot, the founder's
/// single-node image), and a copy younger than the ledger's last write (at most a minute). Murmur catches many of
/// those itself once a member heard of a later run (its marks); for the rest the rule stands: never restore.
fn refuse_restored(cfg: &murmur::Config, joining: bool) -> std::io::Result<()> {
    let dir = &cfg.node.data_dir;
    let refused = |why: String| -> std::io::Result<()> {
        let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("{why}: {START_ANEW}"));
        Err(std::io::Error::other(RefusedForGood(error)))
    };
    for (marker, own) in
        [(dir.join(RESTORED_MARKER), murmur::append_store_holds(dir)), (dir.with_file_name(RESTORED_MARKER), false)]
    {
        // Murmur's own in `dir` while `append.db` holds envelopes (yo_store.rs): against a release before, not this
        // one.
        if marker.exists() && !own {
            return refused(format!("{} says this data dir was restored from a backup", marker.display()));
        }
    }
    let key = node_key_path(cfg);
    let has_data = dir.join("synchronized.db").exists();
    if key.exists() && !has_data && !joining {
        return refused(format!(
            "{} is there but the data it belongs to is gone (a lost disk); its old member still has that key",
            key.display()
        ));
    }
    let ledger = ledger_path(dir);
    let recorded = match std::fs::read_to_string(&ledger) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !has_data {
        // A new, empty data dir (the old one deleted to join anew, its new key made): the ledger was the old node's.
        return std::fs::remove_file(ledger);
    }
    let now = marks(dir)?;
    for line in recorded.lines() {
        let Some((run, seq)) = line.split_once(' ') else { continue };
        let (Ok(run), Ok(seq)) = (u64::from_str_radix(run, 16), u64::from_str_radix(seq, 16)) else { continue };
        if now.get(&run).is_none_or(|have| *have < seq) {
            return refused(format!(
                "this data dir is older than its last recorded run ({} names run {run:x} at {seq:x}): it was \
                 restored from a backup or snapshot",
                ledger.display()
            ));
        }
    }
    Ok(())
}

pub(crate) type Statement = (String, Vec<murmur::Value>);
/// A parameter whose value can be read: a statement for Murmur carries values, and rusqlite's `ToSql` only binds them
/// (since 0.44). With `params!` one list serves both.
pub(crate) trait Arg: rusqlite::ToSql {
    fn value(&self) -> rusqlite::Result<murmur::Value>;
}
macro_rules! args {
    ($($t:ty: $v:ident => $value:expr;)+) => {$(
        impl Arg for $t {
            fn value(&self) -> rusqlite::Result<murmur::Value> {
                let $v = self;
                Ok($value)
            }
        }
    )+};
}
args! {
    bool: v => murmur::Value::Integer((*v).into());
    u8: v => murmur::Value::Integer((*v).into());
    u16: v => murmur::Value::Integer((*v).into());
    u32: v => murmur::Value::Integer((*v).into());
    i32: v => murmur::Value::Integer((*v).into());
    i64: v => murmur::Value::Integer(*v);
    u64: v => murmur::Value::Integer(i64::try_from(*v).map_err(sql_err)?);
    usize: v => murmur::Value::Integer(i64::try_from(*v).map_err(sql_err)?);
    f64: v => murmur::Value::Real(*v);
    str: v => murmur::Value::Text(v.to_owned());
    String: v => murmur::Value::Text(v.clone());
    [u8]: v => murmur::Value::Blob(v.to_vec());
    Vec<u8>: v => murmur::Value::Blob(v.clone());
    murmur::Value: v => v.clone();
}
impl<const N: usize> Arg for [u8; N] {
    fn value(&self) -> rusqlite::Result<murmur::Value> {
        self.as_slice().value()
    }
}
impl<T: Arg + ?Sized> Arg for &T {
    fn value(&self) -> rusqlite::Result<murmur::Value> {
        (**self).value()
    }
}
impl<T: Arg> Arg for Option<T> {
    fn value(&self) -> rusqlite::Result<murmur::Value> {
        self.as_ref().map_or(Ok(murmur::Value::Null), T::value)
    }
}
/// As `rusqlite::params!`, for a rusqlite statement and for `statement` alike (rusqlite takes 1 to 32 of them).
macro_rules! params {
    ($($param:expr),* $(,)?) => {
        &[$(&$param as &dyn $crate::murmur::Arg),*]
    };
}
pub(crate) use params;
pub(crate) fn statement(sql: &str, args: &[&dyn Arg]) -> rusqlite::Result<Statement> {
    Ok((sql.to_string(), args.iter().map(|a| a.value()).collect::<rusqlite::Result<_>>()?))
}
pub(crate) fn field<T: rusqlite::types::FromSql>(row: &[murmur::Value], i: usize) -> rusqlite::Result<T> {
    T::column_result(row.get(i).ok_or(rusqlite::Error::InvalidQuery)?.into()).map_err(sql_err)
}
pub(crate) struct Store {
    pub handle: Node,
    /// Murmur's data dir (`record_runs`).
    pub(crate) data_dir: std::path::PathBuf,
    name: String,
    /// The mesh's name and the operator keys (SHA-256 pins, hex) whose join authorizations this node takes, as its
    /// config says (`oy status`; a change takes a restart).
    pub(crate) mesh: String,
    pub(crate) operator_keys: Vec<String>,
    /// The seats as this node's config says (`[cluster] voters`): `oy grant` never leaves fewer.
    pub(crate) voters: usize,
    pub(crate) clock: std::sync::atomic::AtomicU64,
    pub(crate) clock_limit: std::sync::atomic::AtomicU64,
    /// Why the last read barrier failed and when (`fresh`): no leader, leader unreachable, no read point, no majority,
    /// applying behind (Murmur names it; the kind stays NotConnected/TimedOut, so the answer stays 503).
    barrier_failure: std::sync::Mutex<Option<(String, std::time::Instant)>>,
    /// When the newest read barrier that passed was asked for (`read_point_age`).
    read_point: std::sync::Mutex<Option<std::time::Instant>>,
    /// One change at a time of where the envelopes lie (yo_store.rs).
    pub(crate) yo_choice: tokio::sync::Mutex<()>,
    /// The devices that came to fetch here lately (`note_inbox`).
    pub(crate) arrivals: std::sync::Arc<std::sync::Mutex<crate::db::Arrivals>>,
    /// When any node last noted where a device fetches (`watch_inbox_notes`).
    pub(crate) inbox_notes: std::sync::Arc<std::sync::Mutex<crate::db::InboxNotes>>,
    /// What the nodes devices fetch at said of their room (`Db::ask_room`).
    pub(crate) rooms: std::sync::Mutex<crate::db::Rooms>,
    /// Messages to several accounts, stored once (db/shared.rs).
    pub(crate) sharing: crate::db::shared::Sharing,
    /// Envelopes the prune took past their time, by table (`INBOX_TABLES`), until counted.
    pub(crate) expired: [std::sync::atomic::AtomicU64; 2],
    /// Devices a delivery just now did not reach, and from when on, to be noted (`Db::note_left_out`).
    pub(crate) left_out: std::sync::Mutex<std::collections::HashMap<oyip::DeviceId, u64>>,
    /// Devices whose fetch this node noted lately (`Db::note_fetched`), not again before the mesh has it.
    pub(crate) fetch_noted: std::sync::Mutex<std::collections::HashMap<oyip::DeviceId, std::time::Instant>>,
    /// Fetches whose note the mesh did not take, with the time of each, tried again (`db::Unnoted`).
    pub(crate) unnoted: std::sync::Arc<std::sync::Mutex<crate::db::Unnoted>>,
    /// The same of what devices take (`Db::note_takes`).
    pub(crate) takes_noted: std::sync::Mutex<std::collections::HashMap<oyip::DeviceId, std::time::Instant>>,
    /// Builds devices named here that the mesh may still have to be told of (db/device_build.rs).
    pub(crate) builds_named: crate::db::device_build::Builds,
    pub(crate) node_tag: u64,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            let node = self.handle.clone();
            std::thread::scope(|s| {
                s.spawn(move || {
                    // Murmur saves its marks last: a failed save is worth the operator's eye.
                    if let Err(error) = rt.block_on(node.stop()) {
                        eprintln!("oy: Murmur node stop: {error}");
                    }
                    rt.shutdown_timeout(Duration::from_secs(2));
                })
                .join()
                .expect("node shutdown")
            });
        }
    }
}

/// Oy's stray tables and their schemas: the config (murmur.toml) says only that they are stray, and their parity;
/// what they look like is Oy's, registered on every node before it starts, so that every holder of a copy has the
/// table, its indexes and triggers. Exactly the statements of the releases that kept them in murmur.toml: the
/// databases they made stay as they are.
pub(crate) const STRAY_SCHEMAS: [(&str, &str); 6] = [
    ("support_report", crate::support::SUPPORT_REPORT_SCHEMA),
    ("message", crate::db::MESSAGE_SCHEMA),
    ("group_message", crate::db::shared::GROUP_MESSAGE_SCHEMA),
    ("group_body", crate::db::shared::GROUP_BODY_SCHEMA),
    ("message_blob", crate::blobs::MESSAGE_BLOB_SCHEMA),
    ("blob_done", crate::blobs::BLOB_DONE_SCHEMA),
];

/// Registers `STRAY_SCHEMAS` with the node's config; refused when murmur.toml does not list one of them as stray.
pub(crate) fn register_stray(cfg: &mut murmur::Config) -> std::io::Result<()> {
    for (table, schema) in STRAY_SCHEMAS {
        cfg.stray_schema(table, schema).map_err(|e| std::io::Error::new(e.kind(), format!("murmur.toml: {e}")))?;
    }
    Ok(())
}

/// Each table that does not fit murmur.toml (Murmur's `Node::tables`: a local table not listed, one listed as one
/// kind that lives as another), in the log with what to change. The hub serves on: the declaration moves no table.
pub(crate) fn say_misplaced_tables(node: &Node) {
    match node.tables() {
        Ok(tables) => {
            for table in tables.iter().filter(|t| t.problem.is_some()) {
                eprintln!("oy: murmur.toml: {}", table.line());
            }
        }
        Err(error) => eprintln!("oy: murmur.toml: tables not checked: {error}"),
    }
}

/// Oy's tables (the repo's murmur.toml): which are stray and which local, every other synced, and the redundancy Oy
/// recommends. Part of the release, the same on every node; a server's own murmur.toml holds its node and mesh, and
/// may set the redundancy and a stray table's parity, never a type (Murmur's `Config::from_parts` refuses that).
pub(crate) const TABLES: &str = include_str!("../../murmur.toml");

/// A server's murmur.toml (its node and mesh: what oy-deploy writes; one of a release before lists every table, which
/// reads as it is) with Oy's tables.
pub(crate) fn load_config(path: &std::path::Path) -> std::io::Result<murmur::Config> {
    let mut config = murmur::Config::from_parts(TABLES, &std::fs::read_to_string(path)?)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    if let Some(parent) = path.parent() {
        config.node.data_dir = parent.join(config.node.data_dir);
    }
    Ok(config)
}

impl Store {
    pub(crate) fn open(options: &MurmurConfig) -> rusqlite::Result<Self> {
        let mut cfg = load_config(&options.config).map_err(sql_err)?;
        cfg.collect_deletes("message", options.collect_deletes).map_err(sql_err)?;
        // Always, a second at least: a release before does not know these two and leaves a deleted row where it lies. What
        // takes it out there with its tombstone, a day later, comes with this (else it would be there again after it).
        for table in ["group_message", "group_body"] {
            let wait = options.collect_deletes.max(std::time::Duration::from_secs(1));
            cfg.collect_deletes(table, wait).map_err(sql_err)?;
        }
        // A text that is no authorization (an invite token of before) is refused for good: no restart reads it better.
        let join = match options.join.as_deref().map(authorization).transpose() {
            Ok(join) => join,
            Err(e) => return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(RefusedForGood(e)))),
        };
        Self::start_numbered(cfg, join.as_ref(), options.new_mesh, options.number)
    }

    #[cfg(test)]
    pub(crate) fn start(
        cfg: murmur::Config,
        join: Option<&murmur::Authorization>,
        new_mesh: bool,
    ) -> rusqlite::Result<Self> {
        Self::start_numbered(cfg, join, new_mesh, None)
    }

    /// `start`, with the node's number from its hub.toml (`node_number`; none: from its name `hub-N`, or
    /// `YO_NODE_NUMBER`).
    pub(crate) fn start_numbered(
        mut cfg: murmur::Config,
        join: Option<&murmur::Authorization>,
        new_mesh: bool,
        number: Option<u64>,
    ) -> rusqlite::Result<Self> {
        // Before anything there is written: the oy of before goes on with it as it is.
        murmur::check_append_store(&cfg.node.data_dir).map_err(|e| match refused_for_good(&e) {
            true => {
                let e = std::io::Error::new(e.kind(), format!("{e}. {}", crate::yo_store::EARLIER));
                rusqlite::Error::ToSqlConversionFailure(Box::new(RefusedForGood(e)))
            }
            false => sql_err(e),
        })?;
        register_stray(&mut cfg).map_err(sql_err)?;
        crate::yo_store::configure(&mut cfg).map_err(sql_err)?;
        // Replicated rows include every SQL column. Align existing holders with fresh nodes
        // before Murmur caches the schema, keeping outstanding completion rows.
        let stray = cfg.node.data_dir.join("stray.db");
        if stray.is_file() {
            let mut db = Connection::open_with_flags(stray, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            let tx = db.transaction()?;
            tx.execute_batch("DROP INDEX IF EXISTS blob_done_by_device")?;
            crate::db::migrations::message_idx0::drop(&tx)?;
            for (base, column) in [("message_blob", "ack_hashes"), ("blob_done", "device")] {
                for table in [base.to_owned(), format!("__murm_deleted_{base}")] {
                    if tx.prepare("SELECT 1 FROM pragma_table_info(?) WHERE name=?")?.exists([&table, column])? {
                        tx.execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column}"))?;
                    }
                }
            }
            tx.commit()?;
        }
        let local = cfg.node.data_dir.join("local.db");
        if local.is_file() {
            let db = Connection::open_with_flags(local, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.busy_timeout(std::time::Duration::from_secs(1))?;
            crate::db::migrations::refused_ip::drop(&db);
        }
        refuse_restored(&cfg, join.is_some()).map_err(|e| {
            match e.get_ref().is_some_and(|inner| inner.is::<RefusedForGood>()) {
                true => rusqlite::Error::ToSqlConversionFailure(e.into_inner().expect("checked above")),
                false => sql_err(e),
            }
        })?;
        let data_dir = cfg.node.data_dir.clone();
        let has_data = data_dir.join("synchronized.db").exists();
        let name = cfg.node.id.clone();
        let (mesh, operator_keys) = (cfg.cluster.mesh.clone(), cfg.cluster.operator_keys.clone());
        let voters = cfg.cluster.voters;
        let node_tag = Self::node_tag(&name, number)?;
        let rt = crate::runtime().worker_threads(4).build().map_err(sql_err)?;
        let result = std::thread::scope(|s| {
            s.spawn(|| {
                rt.block_on(async {
                    let again = cfg.clone();
                    let started = match join {
                        // A hub that joined already and starts again with its authorization still set (the unit's
                        // join environment not dropped yet): Murmur refuses a join of a data dir that has a member
                        // list, for good. Its data dir holds a member's state, so it starts as that member; the start
                        // asks the leader. A data dir a join left without a member list (a join refused, or cut off)
                        // has no mesh to start: then the join's own refusal is the one that says why.
                        Some(authorization) if has_data => match Node::join(cfg.clone(), authorization).await {
                            Err(joining) if joining.kind() == std::io::ErrorKind::PermissionDenied => {
                                eprintln!("oy: join refused ({joining}); starting this data dir as a member");
                                match Node::start(cfg).await {
                                    Err(e) if refused_for_good(&e) && e.to_string().starts_with("no mesh in") => {
                                        Err(joining)
                                    }
                                    started => started,
                                }
                            }
                            joined => joined,
                        },
                        Some(authorization) => Node::join(cfg, authorization).await,
                        None if new_mesh => Node::found(cfg).await,
                        None => Node::start(cfg).await,
                    };
                    let started = match started {
                        // Told only while it started: it did not look yet whether it holds what nobody else has.
                        Err(e) if has_data && refused_for_good(&e) && e.to_string().starts_with(REMOVED) => {
                            Node::start(again).await
                        }
                        started => started,
                    };
                    let for_good = |e| match refused_for_good(&e) {
                        true => std::io::Error::other(RefusedForGood(e)),
                        false => e,
                    };
                    let node = started.map_err(for_good)?;
                    // Removed, and here only for the rows no other node has: nothing it could serve or write, and the
                    // first try to would end it. So it does that first, however long the others need, and ends.
                    if node.handover_pending().await.is_some() {
                        let mut said = None;
                        loop {
                            // Said again every minute: nobody answers `oy status` meanwhile, and it has no end while no
                            // other node answers.
                            if said.is_none_or(|at: tokio::time::Instant| at.elapsed() >= Duration::from_secs(60)) {
                                said = Some(tokio::time::Instant::now());
                                if let Some(rows) = node.handover_pending().await {
                                    eprintln!("oy: {HANDING_OVER}: {rows} rows that no other node may have");
                                }
                            }
                            if let Some(fault) = fault(&node) {
                                eprintln!("oy: Murmur node stopped: {fault}");
                                let _ = node.stop().await;
                                return Err(for_good(fault));
                            }
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                    Ok::<_, std::io::Error>(node)
                })
            })
            .join()
            .expect("node startup")
        });
        if result.is_ok() {
            // This run's first mark is on disk before the node answers anyone: recorded from here on.
            if let Err(error) = record_runs(&data_dir) {
                eprintln!("oy: recording the data dir's runs: {error}");
            }
        }
        match result {
            Ok(handle) => Ok(Self {
                data_dir,
                handle,
                name,
                mesh,
                operator_keys,
                voters,
                node_tag,
                clock: 0.into(),
                clock_limit: 0.into(),
                barrier_failure: std::sync::Mutex::new(None),
                read_point: std::sync::Mutex::new(None),
                yo_choice: Default::default(),
                arrivals: Default::default(),
                inbox_notes: Default::default(),
                rooms: Default::default(),
                sharing: Default::default(),
                expired: Default::default(),
                left_out: Default::default(),
                fetch_noted: Default::default(),
                unnoted: Default::default(),
                takes_noted: Default::default(),
                builds_named: Default::default(),
                runtime: Some(rt),
            }),
            Err(error) => {
                rt.shutdown_background();
                // A refusal for good keeps its type (`is_refused_for_good`), every other failure its kind.
                if error.get_ref().is_some_and(|inner| inner.is::<RefusedForGood>()) {
                    return Err(rusqlite::Error::ToSqlConversionFailure(error.into_inner().expect("checked above")));
                }
                Err(sql_err(error))
            }
        }
    }

    pub(crate) fn hash_node(&self, id: &[u8]) -> rusqlite::Result<String> {
        use sha2::{Digest, Sha256};
        self.handle
            .members()
            .into_iter()
            .map(|m| m.name)
            .max_by_key(|name| Sha256::new().chain_update(id).chain_update(name).finalize())
            .ok_or(rusqlite::Error::QueryReturnedNoRows)
    }

    pub(crate) fn holder_ids(&self, names: &[&str]) -> Vec<u64> {
        self.handle.members().into_iter().filter(|m| names.contains(&m.name.as_str())).map(|m| m.id).collect()
    }

    /// What this node applied, what the leader last reported committed, how far behind that is and since when the
    /// leader was heard (Murmur's `Node::sync_progress`). The commit index saved here only says what this node heard
    /// of: a follower the leader no longer reaches looked caught up (lag 0) however far behind it was.
    pub(crate) fn sync_progress(&self) -> murmur::SyncProgress {
        self.handle.sync_progress()
    }

    pub(crate) fn replication_lagging(&self) -> bool {
        self.sync_progress().behind > 0
    }

    /// Notes why the last read barrier failed (`fresh`), for `oy status`.
    fn barrier_failed(&self, error: &std::io::Error) {
        eprintln!("oy: read barrier: {error}");
        *self.barrier_failure.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((error.to_string(), std::time::Instant::now()));
    }

    /// Why the last read barrier failed and how long ago (`None`: none failed since the start).
    pub(crate) fn last_barrier_failure(&self) -> Option<(String, Duration)> {
        let failure = self.barrier_failure.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        failure.as_ref().map(|(why, at)| (why.clone(), at.elapsed()))
    }

    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.runtime.as_ref().unwrap().spawn(task);
    }

    /// A read barrier (`Node::read_barrier`, oy14/murmur-api-final.md, 4): once it returns, this copy has applied
    /// everything the mesh confirmed before it was called, so what the hub reads here next is no older than that (a
    /// lagging follower, a leader cut off from the others, a node back from a split). One heartbeat round of the
    /// leader to a majority, no log entry; calls under way share a round. Fails, "later", when no majority answers.
    pub(crate) async fn fresh(&self) -> rusqlite::Result<()> {
        self.barrier().await.map_err(|e| {
            self.barrier_failed(&e);
            sql_err(e)
        })
    }

    /// A read barrier, and when it was asked for noted once it passed (`read_point_age`). Any failure is "later"
    /// (`NotConnected`, 503): a barrier writes nothing, and asking again, through any hub, is always right. Murmur
    /// gives a leader that dies during the round as a transport error of kind `Other`, which was a 500.
    async fn barrier(&self) -> std::io::Result<()> {
        let asked = std::time::Instant::now();
        self.handle.read_barrier().await.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotConnected | std::io::ErrorKind::TimedOut => e,
            _ => std::io::Error::new(std::io::ErrorKind::NotConnected, e.to_string()),
        })?;
        let mut point = self.read_point.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if point.is_none_or(|at| at < asked) {
            *point = Some(asked);
        }
        Ok(())
    }

    /// How long ago the newest read barrier that passed was asked for: this copy has applied everything the mesh had
    /// confirmed then. `None`: none passed since the start.
    pub(crate) fn read_point_age(&self) -> Option<Duration> {
        let point = self.read_point.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        point.map(|at| at.elapsed())
    }

    /// `fresh`, unless a read barrier asked for at most `age` ago passed: then what this hub reads is as current as
    /// the mesh was then, which is what a read barrier now would give a request that reached the hub `age` sooner.
    /// No round trip to the leader for it (`keep_read_point` keeps one that recent).
    pub(crate) async fn fresh_within(&self, age: Duration) -> rusqlite::Result<()> {
        match self.read_point_age() {
            Some(since) if since <= age => Ok(()),
            _ => self.fresh().await,
        }
    }

    /// Keeps a read point at most `every` old while the leader answers (`fresh_within`): a read barrier whenever the
    /// newest is older, from this task. Its failures are noted for `oy status` and logged once until one passes again
    /// (the requests that need a barrier meanwhile log their own).
    pub(crate) async fn keep_read_point(&self, every: Duration) {
        let mut failing = false;
        loop {
            tokio::time::sleep(every / 4).await;
            if self.read_point_age().is_some_and(|since| since < every) {
                continue;
            }
            match self.barrier().await {
                Ok(()) => failing = false,
                Err(error) => {
                    if !failing {
                        self.barrier_failed(&error);
                    }
                    failing = true;
                    tokio::time::sleep(every).await;
                }
            }
        }
    }

    pub(crate) async fn execute(&self, (sql, args): Statement) -> rusqlite::Result<murmur::WriteResult> {
        self.handle.execute_synced(&sql, &args).await.map_err(sql_err)
    }

    pub(crate) async fn batch(&self, statements: Vec<Statement>) -> rusqlite::Result<Vec<murmur::WriteResult>> {
        self.handle.transaction_synced(statements).await.map_err(sql_err)
    }

    /// Deletes a stray row found by a query; one deleted meanwhile (an ACK, a sweep, another clear) is gone as wanted.
    pub(crate) async fn delete_found(&self, table: &str, id: &str) -> rusqlite::Result<()> {
        match self.handle.delete_stray(table, id).await {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result.map_err(sql_err),
        }
    }

    pub(crate) fn node_id(&self) -> &str {
        &self.name
    }
    pub(crate) fn read(&self) -> rusqlite::Result<Connection> {
        let c = self.handle.connection().map_err(sql_err)?;
        c.execute_batch("PRAGMA foreign_keys=ON")?;
        Ok(c)
    }
    /// At synchronous startup, migration and maintenance entry points only.
    pub(crate) fn wait<F: Future + Send>(&self, f: F) -> F::Output
    where
        F::Output: Send,
    {
        block_on(self.runtime.as_ref().unwrap(), f)
    }
}

/// Runs `f` to its end on `rt`, from a thread of its own (as `Store::start` does), never nested in the caller's task:
/// the callers are inside a task (`main`'s, a worker in `block_in_place`), and a future driven there by a second
/// executor spends that task's cooperative budget, which nobody gives back while the thread blocks here. Once it is
/// spent, every tokio sleep and channel in `f` answers "not ready" and wakes itself at once: a busy loop at full CPU
/// whose own deadlines are never checked. On `rt`'s own `block_on` the budget is renewed at every poll.
pub(crate) fn block_on<F: Future + Send>(rt: &tokio::runtime::Runtime, f: F) -> F::Output
where
    F::Output: Send,
{
    std::thread::scope(|s| s.spawn(|| rt.block_on(f)).join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    /// The hub's startup waits (`Store::wait`: until a leader answers, until the synced schema is there) are called
    /// from inside `main`'s task. A wait that ran there, under that task's cooperative budget, never got the budget
    /// back once it was spent: from then on every sleep woke itself at once, a busy loop whose deadlines never passed
    /// (a joiner that had to wait for its leader never opened, release-1). The wait runs on the store's own runtime.
    #[test]
    fn a_wait_from_inside_a_task_sleeps_as_long_as_it_needs_and_ends() {
        let store = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let main = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
            main.block_on(async {
                let started = std::time::Instant::now();
                // Twice the budget's 128 in completed sleeps, as a startup wait that tries again and again.
                super::block_on(&store, async {
                    for _ in 0..256 {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                });
                done.send(started.elapsed()).unwrap();
            });
        });
        let took = ended.recv_timeout(std::time::Duration::from_secs(20)).expect("the wait never ended: a busy loop");
        assert!(took >= std::time::Duration::from_millis(256), "it slept: {took:?}");
    }

    /// Murmur's start and join refusals are for good by their kind; what a restart can change is not, whatever its text.
    #[test]
    fn refusals_for_good_are_told_from_passing_failures() {
        for text in [
            "this data dir is an older copy of this node's, members know a later state of it: remove this member and \
             join with an empty data dir and a new key",
            "removed from the mesh; a removed key never joins again: join with an empty data dir, a new node key and \
             a new authorization",
            "this key was a member: a removed node, or one whose disk or key is gone, joins with an empty data dir, a \
             new node key (murmur node-key new) and a new authorization",
            "this data dir belongs to a mesh already: start it",
            "the join authorization has expired",
            "the join authorization is for another node key",
            "the join authorization is signed by an operator key this mesh does not trust",
            "no node key at /var/lib/yo/murmur/node.key: create one with `murmur node-key new`",
            "the node key /var/lib/yo/murmur/node.key may be read by others (mode 644): only its owner may read it",
        ] {
            assert!(super::refused_for_good(&Error::new(ErrorKind::PermissionDenied, text)), "{text}");
            assert!(!super::refused_for_good(&Error::other(text)), "the kind decides: {text}");
        }
        // The kind Murmur is to give them (oy14/murmur-api.md).
        assert!(super::refused_for_good(&Error::new(ErrorKind::PermissionDenied, "refused")));
        for (kind, text) in [
            (ErrorKind::NotConnected, "cannot confirm membership with the mesh leader"),
            (ErrorKind::TimedOut, "no majority answers the leader; the outcome is unknown"),
            (ErrorKind::Other, "no Murmur leader"),
        ] {
            assert!(!super::refused_for_good(&Error::new(kind, text)), "{text}");
        }
    }

    /// `YO_MURMUR_JOIN` holds a join authorization; an invite token of before (or anything else) is refused for
    /// good, and says that invites are gone.
    #[test]
    fn a_join_takes_an_authorization_and_refuses_an_invite_token() {
        let (operator, _) = murmur::OperatorKey::generate().unwrap();
        let grant = murmur::Grant {
            mesh: "test".into(),
            node: vec![7; 32],
            name: "hub-2".into(),
            expires: u64::MAX,
            via: vec![murmur::Contact { addr: "127.0.0.1:7400".into(), key: vec![9; 32] }],
            role: murmur::Role::Learner,
            markers: vec![],
            issued: 1,
        };
        let text = operator.authorize(&grant).unwrap().to_text().unwrap();
        let read = super::authorization(&format!("{text}\n")).unwrap();
        assert_eq!(read.operator, operator.public_key());
        for token in ["", "aW52aXRl", "not base64 at all!"] {
            let refused = super::authorization(token).unwrap_err();
            assert!(super::refused_for_good(&refused), "{token}: {refused}");
            assert!(refused.to_string().contains("invite tokens are gone"), "{refused}");
        }
    }
}

#[cfg(test)]
mod table_tests {
    use super::*;

    const NODE: &str = include_str!("../tests/fixtures/node.toml");
    const RELEASE_8: &str = include_str!("../tests/fixtures/murmur-release-8.toml");

    // `text` (a server's murmur.toml) for a node here, as `parse` reads it: with Oy's tables (`from_parts`, as the hub
    // does), or alone (`from_toml`, as release-8's hub did).
    fn node_text(text: &str, dir: &std::path::Path) -> String {
        let mut cfg: toml::Table = toml::from_str(text).unwrap();
        let node = cfg["node"].as_table_mut().unwrap();
        node.insert("id".into(), "hub-0".into());
        node.insert("listen".into(), "127.0.0.1:0".into());
        node.insert("data_dir".into(), dir.join("data").to_str().unwrap().into());
        toml::to_string(&cfg).unwrap()
    }
    fn config(text: &str, dir: &std::path::Path) -> murmur::Config {
        murmur::Config::from_parts(TABLES, &node_text(text, dir)).unwrap()
    }

    /// Oy's tables and the code agree: every table the hub makes lives where murmur.toml says (Murmur's report has
    /// nothing to say): the synced ones by default, the fourteen local ones listed, the six stray ones with Oy's schemas
    /// and two copies in two zones; and every table murmur.toml lists, the hub makes.
    #[test]
    fn every_table_the_hub_makes_is_where_murmur_toml_says() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::start(config(NODE, dir.path()), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let tables = store.handle.tables().unwrap();
        let problems: Vec<String> = tables.iter().filter(|t| t.problem.is_some()).map(|t| t.line()).collect();
        assert!(problems.is_empty(), "{problems:#?}");
        for (name, _) in STRAY_SCHEMAS {
            let table = tables.iter().find(|t| t.name == name).unwrap();
            assert_eq!(
                table.line(),
                format!("{name}: stray (listed, stray.db), parity 2 nodes in 2 zones, schema application")
            );
        }
        let count = |kind: &str| tables.iter().filter(|t| t.kind == kind && t.place.is_some()).count();
        assert_eq!(count("local"), 14);
        assert!(count("synced") >= 28, "{tables:#?}");
        assert!(tables.iter().all(|t| t.kind != "synced" || t.by == "default"));
        let listed: toml::Table = toml::from_str(TABLES).unwrap();
        for name in listed["tables"].as_table().unwrap().keys().filter(|n| *n != "default") {
            let made = tables.iter().find(|t| &t.name == name).and_then(|t| t.place);
            assert!(made.is_some(), "murmur.toml lists {name}, the hub makes no such table");
        }
    }

    /// While `append.db` holds envelopes, only Murmur's own `restored-from-backup` inside the data dir is allowed; a
    /// marker beside the data dir is still refused for good.
    #[test]
    fn restored_marker_beside_data_dir_is_refused_even_when_append_db_holds_envelopes() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("yo-store"), "on\n").unwrap();
        let store = Store::start(config(NODE, dir.path()), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let value = serde_json::json!({
            "from_node": "hub-0",
            "to_node": "hub-0",
            "device": "00".repeat(32),
            "received_at": 1,
            "envelope": oyip::b64(&[0x22; 4]),
        })
        .to_string();
        let row = murmur::Row { id: "1".into(), value, blob: None };
        store.wait(store.handle.put_stray("message", row, &["hub-0"])).unwrap();
        drop(store);

        assert!(murmur::append_store_holds(&data) && data.join(RESTORED_MARKER).exists());
        let cfg = config(NODE, dir.path());
        assert!(refuse_restored(&cfg, false).is_ok());

        let beside = data.with_file_name(RESTORED_MARKER);
        std::fs::write(&beside, "restored\n").unwrap();
        let err = refuse_restored(&cfg, false).unwrap_err();
        assert!(err.get_ref().is_some_and(|inner| inner.is::<RefusedForGood>()), "{err}");
        assert!(err.to_string().contains(&beside.display().to_string()), "{err}");
    }

    /// Oy's tables with a node of today (its node and mesh only), and the schemas Oy registers, are release-8's
    /// murmur.toml as release-8 read it, in effect: the same voters, every table of release-8 the same kind, each stray
    /// table the same parity, and its schema exactly release-8's statements (the stray databases they made stay).
    #[test]
    fn the_lean_config_with_oys_schemas_is_release_8s() {
        let dir = tempfile::tempdir().unwrap();
        let old = murmur::Config::from_toml(&node_text(RELEASE_8, dir.path())).unwrap();
        let mut new = config(NODE, dir.path());
        register_stray(&mut new).unwrap();
        same_in_effect(&old, &new);
    }

    /// A server updated before its murmur.toml (oy-deploy update, then oy-deploy murmur): release-8's file, every
    /// table listed with its type and the stray ones' parity and schema, reads with Oy's tables as it read alone.
    #[test]
    fn a_servers_murmur_toml_of_release_8_reads_with_oys_tables() {
        let dir = tempfile::tempdir().unwrap();
        let old = murmur::Config::from_toml(&node_text(RELEASE_8, dir.path())).unwrap();
        let mut new = config(RELEASE_8, dir.path());
        register_stray(&mut new).unwrap();
        same_in_effect(&old, &new);
    }

    /// What oy-deploy writes on a server (`murmur_toml`, for the same mesh; ops/deploy/tests checks that the fixtures
    /// are what it renders): today's, Oy's lean list under `redundancy`, and release-8's, every table written out under
    /// `voters`, are one config to Murmur.
    #[test]
    fn a_servers_murmur_toml_from_oy_deploy_is_release_8s_in_effect() {
        let old =
            murmur::Config::from_toml(include_str!("../../ops/deploy/tests/fixtures/murmur-release-8-rendered.toml"))
                .unwrap();
        let mut new =
            murmur::Config::from_parts(TABLES, include_str!("../../ops/deploy/tests/fixtures/murmur-rendered.toml"))
                .unwrap();
        register_stray(&mut new).unwrap();
        same_in_effect(&old, &new);
    }

    fn same_in_effect(old: &murmur::Config, new: &murmur::Config) {
        assert_eq!(new.cluster.voters, old.cluster.voters);
        assert_eq!(old.cluster.voters, 3);
        let kind = |t: &murmur::Table| match t {
            murmur::Table::Synced {} => "synced",
            murmur::Table::Stray { .. } => "stray",
            murmur::Table::Local {} => "local",
        };
        assert_eq!(old.tables.len(), 41);
        for (name, table) in &old.tables {
            assert_eq!(kind(new.table(name)), kind(table), "{name}");
            if let murmur::Table::Stray { parity, schema } = table {
                let murmur::Table::Stray { parity: now, .. } = new.table(name) else { unreachable!() };
                assert_eq!(format!("{now:?}"), format!("{parity:?}"), "{name}");
                let ours = STRAY_SCHEMAS.iter().find(|(t, _)| t == name).map(|(_, s)| *s);
                // Release-8's statements, but for message_idx0, which a migration drops (migrations::message_idx0).
                let theirs = schema.as_deref().map(|s| s.replace(crate::db::migrations::message_idx0::CREATED_BY, ""));
                assert_eq!(ours, theirs.as_deref(), "{name}");
                assert_eq!(new.schema_source(name), Some(murmur::SchemaSource::Application));
            }
        }
        // Listed now and not then: local tables, which release-8 made local too (a table it did not list), and the two
        // stray ones of messages to several accounts, which it does not have.
        let since = ["group_message", "group_body"];
        assert!(since.iter().all(|name| kind(new.table(name)) == "stray"));
        for name in new.tables.keys().filter(|n| !old.tables.contains_key(*n) && !since.contains(&n.as_str())) {
            assert_eq!((kind(new.table(name)), kind(old.table(name))), ("local", "local"), "{name}");
        }
        assert_eq!(new.table_default, Some(murmur::TableDefault::Synced));
    }

    /// A node updated before its murmur.toml (oy-deploy update, then oy-deploy murmur): this hub on release-8's file
    /// (every table listed, the stray schemas in it, voters) starts, makes every table where that file says, and
    /// runs the stray schemas from its code, the same statements.
    #[test]
    fn a_hub_starts_on_release_8s_murmur_toml() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Store::start(config(include_str!("../tests/fixtures/murmur-release-8.toml"), dir.path()), None, true)
                .unwrap();
        crate::db::initialize(&store).unwrap();
        let tables = store.handle.tables().unwrap();
        let problems: Vec<String> = tables.iter().filter(|t| t.problem.is_some()).map(|t| t.line()).collect();
        assert!(problems.is_empty(), "{problems:#?}");
        for (name, _) in STRAY_SCHEMAS {
            let table = tables.iter().find(|t| t.name == name).unwrap();
            assert_eq!(
                table.line(),
                format!("{name}: stray (listed, stray.db), parity 2 nodes in 2 zones, schema application")
            );
        }
    }

    /// A stray.db made before keeps no message_idx0 after a start (migrations::message_idx0); a new one never had it.
    #[test]
    fn a_start_drops_message_idx0() {
        let dir = tempfile::tempdir().unwrap();
        let index = |dir: &std::path::Path| {
            rusqlite::Connection::open(dir.join("data/stray.db"))
                .unwrap()
                .prepare("SELECT 1 FROM sqlite_schema WHERE type='index' AND name='message_idx0'")
                .unwrap()
                .exists([])
                .unwrap()
        };
        // A node starts again at the address it was admitted at.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let config = || {
            let mut cfg = config(NODE, dir.path());
            cfg.node.listen = format!("127.0.0.1:{port}").parse().unwrap();
            cfg
        };
        let store = Store::start(config(), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        drop(store);
        assert!(!index(dir.path()));
        // As an earlier release left it.
        rusqlite::Connection::open(dir.path().join("data/stray.db"))
            .unwrap()
            .execute_batch(crate::db::migrations::message_idx0::CREATED_BY)
            .unwrap();
        assert!(index(dir.path()));
        let store = Store::start(config(), None, false).unwrap();
        crate::db::initialize(&store).unwrap();
        drop(store);
        assert!(!index(dir.path()));
    }

    /// Refused registrations noted with an address keep app, node, reason and time over a start, and no file of the node
    /// has an address of theirs left, one of a note deleted long before neither (migrations::refused_ip).
    #[test]
    fn a_start_takes_the_addresses_out_of_refused_registrations() {
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let config = || {
            let mut cfg = config(NODE, dir.path());
            cfg.node.listen = format!("127.0.0.1:{port}").parse().unwrap();
            cfg
        };
        let store = Store::start(config(), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        drop(store);
        let local = || rusqlite::Connection::open(dir.path().join("data/local.db")).unwrap();
        // As a release before left it, a thousand notes deleted since.
        let db = local();
        db.execute_batch(
            "DROP TABLE registration_refused;
             CREATE TABLE registration_refused (at INTEGER NOT NULL, ip TEXT NOT NULL, app TEXT NOT NULL,
                 node TEXT NOT NULL, reason TEXT NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 1999)
             INSERT INTO registration_refused SELECT i, '2001:db8:77::' || i, 'yo', 'hub-1', 'ip-limit' FROM n;
             DELETE FROM registration_refused WHERE at % 2 = 0;",
        )
        .unwrap();
        drop(db);
        let with_address = || {
            let mut found = Vec::new();
            for file in std::fs::read_dir(dir.path().join("data")).unwrap().map(|f| f.unwrap().path()) {
                if file.is_file() && std::fs::read(&file).unwrap().windows(13).any(|w| w == b"2001:db8:77::") {
                    found.push(file.file_name().unwrap().to_string_lossy().into_owned());
                }
            }
            found
        };
        assert!(!with_address().is_empty());
        for _ in 0..2 {
            let store = Store::start(config(), None, false).unwrap();
            crate::db::initialize(&store).unwrap();
            assert_eq!(with_address(), Vec::<String>::new(), "while it runs");
            drop(store);
            assert_eq!(with_address(), Vec::<String>::new());
            let kept: (i64, i64) = local()
                .query_row(
                    "SELECT count(*), sum(at) FROM registration_refused
                     WHERE app = 'yo' AND node = 'hub-1' AND reason = 'ip-limit'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(kept, (1000, 1_000_000));
        }
    }

    /// A murmur.toml that does not list one of Oy's stray tables as stray is refused at start, with what to do.
    #[test]
    fn a_config_without_one_of_oys_stray_tables_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let tables = TABLES.replace("blob_done      = { type = \"stray\" }\n", "");
        let mut cfg = murmur::Config::from_parts(&tables, &node_text(NODE, dir.path())).unwrap();
        let error = register_stray(&mut cfg).unwrap_err().to_string();
        assert!(error.starts_with("murmur.toml: blob_done is not a stray table here"), "{error}");
    }

    /// A statement for Murmur carries what rusqlite binds, for every type, by reference and as an option; a number
    /// SQLite cannot hold is refused by both.
    #[test]
    fn a_parameters_value_is_what_rusqlite_binds() {
        let db = Connection::open_in_memory().unwrap();
        let text = String::from("né\0e");
        let some: Option<&str> = Some("");
        let none: Option<Vec<u8>> = None;
        let value = murmur::Value::Real(-0.5);
        let all: &[&dyn Arg] = &[
            &true,
            &u8::MAX,
            &u16::MAX,
            &u32::MAX,
            &i32::MIN,
            &i64::MIN,
            &(i64::MAX as u64),
            &7usize,
            &1.5f64,
            &"text",
            &text,
            &text.as_str(),
            &[1u8, 0, 255],
            &[1u8, 0, 255].as_slice(),
            &Vec::<u8>::new(),
            &some,
            &none,
            &Some(9u64),
            &value,
            &murmur::Value::Null,
        ];
        for (i, arg) in all.iter().enumerate() {
            let bound: murmur::Value = db.query_row("SELECT ?1", params![*arg], |r| r.get(0)).unwrap();
            assert_eq!(arg.value().unwrap(), bound, "parameter {i}");
        }
        assert!(statement("SELECT ?1", params![u64::MAX]).is_err());
        assert!(db.query_row("SELECT ?1", params![u64::MAX], |r| r.get::<_, i64>(0)).is_err());
    }
}
