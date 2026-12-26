//! Backups of a running node, and the way back from one.
//!
//! `oy backup snapshot DIR`: a consistent copy of the node's data, taken while it runs: `stray.db`, `local.db` and
//! `app.db` each by `VACUUM INTO` (one read transaction per file: SQLite's own consistent copy, it never blocks the
//! writer), in that order (a message or photo whose device or account is newer than the copy of `app.db` cannot be in
//! it), then the photo files the copy of `stray.db` names (hard links where they can be, else copies). Never `node.key`
//! and never `synchronized.db` (the Raft log, the votes, the marks): a snapshot is no data dir and cannot become one
//! (it also carries the `restored-from-backup` marker, which the hub refuses).
//!
//! `oy backup synced SNAPSHOT OUT`: the off-site copy of a snapshot: its `app.db` without the one-time prekeys (EC and
//! Kyber; each device keeps its signed and last-resort prekeys, and the apps refill the one-time ones at their next
//! start), compacted, with the manifest and the marker; no `stray.db`, `local.db` or photos. The snapshot is untouched.
//!
//! `oy backup export SNAPSHOT OUT`: the snapshot as a schema-12 store (`OUT/yo-hub.sqlite`, `OUT/blobs/`), read only,
//! nothing started. A snapshot of the synced state only (`app.db` without `stray.db` and `local.db`: the off-site copy)
//! exports its accounts, devices, names, groups and the rest of the synced tables; no envelopes, no photos. `oy migrate --from OUT/yo-hub.sqlite` makes a new first node from it: a new key, a new mesh.
//! That is the only way back (Murmur: a restored data dir never rejoins as the old node).
use crate::blobs::hex;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use sha2::Digest;
use std::{error::Error, fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The node's databases a snapshot keeps, in the order they are copied.
pub const FILES: [&str; 3] = ["stray.db", "local.db", "app.db"];

/// What a snapshot holds, also written as `manifest.json` beside it.
#[derive(Debug, serde::Serialize)]
pub struct Summary {
    pub node: String,
    pub taken_at_ms: u64,
    pub version: String,
    pub accounts: i64,
    pub messages: i64,
    pub blobs: i64,
    /// Photos the copy names whose file was gone by the time it was linked (fetched or expired meanwhile).
    pub blobs_missing: Vec<String>,
}

fn read_only(path: &Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The live photos of a copy of `stray.db`: (key, slot: the file's name in the data dir's `blobs/`).
fn blob_records(stray: &Connection) -> rusqlite::Result<Vec<(String, i64)>> {
    stray
        .prepare(
            "SELECT b.id, r.slot FROM message_blob b
             JOIN records r ON r.id = 'message_blob' || char(0) || b.id
             WHERE r.blob = 1 AND r.deleted IS NULL ORDER BY r.slot",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// Takes a snapshot of the running node of `node_config` (its `murmur.toml`) into `out`, which must not exist.
pub fn snapshot(node_config: &Path, out: &Path, version: &str) -> Result<Summary> {
    let cfg = crate::murmur::load_config(node_config)?;
    let data = cfg.node.data_dir;
    if !data.join("synchronized.db").exists() {
        return Err(format!("{}: no node data here", data.display()).into());
    }
    if out.try_exists()? {
        return Err(format!("{}: exists; a snapshot goes into a new directory", out.display()).into());
    }
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new().prefix(".oy-snapshot-").tempdir_in(parent)?;
    let taken_at_ms = now_ms();
    // The envelopes in `append.db` first: from there they go to `stray.db` only, so none is missed by both. In the copy
    // they are in its `stray.db`, as every release reads it.
    let apart = murmur::AppendRows::read(&data)?;
    for file in FILES {
        let target = stage.path().join(file);
        let target = target.to_str().ok_or("non-UTF-8 path")?;
        read_only(&data.join(file))?.execute("VACUUM INTO ?1", [target])?;
    }
    apart.into_copy(&Connection::open(stage.path().join("stray.db"))?)?;
    let stray = read_only(&stage.path().join("stray.db"))?;
    let blobs = stage.path().join("blobs");
    fs::create_dir(&blobs)?;
    let mut missing = Vec::new();
    let records = blob_records(&stray)?;
    for (key, slot) in &records {
        let (from, to) = (data.join("blobs").join(slot.to_string()), blobs.join(slot.to_string()));
        match fs::hard_link(&from, &to) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing.push(key.clone()),
            Err(_) => match fs::copy(&from, &to) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing.push(key.clone()),
                Err(e) => return Err(format!("{}: {e}", from.display()).into()),
            },
        }
    }
    let app = read_only(&stage.path().join("app.db"))?;
    let count = |db: &Connection, table: &str| db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0));
    let summary = Summary {
        node: cfg.node.id.clone(),
        taken_at_ms,
        version: version.to_owned(),
        accounts: count(&app, "account")?,
        messages: count(
            &stray,
            "message m WHERE NOT EXISTS (SELECT 1 FROM records r
             WHERE r.id = 'message' || char(0) || m.id AND r.deleted IS NOT NULL)",
        )?,
        blobs: records.len() as i64,
        blobs_missing: missing,
    };
    drop((app, stray));
    fs::write(stage.path().join("manifest.json"), serde_json::to_vec_pretty(&summary)?)?;
    // Whoever points a node's data_dir here is refused at start (exit 78): a snapshot is never a data dir.
    fs::write(
        stage.path().join(crate::murmur::RESTORED_MARKER),
        "an Oy backup snapshot: never a node's data dir; `oy backup export`, then `oy migrate` into a new node\n",
    )?;
    let stage = stage.keep();
    fs::rename(&stage, out)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(summary)
}

/// Prekey kinds the off-site copy leaves out (db.rs: 2 one-time EC, 3 one-time Kyber): handed out once, refilled by
/// the apps; most of `app.db`. The signed (0) and last-resort (1) ones stay: a session can start without the others.
pub const ONE_TIME_PREKEYS: [i64; 2] = [2, 3];

/// What `synced_only` wrote.
#[derive(Debug, serde::Serialize)]
pub struct SyncedOnly {
    pub accounts: i64,
    /// One-time prekeys left out.
    pub one_time_prekeys: i64,
    /// Signed and last-resort prekeys kept.
    pub prekeys_kept: i64,
    pub bytes: u64,
}

/// The off-site copy of `snapshot` into `out` (a new directory): `app.db` without the one-time prekeys, compacted
/// (`VACUUM INTO`), `manifest.json` and the refusal marker. Reads the snapshot only. Made in a temporary directory
/// beside `out`, deleted on any failure (it holds the whole database while it works), renamed to `out` when done.
pub fn synced_only(snapshot: &Path, out: &Path) -> Result<SyncedOnly> {
    let app = snapshot.join("app.db");
    if !app.is_file() {
        return Err(format!("{}: not a snapshot (no app.db)", snapshot.display()).into());
    }
    if out.try_exists()? {
        return Err(format!("{}: exists; the off-site copy goes into a new directory", out.display()).into());
    }
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let work = tempfile::Builder::new().prefix(".oy-synced-").tempdir_in(parent)?;
    let stage = work.path().join(".stage.db");
    fs::copy(&app, &stage)?;
    let target = work.path().join("app.db");
    let (accounts, one_time_prekeys, prekeys_kept) = {
        let db = Connection::open(&stage)?;
        db.execute_batch("PRAGMA journal_mode = DELETE")?;
        let kinds = ONE_TIME_PREKEYS.map(|k| k.to_string()).join(",");
        let one_time = db.execute(&format!("DELETE FROM account_prekey WHERE kind IN ({kinds})"), [])? as i64;
        db.execute("VACUUM INTO ?1", [target.to_str().ok_or("non-UTF-8 path")?])?;
        let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0));
        (count("SELECT count(*) FROM account")?, one_time, count("SELECT count(*) FROM account_prekey")?)
    };
    fs::remove_file(&stage)?;
    for file in ["manifest.json", crate::murmur::RESTORED_MARKER] {
        if snapshot.join(file).is_file() {
            fs::copy(snapshot.join(file), work.path().join(file))?;
        }
    }
    let bytes = fs::metadata(&target)?.len();
    fs::rename(work.keep(), out)?;
    Ok(SyncedOnly { accounts, one_time_prekeys, prekeys_kept, bytes })
}

/// The synced tables `oy migrate` imports, in its order, and the local ones.
pub(crate) const SYNCED: [&str; 15] = [
    "account",
    "account_key",
    "account_name",
    "name_reserved",
    "account_device",
    "account_device_gone",
    "account_prekey",
    "account_backup",
    "account_contact_key",
    "account_attestation",
    "account_storage",
    "account_profile",
    "grp",
    "grp_gone",
    "support",
];
const LOCAL: [&str; 7] = ["stat_request", "stat", "stat_minute", "diag", "diag_build", "diag_seen", "diag_install"];
/// Oy's own synced tables, restored where present in the snapshot (foreign-key-safe order after `SYNCED`).
pub(crate) const EXTRA_SYNCED: [&str; 23] = [
    "account_retired_key",
    "account_slot_gone",
    "account_device_removed",
    "account_device_proof",
    "account_storage_page",
    "device_gone_reason",
    "grp_change",
    "account_vault",
    "account_mailbox",
    "account_mailbox_pending",
    "account_password",
    "device_seen",
    "mesh_diag",
    "mesh_diag_build",
    "mesh_diag_install",
    "mesh_diag_seen",
    "service",
    "service_secret",
    "service_state",
    "service_state_floor",
    "service_timer",
    "push_banned",
    "ops_row",
];
/// The first builds that read messages to several accounts, a row for each node of the old mesh: `oy migrate` writes the
/// highest of each platform as the new node's own. An export makes ordinary envelopes of all that wait (`shared::each_in`),
/// and a hub that knows no first build hands those to nobody: without them, and without the section in its file, not even
/// an app that reads them would get its own before they expire.
pub(crate) const FIRST_BUILDS: &str = "group_first_build";
/// Synced tables of `db/synced.sql` left out of a restore, with why (a test holds every synced table to one list).
#[cfg(test)]
const NOT_RESTORED: [(&str, &str); 30] = [
    ("group_look", "each member writes its own once they are configured, by its member id"),
    (FIRST_BUILDS, "the highest of each platform goes along, as the new node's own"),
    ("device_build", "each device's next fetch gives it again; none: not known, which keeps"),
    ("device_takes_earlier", "each device says it again with its next fetch"),
    ("attest_challenge", "short-lived, expires"),
    ("device_link", "short-lived, expires"),
    ("account_admit", "short-lived, expires"),
    ("account_cleanup", "the export leaves out the stray rows of gone devices and accounts"),
    ("node_app", "each node writes its own at start"),
    ("node_feature", "each node writes its own at start and every hour, by its member id"),
    ("node_relay", "each node writes its own once its relay host answers, and every hour, by its member id"),
    ("node_dormant", "each node writes its own at start and every hour, by its member id"),
    ("node_number", "each node of the new mesh claims its own at start"),
    ("device_fetched", "fetches of the old mesh: the new one counts from its own start (an idle week from then)"),
    ("device_dormant", "the old mesh's sweep: the new one's counts from its own start"),
    ("device_left_out", "a note to a device; the envelopes that wait are not restored whole either"),
    ("device_push_gone", "the old mesh's push answers: a deleted app's next push says so again"),
    ("account_ip_day", "a day's counts per address bucket"),
    ("name_short_day", "a day's short names per attested device"),
    ("stat_mesh", "per node of the old mesh"),
    ("stat_mesh_day", "per node of the old mesh"),
    ("stat_mesh_minute", "per node of the old mesh"),
    ("stat_hist", "per node of the old mesh"),
    ("stat_hist_day", "per node of the old mesh"),
    ("mesh_diag_backfill", "no longer written"),
    ("ops_report", "the old mesh's checks: the new one reports its own"),
    ("service_instance", "per node of the old mesh; each new node links its own"),
    ("service_claim", "short-lived leases"),
    ("service_guard", "always empty, a write's check"),
    ("service_hook", "web calls handed to another node: seconds each"),
];

fn columns(db: &Connection, schema: &str, table: &str) -> rusqlite::Result<Vec<String>> {
    db.prepare(&format!("SELECT name FROM pragma_table_info('{table}', '{schema}')"))?
        .query_map([], |r| r.get(0))?
        .collect()
}

/// What an export wrote.
#[derive(Debug, serde::Serialize)]
pub struct Exported {
    pub accounts: i64,
    pub messages: i64,
    pub blobs: i64,
    /// Rows of the snapshot left out: messages of devices, photos of accounts no longer there, photos fetched by all.
    pub skipped: i64,
    /// The snapshot had the synced state only (`app.db`): no envelopes, photos or node-local counters to carry.
    pub synced_only: bool,
}

/// A snapshot (`snapshot`'s directory, decrypted and unpacked) as a schema-12 store in `out` (a new directory):
/// `yo-hub.sqlite` and `blobs/`, the layout `oy migrate --from out/yo-hub.sqlite` reads. Opens nothing for writing
/// in the snapshot.
pub fn export(snapshot: &Path, out: &Path) -> Result<Exported> {
    let has = |file: &str| snapshot.join(file).is_file();
    if !has("app.db") {
        return Err(format!("{}: not a snapshot (no app.db)", snapshot.display()).into());
    }
    // A whole snapshot, or the synced state alone: one of stray.db and local.db without the other is a broken one.
    let synced_only = match (has("stray.db"), has("local.db")) {
        (true, true) => false,
        (false, false) => true,
        _ => {
            return Err(
                format!("{}: not a snapshot (stray.db and local.db: both or neither)", snapshot.display()).into()
            )
        }
    };
    if out.try_exists()? {
        return Err(format!("{}: exists; an export goes into a new directory", out.display()).into());
    }
    fs::create_dir_all(out)?;
    let path = out.join("yo-hub.sqlite");
    drop(crate::db::Db::open(path.to_str().ok_or("non-UTF-8 path")?)?);
    let mut db = Connection::open(&path)?;
    // A transport file: its rows passed the node's checks once already; no trigger or key of the schema in between.
    let triggers: Vec<String> = db
        .prepare("SELECT name FROM sqlite_schema WHERE type='trigger'")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for trigger in triggers {
        db.execute_batch(&format!("DROP TRIGGER \"{trigger}\""))?;
    }
    db.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA journal_mode = DELETE;")?;
    for (name, file) in [("s", "app.db"), ("l", "local.db"), ("t", "stray.db")] {
        let uri = if synced_only && name != "s" {
            // Empty in place of the node's local and stray data: nothing of them to carry.
            "file::memory:".to_owned()
        } else {
            format!("file:{}?mode=ro&immutable=1", snapshot.join(file).to_str().ok_or("non-UTF-8 path")?)
        };
        db.execute("ATTACH DATABASE ?1 AS ?2", params![uri, name])?;
    }
    let tx = db.transaction()?;
    let copy = |schema: &str, table: &str| -> Result<()> {
        let from = columns(&tx, schema, table)?;
        if from.is_empty() {
            return Ok(()); // an older node without it
        }
        let both: Vec<_> = columns(&tx, "main", table)?.into_iter().filter(|c| from.contains(c)).collect();
        let list = both.join(",");
        let select = if table == "account_device" {
            // The device's last activity is the node's own (local.device_activity), as the hub reads it.
            let pick = |c: &str| match c {
                "last_seen_at" | "ohttp_at" | "app" => format!("coalesce(a.{c},d.{c})"),
                "version" => "CASE WHEN a.app IS NULL THEN d.version ELSE a.version END".into(),
                c => format!("d.{c}"),
            };
            let picked: Vec<_> = both.iter().map(|c| pick(c)).collect();
            let activity = if columns(&tx, "l", "device_activity")?.is_empty() {
                "(SELECT NULL AS id, NULL AS last_seen_at, NULL AS app, NULL AS version, NULL AS ohttp_at)"
            } else {
                "l.device_activity"
            };
            format!("SELECT {} FROM s.account_device d LEFT JOIN {activity} a ON a.id = d.id", picked.join(","))
        } else {
            format!("SELECT {list} FROM {schema}.{table}")
        };
        tx.execute(&format!("INSERT INTO main.{table}({list}) {select}"), [])?;
        Ok(())
    };
    for table in SYNCED {
        copy("s", table)?;
    }
    for table in LOCAL {
        copy("l", table)?;
    }
    for table in EXTRA_SYNCED.into_iter().chain([FIRST_BUILDS]) {
        let Some(sql) = tx
            .query_row("SELECT sql FROM s.sqlite_schema WHERE type='table' AND name=?1", [table], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
        else {
            continue; // an older node without it
        };
        // As the snapshot has it, every column (`Db::open` made some of them already, perhaps with fewer).
        tx.execute_batch(&format!("DROP TABLE IF EXISTS main.{table}"))?;
        tx.execute_batch(&sql)?;
        tx.execute(&format!("INSERT INTO main.{table} SELECT * FROM s.{table}"), [])?;
    }
    if synced_only {
        let accounts = tx.query_row("SELECT count(*) FROM main.account", [], |r| r.get(0))?;
        tx.commit()?;
        for name in ["s", "l", "t"] {
            db.execute("DETACH DATABASE ?1", [name])?;
        }
        db.execute_batch("PRAGMA user_version = 12")?;
        return Ok(Exported { accounts, messages: 0, blobs: 0, skipped: 0, synced_only });
    }
    // Today's uploads per user: the mesh keeps them in stray.blob_day (user ids in hex).
    tx.execute(
        "INSERT OR REPLACE INTO main.message_blob_quota(user_id,day,count,bytes)
         SELECT unhex(user_id),day,count,bytes FROM t.blob_day WHERE unhex(user_id) IS NOT NULL",
        [],
    )?;
    let mut skipped = 0;
    // Reports: the latest per (reporter, reported), of accounts still there.
    tx.execute(
        "INSERT OR REPLACE INTO main.support_report(reporter,reported_id,reason,created_at)
         SELECT unhex(reporter),unhex(reported_id),reason,created_at FROM t.support_report
         WHERE unhex(reported_id) IN (SELECT id FROM s.account) ORDER BY created_at",
        [],
    )?;
    // Waiting envelopes, each once (a node may hold copies of others'), of devices still there, ids kept.
    let mut messages = 0;
    {
        let mut rows = tx.prepare(
            "SELECT m.id, m.device, m.envelope, m.received_at FROM t.message m
             JOIN t.records r ON r.id = 'message' || char(0) || m.id
             WHERE r.deleted IS NULL ORDER BY CAST(m.id AS INTEGER)",
        )?;
        let mut insert = tx.prepare(
            "INSERT OR IGNORE INTO main.message(id,device_id,envelope,received_at)
             SELECT ?1,?2,?3,?4 WHERE ?2 IN (SELECT id FROM s.account_device)",
        )?;
        let mut q = rows.query([])?;
        while let Some(r) = q.next()? {
            let id: i64 = r.get::<_, String>(0)?.parse().map_err(|_| "message id not a number")?;
            let device = unhex_any(&r.get::<_, String>(1)?).ok_or("message device not hex")?;
            let envelope = oyip::unb64(&r.get::<_, String>(2)?).map_err(|e| format!("message {id}: {e:?}"))?;
            match insert.execute(params![id, device, envelope, r.get::<_, i64>(3)?])? {
                1 => messages += 1,
                _ => skipped += 1,
            }
        }
    }
    // Those of messages to several accounts, each as the envelope its device gets; one whose body only another node had
    // is left out.
    {
        let mut insert = tx.prepare(
            "INSERT OR IGNORE INTO main.message(id,device_id,envelope,received_at)
             SELECT ?1,?2,?3,?4 WHERE ?2 IN (SELECT id FROM s.account_device)",
        )?;
        crate::db::shared::each_in("t", &tx, |id, device, envelope, at| {
            match envelope.map(|e| insert.execute(params![id, device, e, at])).transpose()? {
                Some(1) => messages += 1,
                _ => skipped += 1,
            }
            Ok(())
        })?;
    }
    // Photos: the row, and the file where `oy migrate` looks for it (`blobs/<first byte>/<id>.<created_at>`),
    // checked against the digest Murmur kept. Fetches left: its recipients less the fetches done.
    let mut blobs = 0;
    {
        let mut rows = tx.prepare(
            "SELECT b.id, r.slot, b.user_id, b.size, b.recipients, b.created_at, r.digest,
                    (SELECT count(*) FROM t.blob_done d WHERE d.blob_id = b.id)
             FROM t.message_blob b JOIN t.records r ON r.id = 'message_blob' || char(0) || b.id
             WHERE r.blob = 1 AND r.deleted IS NULL ORDER BY r.slot",
        )?;
        let mut insert = tx.prepare(
            "INSERT INTO main.message_blob(id,user_id,size,fetches_left,created_at,fetching,ready)
             VALUES(?1,?2,?3,?4,?5,0,1)",
        )?;
        let mut accounts = tx.prepare("SELECT 1 FROM s.account WHERE id = ?1")?;
        let mut q = rows.query([])?;
        while let Some(r) = q.next()? {
            let key: String = r.get(0)?;
            let (slot, size, recipients, at, done): (i64, i64, i64, u64, i64) =
                (r.get(1)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(7)?);
            let digest: Option<Vec<u8>> = r.get(6)?;
            let id = unhex_any(&key).ok_or("photo id not hex")?;
            let user = unhex_any(&r.get::<_, String>(2)?).ok_or("photo user not hex")?;
            let file = snapshot.join("blobs").join(slot.to_string());
            if recipients - done <= 0 || !accounts.exists([&user])? || !file.exists() {
                skipped += 1;
                continue;
            }
            let bytes = fs::read(&file)?;
            if bytes.len() as i64 != size || digest.is_some_and(|d| d[..] != sha2::Sha256::digest(&bytes)[..]) {
                return Err(format!("photo {key}: its file does not match the copy's size or digest").into());
            }
            let dir = out.join("blobs").join(hex(&id[..1]));
            fs::create_dir_all(&dir)?;
            fs::write(dir.join(format!("{}.{at}", hex(&id))), &bytes)?;
            insert.execute(params![id, user, size, recipients - done, at])?;
            blobs += 1;
        }
    }
    let accounts = tx.query_row("SELECT count(*) FROM main.account", [], |r| r.get(0))?;
    tx.commit()?;
    for name in ["s", "l", "t"] {
        db.execute("DETACH DATABASE ?1", [name])?;
    }
    db.execute_batch("PRAGMA user_version = 12")?;
    Ok(Exported { accounts, messages, blobs, skipped, synced_only })
}

fn unhex_any(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len() / 2).map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::murmur::statement;
    use std::collections::BTreeSet;

    /// The restore test (dev/backup/restore-test.py) leaves out the same tables a restore does.
    #[test]
    fn the_restore_test_knows_what_is_not_restored() {
        let script = include_str!("../../dev/backup/restore-test.py");
        for (table, _) in NOT_RESTORED {
            assert!(script.contains(&format!("\"{table}\"")), "{table}: missing in restore-test.py's NOT_RESTORED");
        }
    }

    #[test]
    fn every_synced_table_is_classified_once() {
        let schema: BTreeSet<&str> = include_str!("db/synced.sql")
            .lines()
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix("CREATE TABLE IF NOT EXISTS ")?;
                rest.split(|c: char| c.is_whitespace() || c == '(').next().filter(|s| !s.is_empty())
            })
            .collect();
        let mut listed = BTreeSet::new();
        for table in SYNCED.into_iter().chain(EXTRA_SYNCED).chain(NOT_RESTORED.into_iter().map(|(t, _)| t)) {
            assert!(listed.insert(table), "table listed more than once: {table}");
        }
        let missing: Vec<_> = schema.difference(&listed).copied().collect();
        let extra: Vec<_> = listed.difference(&schema).copied().collect();
        assert!(missing.is_empty(), "synced.sql tables not in SYNCED/EXTRA_SYNCED/NOT_RESTORED: {missing:?}");
        assert!(extra.is_empty(), "listed tables not in synced.sql: {extra:?}");
    }

    /// A backup carries Oy's own synced tables into the new node: the vault's, device activity, the mesh's reports.
    #[test]
    fn snapshot_export_migrate_keeps_the_vault_and_the_other_extra_tables() {
        let dir = tempfile::tempdir().unwrap();
        let config = |id: &str, port: u16, data: &str| {
            let mut cfg: toml::Table = toml::from_str(include_str!("../tests/fixtures/node.toml")).unwrap();
            cfg["node"]["id"] = id.into();
            cfg["node"]["listen"] = format!("127.0.0.1:{port}").into();
            cfg["node"]["data_dir"] = dir.path().join(data).to_str().unwrap().into();
            let path = dir.path().join(format!("{id}.toml"));
            fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
            path
        };
        let old = config("hub-0", 0, "old");
        let store = crate::murmur::Store::start(crate::murmur::load_config(&old).unwrap(), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let rows = [
            "INSERT INTO account(id,account_key,created_at) VALUES(x'01',zeroblob(32),1)",
            "INSERT INTO account_device(id,user_id,home_node,device_key,auth_key,push_platform,push_token,created_at,last_seen_at)
             VALUES(x'03',x'01','hub-0',zeroblob(32),zeroblob(32),0,x'',1,1)",
            "INSERT INTO account_vault(user_id,serial,data,roster,identity,identity_key,updated_at)
             VALUES(x'01',7,x'aa',x'bb',x'cc',x'dd',2)",
            "INSERT INTO account_mailbox(user_id,app,kind,id,public_key,sealed_key,verifier)
             VALUES(x'01','yo',1,x'06',x'ee',x'ff',x'07')",
            "INSERT INTO account_password(device_id,hash) VALUES(x'03',x'08')",
            "INSERT INTO device_seen(id,app,version,seen_day,ohttp_day) VALUES(x'03','ios/1','1.0',20790,20789)",
            "INSERT INTO mesh_diag(signature,kind,count,first_seen,last_seen,app,os,model,payload)
             VALUES('sig','error',3,1,2,'ios/1','18.0','iPhone','{}')",
            // A column the export's own schema does not have (a later release's): the export keeps it.
            "ALTER TABLE account_vault ADD COLUMN later TEXT",
        ];
        store.wait(store.batch(rows.iter().map(|sql| statement(sql, &[]).unwrap()).collect())).unwrap();
        let snap = dir.path().join("snapshot");
        assert_eq!(snapshot(&old, &snap, "test").unwrap().accounts, 1);
        drop(store);
        let out = dir.path().join("export");
        assert_eq!(export(&snap, &out).unwrap().accounts, 1);
        let exported = read_only(&out.join("yo-hub.sqlite")).unwrap();
        assert!(columns(&exported, "main", "account_vault").unwrap().contains(&"later".to_owned()));
        drop(exported);
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        crate::migration::migrate(&out.join("yo-hub.sqlite"), &config("hub-1", port, "new"), &out.join("blobs"))
            .unwrap();

        // The new node's columns: `oy migrate` takes those of this release, the export's extra one has no place there.
        let new = dir.path().join("new/app.db");
        let all = |db: &Path, table: &str| -> Vec<Vec<rusqlite::types::Value>> {
            let list = columns(&read_only(&new).unwrap(), "main", table).unwrap().join(",");
            let db = read_only(db).unwrap();
            let mut q = db.prepare(&format!("SELECT {list} FROM {table} ORDER BY 1")).unwrap();
            let n = q.column_count();
            q.query_map([], |r| (0..n).map(|i| r.get(i)).collect()).unwrap().map(|row| row.unwrap()).collect()
        };
        for table in ["account", "account_vault", "account_mailbox", "account_password", "device_seen", "mesh_diag"] {
            let before = all(&snap.join("app.db"), table);
            assert_eq!(before.len(), 1, "{table}");
            assert_eq!(all(&new, table), before, "{table}");
        }
    }

    /// The off-site copy (`synced_only`): the synced state alone (app.db without the one-time prekeys; no stray.db,
    /// local.db or photos) makes a new first node with every account and device, each with its signed and last-resort
    /// prekeys; one of stray.db and local.db without the other is no snapshot.
    #[test]
    fn a_synced_only_snapshot_exports_and_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let config = |id: &str, port: u16, data: &str| {
            let mut cfg: toml::Table = toml::from_str(include_str!("../tests/fixtures/node.toml")).unwrap();
            cfg["node"]["id"] = id.into();
            cfg["node"]["listen"] = format!("127.0.0.1:{port}").into();
            cfg["node"]["data_dir"] = dir.path().join(data).to_str().unwrap().into();
            let path = dir.path().join(format!("{id}.toml"));
            fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
            path
        };
        let old = config("hub-0", 0, "old");
        let store = crate::murmur::Store::start(crate::murmur::load_config(&old).unwrap(), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let rows = [
            "INSERT INTO account(id,account_key,created_at) VALUES(x'01',zeroblob(32),1)",
            "INSERT INTO account_device(id,user_id,home_node,device_key,auth_key,push_platform,push_token,created_at,last_seen_at)
             VALUES(x'03',x'01','hub-0',zeroblob(32),zeroblob(32),0,x'',1,5)",
            "INSERT INTO account_vault(user_id,serial,data,roster,identity,identity_key,updated_at)
             VALUES(x'01',7,x'aa',x'bb',x'cc',x'dd',2)",
            // Signed (0), last resort (1), one-time EC (2) and Kyber (3): the off-site copy keeps 0 and 1.
            "INSERT INTO account_prekey(device_id,kind,id,key,signature) VALUES(x'03',0,1,x'10',x'20'),
             (x'03',1,2,x'11',x'21'),(x'03',2,3,x'12',x''),(x'03',2,4,x'13',x''),(x'03',3,5,x'14',x'24')",
        ];
        store.wait(store.batch(rows.iter().map(|sql| statement(sql, &[]).unwrap()).collect())).unwrap();
        let snap = dir.path().join("snapshot");
        snapshot(&old, &snap, "test").unwrap();
        drop(store);
        let half = dir.path().join("half");
        fs::create_dir(&half).unwrap();
        fs::copy(snap.join("app.db"), half.join("app.db")).unwrap();
        fs::copy(snap.join("stray.db"), half.join("stray.db")).unwrap();
        let refused = export(&half, &dir.path().join("half-out")).unwrap_err().to_string();
        assert!(refused.contains("both or neither"), "{refused}");
        // As oy-backup sends it off site.
        let off = dir.path().join("offsite");
        let made = synced_only(&snap, &off).unwrap();
        assert_eq!((made.accounts, made.one_time_prekeys, made.prekeys_kept), (1, 3, 2));
        let mut files: Vec<_> = fs::read_dir(&off).unwrap().map(|e| e.unwrap().file_name()).collect();
        files.sort();
        assert_eq!(files, ["app.db", "manifest.json", crate::murmur::RESTORED_MARKER]);
        let kinds = |db: &Path| -> Vec<i64> {
            let db = read_only(db).unwrap();
            let mut q = db.prepare("SELECT kind FROM account_prekey ORDER BY kind").unwrap();
            q.query_map([], |r| r.get(0)).unwrap().map(|k| k.unwrap()).collect()
        };
        assert_eq!(kinds(&snap.join("app.db")), [0, 1, 2, 2, 3], "the snapshot is untouched");
        assert_eq!(kinds(&off.join("app.db")), [0, 1]);
        // A snapshot whose app.db cannot be read leaves nothing behind: no OUT, no temporary copy beside it.
        let broken = dir.path().join("broken");
        fs::create_dir(&broken).unwrap();
        fs::write(broken.join("app.db"), b"not a database").unwrap();
        assert!(synced_only(&broken, &dir.path().join("broken-out")).is_err());
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".oy-synced-") || n == "broken-out")
            .collect();
        assert!(left.is_empty(), "{left:?}");
        let out = dir.path().join("export");
        let exported = export(&off, &out).unwrap();
        assert!(exported.synced_only);
        assert_eq!((exported.accounts, exported.messages, exported.blobs), (1, 0, 0));
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        crate::migration::migrate(&out.join("yo-hub.sqlite"), &config("hub-1", port, "new"), &out.join("blobs"))
            .unwrap();
        let new = read_only(&dir.path().join("new/app.db")).unwrap();
        let one = |sql: &str| new.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(one("SELECT count(*) FROM account WHERE id = x'01'"), 1);
        assert_eq!(one("SELECT count(*) FROM account_device WHERE id = x'03' AND user_id = x'01'"), 1);
        assert_eq!(one("SELECT serial FROM account_vault WHERE user_id = x'01'"), 7);
        assert_eq!(one("SELECT count(*) FROM account_device WHERE home_node = 'hub-1'"), 1);
        assert_eq!(one("SELECT count(*) FROM account_prekey WHERE device_id = x'03' AND kind IN (0, 1)"), 2);
        assert_eq!(one("SELECT count(*) FROM account_prekey WHERE kind IN (2, 3)"), 0);
        // A new first node of a free name: its number from the hub.toml beside its murmur.toml, refused without one.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let named = config("hub-fra", port, "named");
        let refused = crate::migration::migrate(&out.join("yo-hub.sqlite"), &named, &out.join("blobs")).unwrap_err();
        assert!(refused.to_string().contains("needs its node_number"), "{refused}");
        let _ = fs::remove_dir_all(dir.path().join("named"));
        fs::write(dir.path().join("hub.toml"), "node_number = 8\n").unwrap();
        crate::migration::migrate(&out.join("yo-hub.sqlite"), &named, &out.join("blobs")).unwrap();
        let new = read_only(&dir.path().join("named/app.db")).unwrap();
        let homes: i64 =
            new.query_row("SELECT count(*) FROM account_device WHERE home_node = 'hub-fra'", [], |r| r.get(0)).unwrap();
        assert_eq!(homes, 1);
    }
}
