//! The mesh's statistics and the apps' reports, in synced tables (synced.sql: `stat_mesh*`, `mesh_diag*`).
//!
//! Each hub counts what it takes in its own local tables, as before (`stat`, `stat_minute`, `diag`): a Yo where it
//! was taken, its ack where its device fetched it, a report where it was sent. Once a minute `flush_mesh` adds this
//! node's to the mesh's tables in one synced batch (a few on the first run), never one write per event: its counters
//! per hour as its local `stat` holds them (the hour's total, written again while the hour runs, then left), the live
//! strip's minutes, and the reports it took since (`local.diag_pending`) into the mesh's problem groups. Only rows that
//! differ from what the mesh holds for this node are written. Readers sum over the nodes. A node of an older release
//! writes none of it (its counts are missing until it runs this one); the local tables stay as they were, so a
//! rollback reads them as before.
//!
//! The devices the same way (`device_seen`): each node keeps its per-request activity local (`local.device_activity`,
//! written by `touch`) and adds a device's day, build and OHTTP day to the mesh's row only when its day is newer than
//! the row's, or its build newer on the same day: at most one write per device per day, plus its updates, whichever
//! nodes see it. The first flushes of a node add what it holds (a few hundred devices a minute), so every node has
//! every device's (`MESH_DEVICES`).
//!
//! Each user's signed requests per hour likewise (`local.stat_request` → `stat_mesh`, metric `request`, key the user's
//! id): an hour once it is over, one write per user and hour, kept `REQUEST_HOURS`; readers sum over the nodes.
use super::*;
use crate::murmur::Statement;

/// A node's counters by the hour in the mesh, then by the UTC day (`stat_mesh_day`).
pub(crate) const MESH_DAYS: u64 = 30;
/// The live strip's minutes kept in the mesh.
const MESH_MINUTES: u64 = 120;
/// Statements per synced transaction.
const PER_BATCH: usize = 400;
/// Reports from the queue per flush (a backlog takes a few minutes, never one huge entry).
const REPORTS_PER_FLUSH: i64 = 200;
/// Devices per flush (a node's first ones, from before, take a few minutes).
const DEVICES_PER_FLUSH: i64 = 500;
/// A user's signed requests per hour in the mesh (`stat_mesh`, metric `request`, key the user's id in hex): this
/// node's hours kept this long (the admin's users table reads 24).
const REQUEST_HOURS: i64 = 48;
/// This node's answer times kept in its local table (each finished hour is in the mesh's by then).
const LOCAL_HIST_HOURS: i64 = 48;

/// SQL: this node's finished hours of answer times (?2 the running hour, ?3 the oldest kept) whose mesh row differs.
pub(crate) const HIST_CHANGES: &str = "SELECT l.hour, l.kind, l.hist FROM local.stat_answer l
     LEFT JOIN stat_hist m ON m.node = ?1 AND m.hour = l.hour AND m.kind = l.kind
     WHERE l.hour < ?2 AND l.hour >= ?3 AND m.hist IS NOT l.hist";

/// SQL: this node's finished hours of requests per Cloudflare data centre (metric `colo`) whose mesh row differs.
pub(crate) const COLO_CHANGES: &str = "SELECT l.key, l.hour, l.value FROM local.stat l
     LEFT JOIN stat_mesh m ON m.node = ?1 AND m.hour = l.hour AND m.metric = 'colo' AND m.key = l.key
     WHERE l.metric = 'colo' AND l.hour < ?2 AND l.hour >= ?3 AND m.value IS NOT l.value";

/// Whether the mesh's schema has a table (one a node of a release from before has not made yet).
fn has_table(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT count(*) = 1 FROM synchronized.sqlite_schema WHERE type = 'table' AND name = ?1",
        [name],
        |r| r.get(0),
    )
}

/// SQL: this node's finished hours of requests per user (?2 the running hour, ?3 the oldest kept) whose mesh row
/// differs: each written once, after its hour.
pub(crate) const REQUEST_CHANGES: &str = "SELECT lower(hex(l.user_id)), l.hour, l.n FROM local.stat_request l
     LEFT JOIN stat_mesh m ON m.node = ?1 AND m.hour = l.hour AND m.metric = 'request' AND m.key = lower(hex(l.user_id))
     WHERE l.hour < ?2 AND l.hour >= ?3 AND m.value IS NOT l.n";

/// SQL: this node's devices whose mesh row is behind (`device_seen`): never there, an older day, or the same day with
/// an older build. The same day's OHTTP alone is not a reason (it goes with the next day's write).
pub(crate) const DEVICE_CHANGES: &str =
    "SELECT a.id, a.app, a.version, a.last_seen_at / 86400000, a.ohttp_at / 86400000
     FROM local.device_activity a LEFT JOIN synchronized.device_seen m ON m.id = a.id
     WHERE a.last_seen_at IS NOT NULL
       AND (m.id IS NULL OR a.last_seen_at / 86400000 > m.seen_day
            OR (a.last_seen_at / 86400000 = m.seen_day AND coalesce(a.app, '') > coalesce(m.app, '')))
       AND EXISTS (SELECT 1 FROM synchronized.account_device d WHERE d.id = a.id)
     ORDER BY a.id LIMIT ?1";

/// SQL: a device's row in the mesh, from one node's (`DEVICE_CHANGES`): the newer day wins with its build, the same
/// day the newer build (builds are dated, so two nodes never take turns); the latest OHTTP day stays. A row already
/// ahead (another node's, written meanwhile) is left as it is.
pub(crate) const DEVICE_UPSERT: &str = "INSERT INTO device_seen(id,app,version,seen_day,ohttp_day) VALUES(?1,?2,?3,?4,?5)
     ON CONFLICT(id) DO UPDATE SET
       app = CASE WHEN excluded.app IS NOT NULL AND (excluded.seen_day > seen_day OR excluded.app > coalesce(app, ''))
             THEN excluded.app ELSE app END,
       version = CASE WHEN excluded.app IS NOT NULL AND (excluded.seen_day > seen_day OR excluded.app > coalesce(app, ''))
                 THEN excluded.version ELSE version END,
       seen_day = max(seen_day, excluded.seen_day),
       ohttp_day = CASE WHEN ohttp_day IS NULL OR excluded.ohttp_day > ohttp_day THEN excluded.ohttp_day ELSE ohttp_day END
     WHERE excluded.seen_day > seen_day OR coalesce(excluded.app, '') > coalesce(app, '')";

/// SQL: the devices as the mesh knows them, in place of `account_device` where it counts them for the operator
/// (`sample_levels`; the admin page reads the same): last seen, build, version and OHTTP from whichever is newer, this
/// node's own activity or the mesh's row (its day's start), else the synced row's.
pub(crate) const MESH_DEVICES: &str = "(SELECT d.id, d.user_id,
       max(coalesce(a.last_seen_at, 0), coalesce(m.seen_day * 86400000, 0), coalesce(d.last_seen_at, 0)) AS last_seen_at,
       CASE WHEN m.app IS NOT NULL AND (a.app IS NULL OR a.last_seen_at IS NULL OR m.seen_day > a.last_seen_at / 86400000
            OR (m.seen_day = a.last_seen_at / 86400000 AND m.app >= a.app)) THEN m.app ELSE coalesce(a.app, d.app) END AS app,
       CASE WHEN m.app IS NOT NULL AND (a.app IS NULL OR a.last_seen_at IS NULL OR m.seen_day > a.last_seen_at / 86400000
            OR (m.seen_day = a.last_seen_at / 86400000 AND m.app >= a.app)) THEN m.version
            WHEN a.app IS NOT NULL THEN a.version ELSE d.version END AS version,
       nullif(max(coalesce(a.ohttp_at, 0), coalesce(m.ohttp_day * 86400000, 0), coalesce(d.ohttp_at, 0)), 0) AS ohttp_at
     FROM synchronized.account_device d LEFT JOIN local.device_activity a ON a.id = d.id
     LEFT JOIN synchronized.device_seen m ON m.id = d.id)";

/// SQL: whether a local `stat` row (alias `l`) is a counter (the hub's events, the 5xx by reason, the bots' media, the
/// round trips, deliveries, the reports per kind): what the nodes add up. Not the levels (an hour's sample of synced or held
/// data: the same or a share on every node), nor a group's reports per hour (`diag`, by its local id; see `flush_mesh`).
fn counters(alias: &str) -> String {
    let kinds: Vec<String> =
        crate::Event::KINDS.iter().chain(["deliveries"].iter()).map(|k| format!("'{k}'")).collect();
    format!(
        "{a}.key = '' AND ({a}.metric IN ({}) OR {a}.metric GLOB 'bot-media:*' OR {a}.metric GLOB 'rtt-*' \
         OR {a}.metric GLOB 'http-5xx:*' \
         OR {a}.metric GLOB 'diagnostics:*')",
        kinds.join(","),
        a = alias
    )
}

/// Whether the mesh has `device_seen` (`conn`: the hub's, its lock held).
fn upsert_hour(node: &str, metric: &str, key: &str, hour: i64, value: i64) -> rusqlite::Result<Statement> {
    statement(
        "INSERT INTO stat_mesh(node,hour,metric,key,value) VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(node,hour,metric,key) DO UPDATE SET value=excluded.value",
        params![node, hour, metric, key, value],
    )
}

/// What one flush found to write.
#[derive(Default)]
struct Flush {
    statements: Vec<Statement>,
    /// The queue's reports written by it (deleted here once committed).
    reports_through: Option<i64>,
}

impl Db {
    /// This node's counters, minutes and reports into the mesh's tables (see the module). `full` (at start and every
    /// hour): the last `MESH_DAYS` days by the hour, the days before by the day, and on the leader the groups past their
    /// time; else the last two hours. Returns the rows
    /// written. Standalone, or before the mesh's schema has the tables: nothing.
    pub async fn flush_mesh(&self, now: u64, full: bool) -> rusqlite::Result<usize> {
        let Some(m) = &self.murm else { return Ok(0) };
        if !self.has_mesh_tables()? {
            return Ok(0);
        }
        let node = m.node_id().to_owned();
        let flush = self.mesh_rows(&node, now, full)?;
        let written = flush.statements.len();
        for chunk in flush.statements.chunks(PER_BATCH) {
            m.batch(chunk.to_vec()).await?;
        }
        if let Some(seq) = flush.reports_through {
            self.local_write(|tx| tx.execute("DELETE FROM local.diag_pending WHERE seq <= ?1", [seq]).map(drop))?;
        }
        if full && m.handle.leader() == Some(m.handle.id()) {
            self.prune_mesh_diag(now).await?;
            self.prune_device_seen().await?;
            self.prune_requests().await?;
        }
        Ok(written)
    }

    /// The leader: the request counts of accounts that are gone (as each node's local ones go with the account).
    async fn prune_requests(&self) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        let gone: Vec<String> = self
            .conn()
            .prepare(
                "SELECT DISTINCT key FROM stat_mesh s WHERE metric = 'request' AND NOT EXISTS
                 (SELECT 1 FROM synchronized.account a WHERE lower(hex(a.id)) = s.key) LIMIT 500",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if gone.is_empty() {
            return Ok(());
        }
        let batch = gone
            .iter()
            .map(|k| statement("DELETE FROM stat_mesh WHERE metric = 'request' AND key = ?1", params![k]))
            .collect::<Result<_, _>>()?;
        m.batch(batch).await?;
        Ok(())
    }

    /// The leader: the rows of devices that are gone (their synced row deleted) out of `device_seen`.
    async fn prune_device_seen(&self) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        let gone: Vec<Vec<u8>> = self
            .conn()
            .prepare(
                "SELECT s.id FROM synchronized.device_seen s WHERE NOT EXISTS
                 (SELECT 1 FROM synchronized.account_device d WHERE d.id = s.id) LIMIT ?1",
            )?
            .query_map([DEVICES_PER_FLUSH], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if gone.is_empty() {
            return Ok(());
        }
        let batch = gone
            .iter()
            .map(|id| statement("DELETE FROM device_seen WHERE id = ?1", params![id]))
            .collect::<Result<_, _>>()?;
        m.batch(batch).await?;
        Ok(())
    }

    pub(crate) fn has_mesh_tables(&self) -> rusqlite::Result<bool> {
        self.conn().query_row(
            "SELECT count(*) = 3 FROM synchronized.sqlite_schema WHERE type = 'table'
             AND name IN ('stat_mesh', 'mesh_diag', 'device_seen')",
            [],
            |r| r.get(0),
        )
    }

    /// The statements of one flush, read from the local tables and the mesh's rows of this node.
    fn mesh_rows(&self, node: &str, now: u64, full: bool) -> rusqlite::Result<Flush> {
        let conn = self.conn();
        let hour = (now / HOUR_MS) as i64;
        let minute = (now / 60_000) as i64;
        let cut = (hour / 24 - MESH_DAYS as i64) * 24;
        let from = if full { cut } else { hour - 2 };
        let mut out = Flush::default();
        // Counters by the hour, those that differ from the mesh's.
        let sql = format!(
            "SELECT l.metric, l.key, l.hour, l.value FROM local.stat l LEFT JOIN stat_mesh m
             ON m.node = ?1 AND m.hour = l.hour AND m.metric = l.metric AND m.key = l.key
             WHERE {} AND l.hour >= ?2 AND m.value IS NOT l.value",
            counters("l")
        );
        let rows: Vec<(String, String, i64, i64)> = conn
            .prepare(&sql)?
            .query_map(params![node, from], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (metric, key, h, value) in rows {
            out.statements.push(upsert_hour(node, &metric, &key, h, value)?);
        }
        // A problem group's reports per hour (the Problems view's 24 hours): locally by its id, in the mesh by its
        // signature, so the nodes' add up.
        let rows: Vec<(String, i64, i64)> = conn
            .prepare(
                "SELECT d.signature, l.hour, l.value FROM local.stat l JOIN local.diag d ON l.key = CAST(d.id AS TEXT)
                 LEFT JOIN stat_mesh m ON m.node = ?1 AND m.hour = l.hour AND m.metric = 'diag' AND m.key = d.signature
                 WHERE l.metric = 'diag' AND l.hour >= ?2 AND m.value IS NOT l.value",
            )?
            .query_map(params![node, from.max(hour - 8 * 24)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (signature, h, value) in rows {
            out.statements.push(upsert_hour(node, "diag", &signature, h, value)?);
        }
        if full {
            // Before the hourly window: by the UTC day, and the node's hours there out of the mesh.
            let sql = format!(
                "SELECT d.metric, d.key, d.day, d.value FROM
                 (SELECT l.metric, l.key, l.hour / 24 AS day, sum(l.value) AS value FROM local.stat l
                  WHERE {} AND l.hour < ?2 GROUP BY 1, 2, 3) d
                 LEFT JOIN stat_mesh_day m ON m.node = ?1 AND m.day = d.day AND m.metric = d.metric AND m.key = d.key
                 WHERE m.value IS NOT d.value",
                counters("l")
            );
            let rows: Vec<(String, String, i64, i64)> = conn
                .prepare(&sql)?
                .query_map(params![node, cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (metric, key, day, value) in rows {
                out.statements.push(statement(
                    "INSERT INTO stat_mesh_day(node,day,metric,key,value) VALUES(?1,?2,?3,?4,?5)
                     ON CONFLICT(node,day,metric,key) DO UPDATE SET value=excluded.value",
                    params![node, day, metric, key, value],
                )?);
            }
            let old: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM stat_mesh WHERE node = ?1 AND hour < ?2)",
                params![node, cut],
                |r| r.get(0),
            )?;
            if old {
                out.statements
                    .push(statement("DELETE FROM stat_mesh WHERE node = ?1 AND hour < ?2", params![node, cut])?);
            }
        }
        // The live strip's minutes.
        let rows: Vec<(String, i64, i64)> = conn
            .prepare(
                "SELECT l.kind, l.minute, l.n FROM local.stat_minute l LEFT JOIN stat_mesh_minute m
                 ON m.node = ?1 AND m.minute = l.minute AND m.kind = l.kind
                 WHERE l.minute > ?2 AND m.n IS NOT l.n",
            )?
            .query_map(params![node, minute - MESH_MINUTES as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (kind, at, n) in rows {
            out.statements.push(statement(
                "INSERT INTO stat_mesh_minute(node,minute,kind,n) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(node,minute,kind) DO UPDATE SET n=excluded.n",
                params![node, at, kind, n],
            )?);
        }
        let stale: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM stat_mesh_minute WHERE node = ?1 AND minute <= ?2)",
            params![node, minute - MESH_MINUTES as i64],
            |r| r.get(0),
        )?;
        if stale {
            out.statements.push(statement(
                "DELETE FROM stat_mesh_minute WHERE node = ?1 AND minute <= ?2",
                params![node, minute - MESH_MINUTES as i64],
            )?);
        }
        // Each user's signed requests per hour (local.stat_request, the admin's strangers' floods): an hour once it is
        // over, one write per user and hour, whatever the requests; this node's older than REQUEST_HOURS out.
        let rows: Vec<(String, i64, i64)> = conn
            .prepare(REQUEST_CHANGES)?
            .query_map(params![node, hour, hour - REQUEST_HOURS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (user, h, n) in rows {
            out.statements.push(upsert_hour(node, "request", &user, h, n)?);
        }
        let old: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM stat_mesh WHERE node = ?1 AND metric = 'request' AND hour < ?2)",
            params![node, hour - REQUEST_HOURS],
            |r| r.get(0),
        )?;
        if old {
            out.statements.push(statement(
                "DELETE FROM stat_mesh WHERE node = ?1 AND metric = 'request' AND hour < ?2",
                params![node, hour - REQUEST_HOURS],
            )?);
        }
        // Requests per Cloudflare data centre and this node's answer times: each finished hour once (the same row
        // again only if this node counted more for it, a flush that came late), never the running one.
        let rows: Vec<(String, i64, i64)> = conn
            .prepare(COLO_CHANGES)?
            .query_map(params![node, hour, cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (colo, h, n) in rows {
            out.statements.push(upsert_hour(node, "colo", &colo, h, n)?);
        }
        if has_table(&conn, "stat_hist")? {
            let rows: Vec<(i64, String, String)> = conn
                .prepare(HIST_CHANGES)?
                .query_map(params![node, hour, hour - LOCAL_HIST_HOURS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (h, kind, hist) in rows {
                out.statements.push(statement(
                    "INSERT INTO stat_hist(node,hour,kind,hist) VALUES(?1,?2,?3,?4)
                     ON CONFLICT(node,hour,kind) DO UPDATE SET hist=excluded.hist",
                    params![node, h, kind, hist],
                )?);
            }
            if full {
                self.hist_rollup(&conn, node, cut, &mut out)?;
            }
        }
        // The devices whose mesh row is behind this node's activity.
        type Row = (Vec<u8>, Option<String>, Option<String>, i64, Option<i64>);
        let rows: Vec<Row> = conn
            .prepare(DEVICE_CHANGES)?
            .query_map([DEVICES_PER_FLUSH], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, app, version, day, ohttp) in rows {
            out.statements.push(statement(DEVICE_UPSERT, params![id, app, version, day, ohttp])?);
        }
        self.build_rows(&conn, &mut out.statements)?;
        // The reports taken since, into the mesh's groups.
        self.report_rows(&conn, &mut out)?;
        Ok(out)
    }

    /// This node's hours of answer times before `cut` by the UTC day (merged into the day's row), the hours out.
    fn hist_rollup(&self, conn: &Connection, node: &str, cut: i64, out: &mut Flush) -> rusqlite::Result<()> {
        let rows: Vec<(i64, String, String)> = conn
            .prepare("SELECT hour, kind, hist FROM stat_hist WHERE node = ?1 AND hour < ?2")?
            .query_map(params![node, cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut days: std::collections::BTreeMap<(i64, String), String> = Default::default();
        for (h, kind, hist) in rows {
            let day = days.entry((h / 24, kind)).or_default();
            *day = crate::answer_time::merge(day, &hist);
        }
        for ((day, kind), hist) in days {
            let before: Option<String> = conn
                .query_row(
                    "SELECT hist FROM stat_hist_day WHERE node = ?1 AND day = ?2 AND kind = ?3",
                    params![node, day, kind],
                    |r| r.get(0),
                )
                .optional()?;
            let all = crate::answer_time::merge(before.as_deref().unwrap_or(""), &hist);
            out.statements.push(statement(
                "INSERT INTO stat_hist_day(node,day,kind,hist) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(node,day,kind) DO UPDATE SET hist=excluded.hist",
                params![node, day, kind, all],
            )?);
        }
        out.statements.push(statement("DELETE FROM stat_hist WHERE node = ?1 AND hour < ?2", params![node, cut])?);
        Ok(())
    }

    /// This node's answer times (`answer_time::Recorder::take`) into its hour: merged with what the hour has.
    pub fn add_answer_times(&self, now: u64, times: &[(&str, String)]) -> rusqlite::Result<()> {
        let hour = (now / HOUR_MS) as i64;
        self.local_write(|tx| {
            for (kind, hist) in times {
                let before: Option<String> = tx
                    .query_row("SELECT hist FROM stat_answer WHERE hour = ?1 AND kind = ?2", params![hour, kind], |r| {
                        r.get(0)
                    })
                    .optional()?;
                let all = crate::answer_time::merge(before.as_deref().unwrap_or(""), hist);
                tx.execute(
                    "INSERT INTO stat_answer(hour, kind, hist) VALUES(?1, ?2, ?3)
                     ON CONFLICT(hour, kind) DO UPDATE SET hist = excluded.hist",
                    params![hour, kind, all],
                )?;
            }
            tx.execute("DELETE FROM stat_answer WHERE hour < ?1", [hour - LOCAL_HIST_HOURS])?;
            Ok(())
        })
    }

    /// Requests per Cloudflare data centre into this node's hour (`stat`, metric `colo`, keyed by the centre).
    pub fn count_colos(&self, now: u64, colos: &[(String, u64)]) -> rusqlite::Result<()> {
        let hour = (now / HOUR_MS) as i64;
        self.local_write(|tx| {
            let mut add = tx.prepare_cached(
                "INSERT INTO stat(metric, key, hour, value) VALUES ('colo', ?1, ?2, ?3)
                 ON CONFLICT(metric, key, hour) DO UPDATE SET value = value + excluded.value",
            )?;
            for (colo, n) in colos {
                add.execute(params![colo, hour, *n as i64])?;
            }
            Ok(())
        })
    }

    /// The queue's reports as statements: each counted once in the mesh (its uuid), into its group, its build, its
    /// install's day; a group marked done and now reported by a newer build open again (`newer_than`).
    fn report_rows(&self, conn: &Connection, out: &mut Flush) -> rusqlite::Result<()> {
        type Report =
            (i64, String, String, i64, i64, String, String, String, String, Option<String>, Option<Vec<u8>>, bool);
        let reports: Vec<Report> = conn
            .prepare(
                "SELECT seq,kind,signature,count,at,app,os,model,payload,uuid,install,expected FROM local.diag_pending
                 ORDER BY seq LIMIT ?1",
            )?
            .query_map([REPORTS_PER_FLUSH], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for (seq, kind, signature, count, at, app, os, model, payload, uuid, install, expected) in reports {
            // Unseen: no report with its uuid in the mesh yet (sent again, or to another node too: counted once).
            let unseen = if uuid.is_some() {
                "NOT EXISTS (SELECT 1 FROM mesh_diag_seen WHERE uuid = ?10)"
            } else {
                "?10 IS NULL"
            };
            out.statements.push(statement(
                &format!(
                    "INSERT INTO mesh_diag(signature,kind,count,first_seen,last_seen,app,os,model,payload,done)
                     SELECT ?1,?2,?3,?4,?4,?5,?6,?7,?8,?9 WHERE {unseen}
                     ON CONFLICT(signature) DO UPDATE SET count = count + excluded.count,
                     first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen),
                     app = CASE WHEN excluded.last_seen >= last_seen THEN excluded.app ELSE app END,
                     os = CASE WHEN excluded.last_seen >= last_seen THEN excluded.os ELSE os END,
                     model = CASE WHEN excluded.last_seen >= last_seen THEN excluded.model ELSE model END,
                     payload = CASE WHEN excluded.last_seen >= last_seen THEN excluded.payload ELSE payload END"
                ),
                params![signature, kind, count, at, app, os, model, payload, expected, uuid],
            )?);
            out.statements.push(statement(
                &format!(
                    "INSERT INTO mesh_diag_build(signature,app,count,last_seen) SELECT ?1,?2,?3,?4 WHERE {unseen}
                     ON CONFLICT(signature,app) DO UPDATE SET count = count + excluded.count,
                     last_seen = max(last_seen, excluded.last_seen)"
                ),
                params![
                    signature,
                    app,
                    count,
                    at,
                    None::<i64>,
                    None::<i64>,
                    None::<i64>,
                    None::<i64>,
                    None::<i64>,
                    uuid
                ],
            )?);
            if let Some(install) = &install {
                out.statements.push(statement(
                    &format!(
                        "INSERT INTO mesh_diag_install(signature,install,day,at) SELECT ?1,?2,?3,?4 WHERE {unseen}
                         ON CONFLICT(signature,install,day) DO UPDATE SET at = max(coalesce(at, 0), excluded.at)"
                    ),
                    params![
                        signature,
                        install,
                        at / DAY_MS as i64,
                        to_the_hour(at as u64) as i64,
                        None::<i64>,
                        None::<i64>,
                        None::<i64>,
                        None::<i64>,
                        None::<i64>,
                        uuid
                    ],
                )?);
            }
            // Done, and now reported by a newer build than any it was marked done in: open again (as `diagnostic`).
            if !expected {
                let marked: Option<Option<String>> = conn
                    .query_row(
                        "SELECT CASE WHEN done = 1 THEN done_builds END FROM mesh_diag WHERE signature = ?1",
                        [&signature],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(Some(builds)) = marked {
                    if newer_than(&app, &builds) {
                        out.statements.push(statement(
                            "UPDATE mesh_diag SET done = 0, done_at = NULL, done_builds = NULL
                             WHERE signature = ?1 AND done_builds = ?2",
                            params![signature, builds],
                        )?);
                    }
                }
            }
            if let Some(uuid) = &uuid {
                out.statements.push(statement(
                    "INSERT OR IGNORE INTO mesh_diag_seen(uuid,signature) VALUES(?1,?2)",
                    params![uuid, signature],
                )?);
            }
            out.reports_through = Some(seq);
        }
        Ok(())
    }

    /// The leader's: groups not reported for `DIAGNOSTICS_KEPT_DAYS` go, with their builds, installs and uuids, as
    /// each hub's own (`prune`).
    async fn prune_mesh_diag(&self, now: u64) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        let kept = now.saturating_sub(DIAGNOSTICS_KEPT_DAYS * DAY_MS) as i64;
        let due: bool = self.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM mesh_diag WHERE last_seen < ?1)
             OR EXISTS(SELECT 1 FROM mesh_diag_install WHERE day < ?2)",
            params![kept, kept / DAY_MS as i64],
            |r| r.get(0),
        )?;
        if !due {
            return Ok(());
        }
        let statements = vec![
            statement("DELETE FROM mesh_diag WHERE last_seen < ?1", params![kept])?,
            statement(
                "DELETE FROM mesh_diag_build WHERE signature NOT IN (SELECT signature FROM mesh_diag)",
                params![],
            )?,
            statement(
                "DELETE FROM mesh_diag_seen WHERE signature NOT IN (SELECT signature FROM mesh_diag)",
                params![],
            )?,
            statement(
                "DELETE FROM mesh_diag_install WHERE day < ?1 OR signature NOT IN (SELECT signature FROM mesh_diag)",
                params![kept / DAY_MS as i64],
            )?,
            statement(
                "DELETE FROM stat_mesh WHERE metric = 'diag' AND key NOT IN (SELECT signature FROM mesh_diag)",
                params![],
            )?,
        ];
        m.batch(statements).await?;
        Ok(())
    }

    /// The signature of this hub's own group `id`, if there is one.
    pub fn diagnostic_signature_of(&self, id: i64) -> rusqlite::Result<Option<String>> {
        self.conn().query_row("SELECT signature FROM diag WHERE id = ?1", [id], |r| r.get(0)).optional()
    }

    /// A group marked done (with the newest build per platform it came in so far, and when) or open again, by its
    /// signature, for the whole mesh; and this hub's own group of it.
    pub async fn mesh_diagnostic_done(&self, signature: &str, done: bool, now: u64) -> rusqlite::Result<bool> {
        let Some(m) = &self.murm else { return Ok(false) };
        let builds = {
            let conn = self.conn();
            let apps: Vec<String> = conn
                .prepare("SELECT app FROM mesh_diag_build WHERE signature = ?1")?
                .query_map([signature], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            done.then(|| newest_builds(apps.iter().map(String::as_str)))
        };
        let update = statement(
            "UPDATE mesh_diag SET done = ?2, done_builds = ?3, done_at = CASE WHEN ?2 THEN ?4 END WHERE signature = ?1",
            params![signature, done, builds, now as i64],
        )?;
        let changed = m.execute(update).await?.changes;
        self.local_write(|tx| {
            tx.execute(
                "UPDATE local.diag SET done = ?2, done_builds = ?3, done_at = CASE WHEN ?2 THEN ?4 END WHERE signature = ?1",
                params![signature, done, builds, now as i64],
            )
            .map(drop)
        })?;
        Ok(changed == 1)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::murmur::Store;

    /// A single-node mesh (its own leader), as `Db::configured` opens one.
    pub(in crate::db) fn mesh(dir: &std::path::Path) -> Db {
        let mut cfg: toml::Table = toml::from_str(include_str!("../../tests/fixtures/node.toml")).unwrap();
        let node = cfg["node"].as_table_mut().unwrap();
        node.insert("id".into(), "hub-0".into());
        node.insert("listen".into(), "127.0.0.1:0".into());
        node.insert("data_dir".into(), dir.join("data").to_str().unwrap().into());
        let config = murmur::Config::from_parts(crate::murmur::TABLES, &toml::to_string(&cfg).unwrap()).unwrap();
        let store = Store::start(config, None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let conn = store.read().unwrap();
        Db { murm: Some(store), conn: std::sync::Mutex::new(conn), add_devices: false, linking: Default::default() }
    }

    /// A node that counted before the mesh's tables existed (its local `stat` from earlier releases) has that past in
    /// them after its first full flush: the last `MESH_DAYS` days by the hour (`stat_mesh`), the days before by the
    /// day (`stat_mesh_day`), each as the node's own total. Flushed again, nothing is written and nothing doubles.
    #[test]
    fn a_nodes_counts_from_before_are_the_meshs_once() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path());
        let store = db.murm.as_ref().unwrap();
        let now = 1_796_464_800_000u64; // 2026-12-05 10:00 UTC
        let dec4 = (1_796_342_400_000u64 / HOUR_MS) as i64; // 2026-12-04 00:00 UTC, by the hour
        let old = dec4 - 40 * 24; // before the hourly window
        db.local_write(|tx| {
            for (metric, hour, value) in
                [("yo-out", dec4 + 3, 100), ("yo-out", dec4 + 20, 50), ("yo-out", old, 7), ("yo-out", old + 5, 2)]
            {
                tx.execute(
                    "INSERT INTO local.stat(metric,key,hour,value) VALUES(?1,'',?2,?3)",
                    params![metric, hour, value],
                )?;
            }
            Ok(())
        })
        .unwrap();
        let written = store.wait(db.flush_mesh(now, true)).unwrap();
        assert!(written >= 3, "the past written: {written}");
        let sum = |sql: &str, a: i64, b: i64| -> i64 {
            db.conn().query_row(sql, params!["hub-0", a, b], |r| r.get(0)).unwrap()
        };
        let hours = "SELECT coalesce(sum(value), 0) FROM stat_mesh WHERE node = ?1 AND metric = 'yo-out' AND hour >= ?2 AND hour < ?3";
        let days = "SELECT coalesce(sum(value), 0) FROM stat_mesh_day WHERE node = ?1 AND metric = 'yo-out' AND day >= ?2 AND day < ?3";
        assert_eq!(sum(hours, dec4, dec4 + 24), 150, "4 Dec by the hour");
        assert_eq!(sum(days, old / 24, old / 24 + 1), 9, "40 days ago by the day");
        assert_eq!(sum(hours, old, old + 24), 0, "not by the hour too");
        // Again (the next start, the next hour): every row already as the node has it.
        assert_eq!(store.wait(db.flush_mesh(now, true)).unwrap(), 0, "nothing written again");
        assert_eq!(sum(hours, dec4, dec4 + 24), 150, "nothing twice");
        assert_eq!(sum(days, old / 24, old / 24 + 1), 9, "nothing twice");
    }

    /// A mesh node samples `source:*` levels over `MESH_DEVICES` (carrying `version` from synced/local/mesh rows),
    /// and keeps those levels local (never flushed into `stat_mesh`).
    #[test]
    fn mesh_levels_sample_source_and_keep_it_local() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path());
        let store = db.murm.as_ref().unwrap();
        let now = 1_796_464_800_000u64;
        store
            .wait(store.batch(vec![
                statement(
                    "INSERT INTO account(id,account_key,created_at) VALUES(?1,?2,?3)",
                    params![vec![1u8; 16], vec![1u8; 32], now as i64],
                )
                .unwrap(),
                statement(
                    "INSERT INTO account_device(id,user_id,home_node,device_key,auth_key,push_platform,push_token,\
                     created_at,last_seen_at,app,version) \
                     VALUES(?1,?1,'hub-0',?2,?2,0,x'',?3,?3,'android/202612050000','1.0.3+fdroid')",
                    params![vec![1u8; 16], vec![1u8; 32], now as i64],
                )
                .unwrap(),
            ]))
            .unwrap();
        db.sample_levels(now, false).unwrap();
        let h = (now / HOUR_MS) as i64;
        let fdroid: i64 = db
            .conn()
            .query_row(
                "SELECT value FROM local.stat WHERE key = '' AND metric = 'source:fdroid' AND hour = ?1",
                [h],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fdroid, 1);
        store.wait(db.flush_mesh(now, true)).unwrap();
        let in_mesh: i64 = db
            .conn()
            .query_row("SELECT count(*) FROM stat_mesh WHERE metric LIKE 'source:%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(in_mesh, 0, "levels stay local");
    }
}

#[cfg(test)]
mod device_tests {
    use super::{DEVICE_CHANGES, DEVICE_UPSERT, MESH_DEVICES};
    use rusqlite::{params, Connection};

    const DAY: i64 = 86_400_000;
    const HOUR: i64 = 3_600_000;

    /// A node: its own local tables, the mesh's synced ones shared with the other nodes (one in-memory database).
    fn node(mesh: &str) -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(&format!(
            "ATTACH 'file:{mesh}?mode=memory&cache=shared' AS synchronized; ATTACH ':memory:' AS local;
             CREATE TABLE local.device_activity(id BLOB PRIMARY KEY,last_seen_at INTEGER,app TEXT,version TEXT,ohttp_at INTEGER) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS synchronized.account_device(id BLOB PRIMARY KEY, user_id BLOB, last_seen_at INTEGER,
                 app TEXT, version TEXT, ohttp_at INTEGER);
             CREATE TABLE IF NOT EXISTS synchronized.device_seen(id BLOB PRIMARY KEY, app TEXT, version TEXT,
                 seen_day INTEGER NOT NULL, ohttp_day INTEGER) WITHOUT ROWID;"
        ))
        .unwrap();
        c
    }

    /// `touch` as the hub does it (the hour; the build and version when named; OHTTP when inside).
    fn touch_v(c: &Connection, id: u8, at: i64, app: &str, version: &str, ohttp: bool) {
        c.execute(
            "INSERT INTO local.device_activity(id,last_seen_at,app,version,ohttp_at) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(id) DO UPDATE SET last_seen_at=excluded.last_seen_at, app=excluded.app, version=excluded.version,
             ohttp_at=coalesce(excluded.ohttp_at, ohttp_at)",
            params![vec![id; 16], at - at % HOUR, app, version, ohttp.then_some(at - at % HOUR)],
        )
        .unwrap();
    }

    fn touch(c: &Connection, id: u8, at: i64, app: &str, ohttp: bool) {
        touch_v(c, id, at, app, "1.0", ohttp);
    }

    type Change = (Vec<u8>, Option<String>, Option<String>, i64, Option<i64>);

    /// One flush of a node: the synced writes it makes.
    fn flush(c: &Connection) -> usize {
        let rows: Vec<Change> = c
            .prepare(DEVICE_CHANGES)
            .unwrap()
            .query_map([500], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for (id, app, version, day, ohttp) in &rows {
            c.execute(
                &DEVICE_UPSERT.replace("INTO device_seen", "INTO synchronized.device_seen"),
                params![id, app, version, day, ohttp],
            )
            .unwrap();
        }
        rows.len()
    }

    fn row(c: &Connection) -> (String, i64, Option<i64>) {
        c.query_row("SELECT app, seen_day, ohttp_day FROM synchronized.device_seen", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap()
    }

    /// Two nodes seeing one device over two days, flushing every minute: one synced write per day, plus its update;
    /// the nodes never take turns over the same day; a device without a synced row (gone) is never written.
    #[test]
    fn a_device_costs_one_synced_write_a_day_plus_its_updates() {
        let (a, b) = (node("devices_a"), node("devices_a"));
        a.execute("INSERT INTO synchronized.account_device(id, user_id) VALUES(?1, x'00')", [vec![1u8; 16]]).unwrap();
        let day = 20_792 * DAY;
        let mut writes = 0;
        let flushes = |n: usize| -> usize { (0..n).map(|_| flush(&a) + flush(&b)).sum() };
        touch(&a, 1, day + HOUR, "ios/202612010000", false);
        writes += flushes(3);
        assert_eq!(writes, 1, "seen: one write");
        touch(&a, 1, day + 5 * HOUR, "ios/202612010000", true);
        touch(&b, 1, day + 6 * HOUR, "ios/202612010000", false);
        writes += flushes(3);
        assert_eq!(writes, 1, "again the same day, through OHTTP, at another node: nothing");
        touch(&a, 1, day + 7 * HOUR, "ios/202612050000", true);
        writes += flushes(3);
        assert_eq!(writes, 2, "its update: one write");
        assert_eq!(row(&a), ("ios/202612050000".into(), 20_792, Some(20_792)), "the day's OHTTP rides along");
        touch(&b, 1, day + 8 * HOUR, "ios/202612010000", false);
        writes += flushes(5);
        assert_eq!(writes, 2, "a node with the older build that day: no turns");
        touch(&b, 1, day + DAY + HOUR, "ios/202612050000", false);
        touch(&a, 1, day + DAY + 2 * HOUR, "ios/202612050000", false);
        writes += flushes(3);
        assert_eq!(writes, 3, "the next day: one write, whichever node");
        assert_eq!(row(&b), ("ios/202612050000".into(), 20_793, Some(20_792)), "the last OHTTP day stays");
        touch(&a, 9, day + DAY, "ios/202612050000", false);
        assert_eq!(flushes(2), 0, "a device without its synced row: never");
    }

    /// What the operator counts: the mesh's day and build where this node did not see the device, this node's own
    /// where it saw it later, the synced row's (its registration) where nobody did.
    #[test]
    fn the_mesh_devices_take_the_newest_of_local_mesh_and_registration() {
        let (a, b) = (node("devices_b"), node("devices_b"));
        for id in [1u8, 2, 3] {
            a.execute(
                "INSERT INTO synchronized.account_device(id, user_id, last_seen_at, app, version) VALUES(?1, x'00', 1000, 'ios/202611010000', '1.0.0')",
                [vec![id; 16]],
            )
            .unwrap();
        }
        let day = 20_792 * DAY;
        touch_v(&a, 1, day + HOUR, "ios/202612050000", "1.0.3", true);
        touch_v(&a, 2, day - DAY, "ios/202611200000", "1.0.1", false);
        flush(&a);
        touch_v(&b, 2, day + 3 * HOUR, "android/100", "1.0.3+fdroid", false);
        type Seen = (Vec<u8>, i64, String, Option<String>, Option<i64>);
        let seen: Vec<Seen> = b
            .prepare(&format!("SELECT id, last_seen_at, app, version, ohttp_at FROM {MESH_DEVICES} ORDER BY id"))
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            seen[0],
            (vec![1; 16], day, "ios/202612050000".into(), Some("1.0.3".into()), Some(day)),
            "the mesh's, at node B"
        );
        assert_eq!(
            seen[1],
            (vec![2; 16], day + 3 * HOUR, "android/100".into(), Some("1.0.3+fdroid".into()), None),
            "B's own, later"
        );
        assert_eq!(
            seen[2],
            (vec![3; 16], 1000, "ios/202611010000".into(), Some("1.0.0".into()), None),
            "nobody's: its registration"
        );
    }
}

#[cfg(test)]
mod request_tests {
    use super::REQUEST_CHANGES;
    use rusqlite::{params, Connection};

    /// A user's requests at a node, counted every request locally: into the mesh once their hour is over, one write
    /// per user and hour however many requests; the running hour and hours past REQUEST_HOURS never.
    #[test]
    fn an_hour_of_a_users_requests_is_one_synced_write_after_it() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "ATTACH ':memory:' AS local;
             CREATE TABLE local.stat_request(user_id BLOB, hour INTEGER, n INTEGER, PRIMARY KEY(user_id, hour));
             CREATE TABLE stat_mesh(node TEXT, hour INTEGER, metric TEXT, key TEXT, value INTEGER,
                 PRIMARY KEY(node, hour, metric, key));",
        )
        .unwrap();
        let count = |hour: i64| {
            c.execute(
                "INSERT INTO local.stat_request VALUES(x'05', ?1, 1) ON CONFLICT DO UPDATE SET n = n + 1",
                [hour],
            )
            .unwrap();
        };
        let flush = |now: i64| -> usize {
            let rows: Vec<(String, i64, i64)> = c
                .prepare(REQUEST_CHANGES)
                .unwrap()
                .query_map(params!["hub-1", now, now - 48], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            for (key, hour, n) in &rows {
                c.execute(
                    "INSERT INTO stat_mesh VALUES('hub-1', ?1, 'request', ?2, ?3)
                     ON CONFLICT DO UPDATE SET value = excluded.value",
                    params![hour, key, n],
                )
                .unwrap();
            }
            rows.len()
        };
        let mut writes = 0;
        for _ in 0..500 {
            count(100);
            writes += flush(100); // every minute while the hour runs
        }
        assert_eq!(writes, 0, "the running hour: nothing");
        writes += (0..60).map(|_| flush(101)).sum::<usize>();
        assert_eq!(writes, 1, "the hour over: one write, its 500 requests");
        let value: i64 = c.query_row("SELECT value FROM stat_mesh WHERE key = '05'", [], |r| r.get(0)).unwrap();
        assert_eq!(value, 500);
        c.execute("INSERT INTO local.stat_request VALUES(x'06', 40, 3)", []).unwrap();
        assert_eq!(flush(101), 0, "older than its hours kept: never");
    }
}

#[cfg(test)]
mod hist_tests {
    use super::{COLO_CHANGES, HIST_CHANGES};
    use rusqlite::{params, Connection};

    /// A node's answer times and requests per data centre, recorded every minute of an hour: into the mesh once the
    /// hour is over, one write per kind (and per centre) whatever the requests; the running hour never.
    #[test]
    fn an_hours_answer_times_are_one_synced_write_per_kind_after_it() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "ATTACH ':memory:' AS local;
             CREATE TABLE local.stat_answer(hour INTEGER, kind TEXT, hist TEXT, PRIMARY KEY(hour, kind));
             CREATE TABLE local.stat(metric TEXT, key TEXT, hour INTEGER, value INTEGER, PRIMARY KEY(metric, key, hour));
             CREATE TABLE stat_hist(node TEXT, hour INTEGER, kind TEXT, hist TEXT, PRIMARY KEY(node, hour, kind));
             CREATE TABLE stat_mesh(node TEXT, hour INTEGER, metric TEXT, key TEXT, value INTEGER,
                 PRIMARY KEY(node, hour, metric, key));",
        )
        .unwrap();
        let minute = |hour: i64, i: u64| {
            for kind in ["send", "fetch"] {
                let before: Option<String> = c
                    .query_row(
                        "SELECT hist FROM local.stat_answer WHERE hour = ?1 AND kind = ?2",
                        params![hour, kind],
                        |r| r.get(0),
                    )
                    .ok();
                let all = crate::answer_time::merge(before.as_deref().unwrap_or(""), &format!("{}:1", 40 + i % 30));
                c.execute(
                    "INSERT INTO local.stat_answer VALUES(?1, ?2, ?3) ON CONFLICT DO UPDATE SET hist = excluded.hist",
                    params![hour, kind, all],
                )
                .unwrap();
            }
            c.execute(
                "INSERT INTO local.stat VALUES('colo', 'FRA', ?1, 3) ON CONFLICT DO UPDATE SET value = value + 3",
                [hour],
            )
            .unwrap();
        };
        let flush = |now: i64| -> usize {
            let hist: Vec<(i64, String, String)> = c
                .prepare(HIST_CHANGES)
                .unwrap()
                .query_map(params!["hub-1", now, now - 48], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            for (h, kind, text) in &hist {
                c.execute(
                    "INSERT INTO stat_hist VALUES('hub-1', ?1, ?2, ?3) ON CONFLICT DO UPDATE SET hist = excluded.hist",
                    params![h, kind, text],
                )
                .unwrap();
            }
            let colo: Vec<(String, i64, i64)> = c
                .prepare(COLO_CHANGES)
                .unwrap()
                .query_map(params!["hub-1", now, now - 720], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            for (k, h, n) in &colo {
                c.execute(
                    "INSERT INTO stat_mesh VALUES('hub-1', ?1, 'colo', ?2, ?3) ON CONFLICT DO UPDATE SET value = excluded.value",
                    params![h, k, n],
                )
                .unwrap();
            }
            hist.len() + colo.len()
        };
        let mut writes = 0;
        for i in 0..60 {
            minute(100, i);
            writes += flush(100);
        }
        assert_eq!(writes, 0, "the running hour: nothing");
        writes += (0..60).map(|_| flush(101)).sum::<usize>();
        assert_eq!(writes, 3, "the hour over: one write per kind (2) and per data centre (1)");
        let hist: String = c.query_row("SELECT hist FROM stat_hist WHERE kind = 'send'", [], |r| r.get(0)).unwrap();
        let counted: u64 = crate::answer_time::decode(&hist).iter().map(|(_, n)| n).sum();
        assert_eq!(counted, 60, "every request of the hour in its one row");
        let colo: i64 = c.query_row("SELECT value FROM stat_mesh WHERE key = 'FRA'", [], |r| r.get(0)).unwrap();
        assert_eq!(colo, 180);
    }
}
