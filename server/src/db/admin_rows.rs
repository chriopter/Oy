//! The admin page's own rows (ops/admin), in the synced `ops_row`: the same on every node, so every node's page shows
//! the same. Each node's figures (`node`, keyed `NODE/PART`, written by that node only), the incidents (`incident`),
//! the marks on them and on feedback (`seen`, `done`), the hourly levels (`level`) and the app versions over time
//! (`version`). Written through the admin socket (`/v1/admin/ops/rows`), read from this node's copy: a node alone still
//! answers. Counts, node names, units and reasons only: no account, address or device.

use super::Db;
use crate::murmur::params;
use crate::murmur::statement;
use rusqlite::OptionalExtension;

/// The table on a standalone store (`schema::upgrade`); on a mesh it comes with db/synced.sql.
pub(super) const TABLE: &str = "
CREATE TABLE IF NOT EXISTS ops_row (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    at INTEGER NOT NULL,
    weight INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL,
    PRIMARY KEY (kind, key)
) WITHOUT ROWID;";

/// The kinds there are (`snapshot`: the collector's slow figures, computed by one node for every node's page).
pub const KINDS: [&str; 7] = ["node", "incident", "seen", "done", "level", "version", "snapshot"];
/// The most a row's body may be (JSON text), and a call's rows. A call is a request as any other: at most
/// `limits::MAX_BODY` (65 KB, `413` beyond), so each write is one small entry of the mesh's log; the page sends a larger
/// change in several and a larger value in several rows (ops/admin/rows.py, MOST_WRITE and MOST_BODY below these).
pub const MOST_BODY: usize = 48 * 1024;
pub const MOST_ROWS: usize = 500;
/// The most a key may be.
pub const MOST_KEY: usize = 96;

/// How a row is put: over what is there (`Set`), only where none is (`New`: the first writer wins), or only over a
/// lighter one (`Max`: the fuller of two nodes' copies of an hour wins).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Set,
    New,
    Max,
}

/// One change of a call to `/v1/admin/ops/rows`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Put {
        kind: String,
        key: String,
        body: String,
        mode: Mode,
        weight: i64,
    },
    Delete {
        kind: String,
        key: String,
    },
    /// The rows of a kind (whose key starts with `prefix`) written before `before`.
    Trim {
        kind: String,
        prefix: String,
        before: i64,
    },
}

const SET: &str = "INSERT INTO ops_row(kind,key,at,weight,body) VALUES(?1,?2,?3,?4,?5)
    ON CONFLICT(kind,key) DO UPDATE SET at=excluded.at, weight=excluded.weight, body=excluded.body";
const NEW: &str =
    "INSERT INTO ops_row(kind,key,at,weight,body) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(kind,key) DO NOTHING";
const MAX: &str = "INSERT INTO ops_row(kind,key,at,weight,body) VALUES(?1,?2,?3,?4,?5)
    ON CONFLICT(kind,key) DO UPDATE SET at=excluded.at, weight=excluded.weight, body=excluded.body
    WHERE excluded.weight > ops_row.weight";
const DELETE: &str = "DELETE FROM ops_row WHERE kind=?1 AND key=?2";
const TRIM: &str = "DELETE FROM ops_row WHERE kind=?1 AND substr(key, 1, length(?2)) = ?2 AND at < ?3";

/// A row as read: kind, key, when it was written, its weight and its body (JSON text).
pub type Row = (String, String, i64, i64, String);

impl Db {
    /// This node's name in the mesh (`standalone` without one): what its own `node` rows begin with.
    pub fn node_name(&self) -> String {
        self.murm.as_ref().map_or_else(|| super::STANDALONE.to_owned(), |m| m.node_id().to_owned())
    }

    /// The rows of `kinds` written at or after `since`, from this node's copy (none on a mesh whose table is not here
    /// yet: its first node of this release adds it at its start).
    pub fn admin_rows(&self, kinds: &[&str], since: i64) -> rusqlite::Result<Vec<Row>> {
        let conn = self.conn();
        if !has_table(&conn, "ops_row")? {
            return Ok(Vec::new());
        }
        let mut stmt =
            conn.prepare_cached("SELECT kind, key, at, weight, body FROM ops_row WHERE kind = ?1 AND at >= ?2")?;
        let mut out = Vec::new();
        for kind in kinds {
            let rows =
                stmt.query_map(params![kind, since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
            out.extend(rows.collect::<rusqlite::Result<Vec<Row>>>()?);
        }
        Ok(out)
    }

    /// The changes in one write (through the leader on a mesh), each put stamped `now`.
    pub async fn admin_rows_change(&self, changes: &[Change], now: u64) -> rusqlite::Result<()> {
        let now = now as i64;
        let one = |c: &Change| -> (&'static str, Vec<rusqlite::types::Value>) {
            use rusqlite::types::Value::{Integer, Text};
            match c {
                Change::Put { kind, key, body, mode, weight } => (
                    match mode {
                        Mode::Set => SET,
                        Mode::New => NEW,
                        Mode::Max => MAX,
                    },
                    vec![Text(kind.clone()), Text(key.clone()), Integer(now), Integer(*weight), Text(body.clone())],
                ),
                Change::Delete { kind, key } => (DELETE, vec![Text(kind.clone()), Text(key.clone())]),
                Change::Trim { kind, prefix, before } => {
                    (TRIM, vec![Text(kind.clone()), Text(prefix.clone()), Integer(*before)])
                }
            }
        };
        match &self.murm {
            Some(murm) => {
                let batch: rusqlite::Result<Vec<_>> = changes
                    .iter()
                    .map(|c| {
                        let (sql, args) = one(c);
                        let args: Vec<&dyn crate::murmur::Arg> =
                            args.iter().map(|a| a as &dyn crate::murmur::Arg).collect();
                        statement(sql, &args)
                    })
                    .collect();
                murm.batch(batch?).await.map(drop).map_err(crate::murmur::sql_err)
            }
            None => self.write(|tx| {
                for c in changes {
                    let (sql, args) = one(c);
                    tx.execute(sql, rusqlite::params_from_iter(args))?;
                }
                Ok(())
            }),
        }
    }

    /// The live strip's minutes of every node after `since` (the synced `stat_mesh_minute`): `[node, minute, kind, n]`.
    /// None on a store without it (standalone).
    pub fn mesh_minutes(&self, since: i64) -> rusqlite::Result<Vec<(String, i64, String, i64)>> {
        let conn = self.conn();
        if !has_table(&conn, "stat_mesh_minute")? {
            return Ok(Vec::new());
        }
        let mut stmt = conn
            .prepare_cached("SELECT node, minute, kind, n FROM stat_mesh_minute WHERE minute > ?1 ORDER BY minute")?;
        let rows = stmt.query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect()
    }
}

/// Whether any of the connection's schemas has the table (on a mesh the synced ones are an attached database's).
fn has_table(conn: &rusqlite::Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM pragma_table_list WHERE name = ?1 AND type = 'table'", [name], |_| Ok(()))
        .optional()
        .map(|found| found.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(kind: &str, key: &str, body: &str, mode: Mode, weight: i64) -> Change {
        Change::Put { kind: kind.into(), key: key.into(), body: body.into(), mode, weight }
    }

    /// Set overwrites, New keeps the first, Max keeps the heavier; a delete and a trim (by kind, key prefix and time)
    /// take only theirs.
    #[test]
    fn rows_are_put_by_their_mode_and_go_by_key_or_age() {
        let db = Db::open(":memory:").unwrap();
        let change = |c: Vec<Change>, now: u64| futures_executor::block_on(db.admin_rows_change(&c, now)).unwrap();
        let body = |kind: &str, key: &str| {
            db.admin_rows(&[kind], 0).unwrap().into_iter().find(|r| r.1 == key).map(|r| (r.4, r.3, r.2))
        };
        change(vec![put("node", "a/now", "1", Mode::Set, 0)], 10);
        change(vec![put("node", "a/now", "2", Mode::Set, 0)], 20);
        assert_eq!(body("node", "a/now"), Some(("2".into(), 0, 20)));
        change(vec![put("incident", "7", "\"x\"", Mode::New, 0)], 30);
        change(vec![put("incident", "7", "\"y\"", Mode::New, 0)], 40);
        assert_eq!(body("incident", "7"), Some(("\"x\"".into(), 0, 30)));
        change(vec![put("level", "100", "\"few\"", Mode::Max, 5)], 50);
        change(vec![put("level", "100", "\"fewer\"", Mode::Max, 3)], 60);
        assert_eq!(body("level", "100"), Some(("\"few\"".into(), 5, 50)));
        change(vec![put("level", "100", "\"more\"", Mode::Max, 9)], 70);
        assert_eq!(body("level", "100"), Some(("\"more\"".into(), 9, 70)));
        // Since: only the rows written at or after it.
        assert_eq!(db.admin_rows(&["level"], 71).unwrap().len(), 0);
        change(
            vec![
                put("node", "b/now", "3", Mode::Set, 0),
                Change::Trim { kind: "node".into(), prefix: "a/".into(), before: 75 },
                Change::Delete { kind: "incident".into(), key: "7".into() },
            ],
            80,
        );
        assert_eq!(body("node", "a/now"), None);
        assert_eq!(body("node", "b/now"), Some(("3".into(), 0, 80)));
        assert_eq!(body("incident", "7"), None);
        assert_eq!(body("level", "100").map(|b| b.0), Some("\"more\"".into()));
        assert!(db.mesh_minutes(0).unwrap().is_empty(), "standalone: none");
        assert_eq!(db.node_name(), "standalone");
    }
}
