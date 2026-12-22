//! The operator's checks (`oy report`): each check's last result per node in the synced `ops_report`, for the admin
//! page's Problems: the nodes' backups and their off-site copy, the operator's local pull and restore test. A check
//! that failed, or whose last success is too old, shows red there. `ok`: 1 ok, 0 failed, 2 skipped (the off-site copy
//! of a node that does not lead the mesh: only the leader uploads); a skip keeps the time of the last success.

use super::Db;
use crate::murmur::params;
use crate::murmur::statement;

/// The checks there are.
pub const CHECKS: [&str; 4] = ["backup", "offsite", "pull", "restore-test"];
/// A check's result as `ops_report` keeps it (its `ok` column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Failed = 0,
    Ok = 1,
    Skipped = 2,
}

/// The most a reason may say: it is shown as it is (never a secret, a path or a host).
pub const MOST_REASON: usize = 120;

/// The table in a standalone store (`schema::upgrade`); on a mesh it comes with db/synced.sql.
pub(super) const TABLE: &str = "
CREATE TABLE IF NOT EXISTS ops_report (
    name TEXT NOT NULL,
    node TEXT NOT NULL,
    ok INTEGER NOT NULL,
    reason TEXT NOT NULL,
    at INTEGER NOT NULL,
    last_ok INTEGER,
    PRIMARY KEY (name, node)
) WITHOUT ROWID;";

/// A check's result: the last one, and the time of the last success, which a failure leaves as it was.
const REPORT: &str =
    "INSERT INTO ops_report(name,node,ok,reason,at,last_ok) VALUES(?1,?2,?3,?4,?5,CASE WHEN ?3 = 1 THEN ?5 END)
    ON CONFLICT(name,node) DO UPDATE SET ok=excluded.ok, reason=excluded.reason, at=excluded.at,
    last_ok=coalesce(excluded.last_ok, ops_report.last_ok)";

impl Db {
    /// Records a check's result for `node` (through the leader: every node's admin page shows it).
    pub async fn ops_report(
        &self,
        name: &str,
        node: &str,
        ok: Outcome,
        reason: &str,
        now: u64,
    ) -> rusqlite::Result<()> {
        let (at, ok) = (now as i64, ok as i64);
        match &self.murm {
            Some(murm) => {
                let report = statement(REPORT, params![name, node, ok, reason, at])?;
                murm.batch(vec![report]).await.map(drop).map_err(crate::murmur::sql_err)
            }
            None => self.write(|tx| tx.execute(REPORT, params![name, node, ok, reason, at]).map(drop)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failure keeps the time of the last success; a success sets it; each check of each node has its own row.
    #[test]
    fn a_failure_keeps_the_last_success() {
        let db = Db::open(":memory:").unwrap();
        let run = |f| futures_executor::block_on(f);
        let row = |name: &str, node: &str| {
            db.conn()
                .query_row(
                    "SELECT ok, reason, at, last_ok FROM ops_report WHERE name=?1 AND node=?2",
                    [name, node],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<i64>>(3)?,
                        ))
                    },
                )
                .unwrap()
        };
        run(db.ops_report("restore-test", "operator", Outcome::Failed, "export failed", 10)).unwrap();
        assert_eq!(row("restore-test", "operator"), (0, "export failed".into(), 10, None));
        run(db.ops_report("restore-test", "operator", Outcome::Ok, "", 20)).unwrap();
        run(db.ops_report("restore-test", "operator", Outcome::Failed, "decrypt failed", 30)).unwrap();
        assert_eq!(row("restore-test", "operator"), (0, "decrypt failed".into(), 30, Some(20)));
        run(db.ops_report("backup", "hub-12", Outcome::Ok, "", 40)).unwrap();
        assert_eq!(row("backup", "hub-12"), (1, String::new(), 40, Some(40)));
        // A node that does not lead skips the off-site copy: the time of its last upload stays.
        run(db.ops_report("offsite", "hub-12", Outcome::Ok, "", 50)).unwrap();
        run(db.ops_report("offsite", "hub-12", Outcome::Skipped, "follower", 60)).unwrap();
        assert_eq!(row("offsite", "hub-12"), (2, "follower".into(), 60, Some(50)));
    }
}
