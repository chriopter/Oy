//! One `oy group-send-back` at a time in the mesh (`Hub::go_back`): a row of `node_feature` under a name no node has.
//! Its level is this release's, so it is in no list of nodes below one, and whoever looks for a node there asks by a
//! node's name: a release before does not see it either.
//!
//! A second safeguard only, for the operator to be told: two at once lose nothing (`Store::unshare`). The times are the
//! clock of whoever writes or asks: one that is ahead takes a run for over too soon, one that was ahead as its node
//! crashed holds the others up for longer.

use super::{Db, LEVEL};
use crate::murmur::{params, sql_err, statement};
use rusqlite::OptionalExtension;

/// Instead of a node's name. (Murmur would take it for one; nobody calls a hub so.)
const ROW: &str = "!group-send-back";

/// Two at once for the tests that need them (`staged`): each node its own.
fn row(node: &str) -> String {
    if super::staged::on() {
        return format!("{ROW}-{node}");
    }
    ROW.to_owned()
}
/// How long a run holds without a word of it, more than its first wait and any pass.
const HOLDS_MS: u64 = 5 * 60_000;

/// One run: the member that does it and a number of its own.
pub(crate) struct Run(String);

impl Db {
    /// Begins one; not while another node's holds. This node's own, from before it started again, is taken over.
    pub(crate) async fn begin_way_back(&self) -> std::io::Result<Run> {
        let Some(m) = &self.murm else { return Err(std::io::Error::other("no mesh: nothing waits")) };
        let mut number = [0u8; 8];
        getrandom::fill(&mut number).map_err(std::io::Error::other)?;
        let me = m.handle.id();
        let run = Run(format!("{me}:{}", crate::blobs::hex(&number)));
        let now = crate::now_ms();
        let take = statement(
            "INSERT INTO node_feature(node,member,fetch_all,at) VALUES(?1,?2,?3,?4)
             ON CONFLICT(node) DO UPDATE SET member=excluded.member, fetch_all=excluded.fetch_all, at=excluded.at
             WHERE node_feature.at<?5 OR substr(node_feature.member,1,length(?6))=?6",
            params![row(m.node_id()), run.0, LEVEL, (now + HOLDS_MS) as i64, now as i64, format!("{me}:")],
        )
        .map_err(std::io::Error::other)?;
        if m.execute(take).await.map_err(std::io::Error::other)?.changes == 1 {
            return Ok(run);
        }
        m.fresh().await.map_err(std::io::Error::other)?;
        let (who, until) = self.way_back_of().map_err(std::io::Error::other)?.unwrap_or(("another node".into(), now));
        Err(std::io::Error::other(format!(
            "{who} is at it already: nothing done. One node at a time; if that one stopped in the middle, run it again there, or \
             here in {} s",
            until.saturating_sub(now).div_ceil(1000)
        )))
    }

    /// Says that the run goes on; the name of who has it instead.
    pub(crate) async fn keep_way_back(&self, run: &Run) -> rusqlite::Result<Option<String>> {
        let Some(m) = &self.murm else { return Ok(None) };
        let until = (crate::now_ms() + HOLDS_MS) as i64;
        let keep = statement(
            "UPDATE node_feature SET at=?1 WHERE node=?2 AND member=?3",
            params![until, row(m.node_id()), run.0],
        )?;
        if m.execute(keep).await?.changes == 1 {
            return Ok(None);
        }
        m.fresh().await?;
        Ok(Some(self.way_back_of()?.map_or("another node".into(), |(who, _)| who)))
    }

    pub(crate) async fn end_way_back(&self, run: &Run) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        let end = statement("DELETE FROM node_feature WHERE node=?1 AND member=?2", params![row(m.node_id()), run.0])?;
        m.execute(end).await.map(drop)
    }

    /// Who has it, by name, and until when.
    fn way_back_of(&self) -> rusqlite::Result<Option<(String, u64)>> {
        let sql = "SELECT member,at FROM node_feature WHERE node=?1";
        let row =
            self.conn().query_row(sql, [ROW], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).optional()?;
        let Some((member, at)) = row else { return Ok(None) };
        let id: u64 = member.split(':').next().unwrap_or_default().parse().map_err(sql_err)?;
        let members = self.murm.as_ref().map(|m| m.handle.members()).unwrap_or_default();
        let name = members.into_iter().find(|m| m.id == id).map_or(format!("member {id}, gone since,"), |m| m.name);
        Ok(Some((name, at.max(0) as u64)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::mesh_stat;

    /// One at a time; its own node takes it again, others only once it ran out; and no list of nodes has it.
    #[test]
    fn one_way_back_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh_stat::tests::mesh(dir.path());
        let m = db.murm.as_ref().unwrap();
        db.note_features().unwrap();
        let set = |sql: &str| m.wait(m.execute(statement(sql, &[]).unwrap())).unwrap().changes;
        let first = m.wait(db.begin_way_back()).unwrap();
        assert!(m.wait(db.keep_way_back(&first)).unwrap().is_none());
        // Started again in the middle.
        let second = m.wait(db.begin_way_back()).unwrap();
        assert!(m.wait(db.keep_way_back(&first)).unwrap().is_some(), "the one before is over");
        m.wait(db.end_way_back(&first)).unwrap();
        assert!(m.wait(db.keep_way_back(&second)).unwrap().is_none(), "and ends nothing of the next");
        // Another member's.
        assert_eq!(set("UPDATE node_feature SET member='7:aa' WHERE node='!group-send-back'"), 1);
        let refused = m.wait(db.begin_way_back()).err().unwrap().to_string();
        assert!(refused.contains("member 7") && refused.contains("nothing done"), "{refused}");
        assert_eq!(m.group_nodes(), [m.node_id()], "no node of a release before");
        assert!(db.all_at_level(&db.conn(), LEVEL).unwrap());
        assert_eq!(set("UPDATE node_feature SET at=1 WHERE node='!group-send-back'"), 1);
        let third = m.wait(db.begin_way_back()).unwrap();
        m.wait(db.end_way_back(&third)).unwrap();
        assert!(db.way_back_of().unwrap().is_none());
    }
}
