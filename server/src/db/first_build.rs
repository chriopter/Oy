//! The first build of each app's platforms that reads messages to several accounts, as the nodes' files last said it
//! (`group_first_build`): by it a hub withholds those that were made ordinary envelopes (`Store::unshare`) from an app
//! that would drop and acknowledge them, also once the section is gone from its file.
//!
//! Each node has a row of its own, so two that are configured differently do not write in turn; the highest of the present
//! members' counts. Read into memory (`Sharing::first`) before the hub serves, with every reload and every minute: no
//! fetch asks for it.
//!
//! By the same reading a node knows whether there can be any such message at all (`Look`). Where none was ever configured
//! no fetch, acknowledgement or minute looks for one, here or at another node. The first switching on makes none late: a
//! node looks first and then says so in the mesh (`group_look`), and none is taken anywhere until every member did
//! (`Db::group_send_on`), however long one of them does not hear of it.
use super::*;
use crate::murmur::Statement;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering::SeqCst;

/// One app's section: its name, and the first build of each platform.
pub(crate) type FirstBuilds = Vec<(String, Vec<(String, u64)>)>;

impl Db {
    /// Writes what this node is configured with where its rows say otherwise, and reads what the nodes were; with it
    /// whether to look for these messages, which it says once it does.
    pub(crate) fn note_first_builds(&self, configured: &FirstBuilds) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        // "Never" only from a copy that has all the mesh confirmed: this member may have said before its last stop that
        // it looks. No leader to ask: it looks, and the next minute asks again.
        let sure = m.sharing.look.unknown() && m.wait(m.fresh()).is_ok();
        let mut rows: HashMap<(String, String, String), i64> = self
            .conn()
            .prepare("SELECT app,platform,node,build FROM group_first_build")?
            .query_map([], |r| Ok(((r.get(0)?, r.get(1)?, r.get(2)?), r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut writes: Vec<Statement> = Vec::new();
        for (app, first) in configured {
            for (platform, build) in first {
                let (own, build) = ((app.clone(), platform.clone(), m.node_id().to_owned()), *build as i64);
                if rows.insert(own, build) != Some(build) {
                    writes.push(statement(
                        "INSERT INTO group_first_build(app,platform,node,build) VALUES(?1,?2,?3,?4)
                         ON CONFLICT(app,platform,node) DO UPDATE SET build=excluded.build",
                        params![app, platform, m.node_id(), build],
                    )?);
                }
            }
        }
        let looking: HashMap<String, String> = self
            .conn()
            .prepare("SELECT node,member FROM group_look")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        // Rows here that no table tells of: the synced state was lost or put back from before, and `stray.db` was not.
        let lie = || -> rusqlite::Result<bool> {
            let sql = "SELECT EXISTS(SELECT 1 FROM stray.group_message) OR EXISTS(SELECT 1 FROM stray.group_body)";
            self.conn().query_row(sql, [], |r| r.get(0))
        };
        if !rows.is_empty() || !looking.is_empty() || (m.sharing.look.unknown() && lie()?) {
            m.sharing.look.start();
        } else if sure {
            m.sharing.look.never();
        }
        // On its way back it takes no more of them: said by not saying that it looks, for it still does, and is asked.
        let back = m.sharing.going_back();
        if back && looking.contains_key(m.node_id()) {
            writes.push(statement("DELETE FROM group_look WHERE node=?1", params![m.node_id()])?);
        }
        // Said only now that it does.
        let me = m.handle.members().into_iter().find(|x| x.name == m.node_id()).map(|x| x.id.to_string());
        if let Some(me) = me.filter(|me| !back && m.sharing.look.known() && looking.get(m.node_id()) != Some(me)) {
            writes.push(statement(
                "INSERT OR REPLACE INTO group_look(node,member) VALUES(?1,?2)",
                params![m.node_id(), me],
            )?);
        }
        // A member that is gone cannot be configured anew.
        let members: HashSet<String> = m.handle.members().into_iter().filter(|m| !m.retired).map(|m| m.name).collect();
        let mut first: HashMap<(String, String), u64> = HashMap::new();
        for ((app, platform, _), build) in rows.into_iter().filter(|((_, _, node), _)| members.contains(node)) {
            let highest = first.entry((app, platform)).or_default();
            *highest = (*highest).max(build as u64);
        }
        *m.sharing.first.write().unwrap_or_else(PoisonError::into_inner) = first;
        if !writes.is_empty() {
            m.wait(m.batch(writes))?;
        }
        Ok(())
    }

    /// Whether there can be a message to several accounts anywhere, as far as this node knows.
    pub(crate) fn looks(&self) -> bool {
        self.murm.as_ref().is_some_and(|m| m.sharing.look.looks())
    }

    /// Whether every member (retired ones not) said that it looks for them.
    pub(super) fn all_look(&self, conn: &Connection) -> rusqlite::Result<bool> {
        let Some(m) = &self.murm else { return Ok(false) };
        let mut stmt = conn.prepare_cached("SELECT 1 FROM group_look WHERE node=?1 AND member=?2")?;
        for member in m.handle.members().into_iter().filter(|m| !m.retired) {
            if !stmt.exists(params![member.name, member.id.to_string()])? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whom the mesh waits for before it takes any, by name, and why (`oy status`): the members `group_send_on` does not
    /// find.
    pub(crate) fn group_send_waits(&self) -> rusqlite::Result<Vec<(String, &'static str)>> {
        let Some(m) = &self.murm else { return Ok(Vec::new()) };
        let conn = self.conn();
        let mut looks = conn.prepare_cached("SELECT 1 FROM group_look WHERE node=?1 AND member=?2")?;
        let mut level = conn.prepare_cached("SELECT fetch_all,at FROM node_feature WHERE node=?1 AND member=?2")?;
        let since = crate::now_ms().saturating_sub(3 * 3_600_000) as i64;
        let mut waits = Vec::new();
        for member in m.handle.members().into_iter().filter(|m| !m.retired) {
            let id = member.id.to_string();
            let said = level.query_row(params![member.name, id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)));
            let said = said.optional()?;
            let has = said.is_some_and(|(level, at)| level >= LEVEL_GROUP_SEND && at >= since);
            if has && looks.exists(params![member.name, id])? {
                continue;
            }
            let why = match said {
                _ if !member.live => "away",
                Some((level, _)) if level < LEVEL_GROUP_SEND => "older release",
                _ => "not heard yet",
            };
            waits.push((member.name, why));
        }
        Ok(waits)
    }

    /// The first build of the app's `platform` that reads them, as far as the mesh knows.
    pub(crate) fn first_build(&self, app: &str, platform: &str) -> Option<u64> {
        let first = self.murm.as_ref()?.sharing.first.read().unwrap_or_else(PoisonError::into_inner);
        first.get(&(app.to_owned(), platform.to_owned())).copied()
    }
}

/// Whether this node looks for messages to several accounts (`Store::looks`): it does until it knows that there never
/// were any, and once there may be some it does until it ends.
#[derive(Default)]
pub(crate) struct Look(std::sync::atomic::AtomicU8);

const UNKNOWN: u8 = 0;
const NEVER: u8 = 1;
const KNOWN: u8 = 2;

impl Look {
    fn unknown(&self) -> bool {
        self.0.load(SeqCst) == UNKNOWN
    }

    pub(super) fn known(&self) -> bool {
        self.0.load(SeqCst) == KNOWN
    }

    pub(super) fn looks(&self) -> bool {
        self.0.load(SeqCst) != NEVER
    }

    /// They are configured somewhere, or one came here.
    pub(crate) fn start(&self) {
        self.0.store(KNOWN, SeqCst);
    }

    fn never(&self) {
        let _ = self.0.compare_exchange(UNKNOWN, NEVER, SeqCst, SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn says(app: &str, platform: &str, build: u64) -> FirstBuilds {
        vec![(app.into(), vec![(platform.into(), build)])]
    }

    fn rows(db: &Db) -> i64 {
        db.conn().query_row("SELECT count(*) FROM group_first_build", [], |r| r.get(0)).unwrap()
    }

    /// Written when it differs and not again, left when the section goes, the highest of the members' where they differ.
    #[test]
    fn the_first_build_outlives_the_section() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh_stat::tests::mesh(dir.path());
        let commits = || device_build::tests::commits(&db);
        assert_eq!(db.first_build("yo", "ios"), None);
        let before = commits();
        db.note_first_builds(&Vec::new()).unwrap();
        assert_eq!((commits(), db.first_build("yo", "ios")), (before, None));
        for _ in 0..100 {
            db.note_first_builds(&says("yo", "ios", 7)).unwrap();
        }
        assert_eq!((commits(), db.first_build("yo", "ios")), (before + 1, Some(7)), "one, however often");
        assert_eq!((db.first_build("yo", "android"), db.first_build("other", "ios")), (None, None));
        // The section gone: known still, also to a hub that starts without it.
        db.note_first_builds(&Vec::new()).unwrap();
        db.murm.as_ref().unwrap().sharing.first.write().unwrap().clear();
        db.note_first_builds(&Vec::new()).unwrap();
        assert_eq!((commits(), db.first_build("yo", "ios")), (before + 1, Some(7)));
        // Changed, up and down.
        db.note_first_builds(&says("yo", "ios", 9)).unwrap();
        db.note_first_builds(&says("yo", "ios", 8)).unwrap();
        assert_eq!((commits(), db.first_build("yo", "ios"), rows(&db)), (before + 3, Some(8), 1));
        // Another node's, no member: not counted. (Two members that differ: the mesh test.)
        let m = db.murm.as_ref().unwrap();
        let other = "INSERT INTO group_first_build VALUES('yo','ios','gone',99)";
        m.wait(m.execute(statement(other, &[]).unwrap())).unwrap();
        db.note_first_builds(&Vec::new()).unwrap();
        assert_eq!((rows(&db), db.first_build("yo", "ios")), (2, Some(8)));
    }

    /// A node looks until it knows that there never were any; from then on not, until it hears of some, and says so
    /// itself before any is taken. Rows that lie here without a word of it in the mesh are such a word.
    #[test]
    fn a_node_looks_for_them_until_it_knows_that_there_were_none() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh_stat::tests::mesh(dir.path());
        let m = db.murm.as_ref().unwrap();
        let says =
            |db: &Db| db.conn().query_row("SELECT count(*) FROM group_look", [], |r| r.get::<_, i64>(0)).unwrap();
        let fresh = || m.sharing.look.0.store(UNKNOWN, SeqCst);
        let commits = || device_build::tests::commits(&db);
        db.note_features().unwrap();
        assert!(db.looks(), "not known yet");
        // The reading fails: not known still.
        unsafe extern "C" fn stop(_: *mut std::ffi::c_void) -> std::ffi::c_int {
            1
        }
        let reading = |stop: Option<unsafe extern "C" fn(*mut std::ffi::c_void) -> std::ffi::c_int>| {
            // SAFETY: the connection is open, and `stop` uses nothing.
            unsafe { rusqlite::ffi::sqlite3_progress_handler(db.conn().handle(), 1, stop, std::ptr::null_mut()) }
        };
        reading(Some(stop));
        assert!(db.note_first_builds(&Vec::new()).is_err());
        reading(None);
        assert!(db.looks());
        let before = commits();
        for _ in 0..10 {
            db.note_first_builds(&Vec::new()).unwrap();
        }
        assert_eq!((db.looks(), says(&db), commits()), (false, 0, before), "never: nothing is written");
        assert!(!db.group_send_on().unwrap());
        // Another node's word of it: this one looks, then says so, and only then are any taken.
        let other = "INSERT INTO group_first_build VALUES('yo','ios','other',7)";
        m.wait(m.execute(statement(other, &[]).unwrap())).unwrap();
        assert!(!db.group_send_on().unwrap(), "not before this one looks");
        db.note_first_builds(&Vec::new()).unwrap();
        assert_eq!((db.looks(), says(&db), db.group_send_on().unwrap()), (true, 1, true));
        // Started again, also by another member of that name.
        fresh();
        let before = commits();
        db.note_first_builds(&Vec::new()).unwrap();
        assert_eq!((db.looks(), commits()), (true, before));
        m.wait(m.execute(statement("UPDATE group_look SET member='before'", &[]).unwrap())).unwrap();
        assert!(!db.group_send_on().unwrap());
        db.note_first_builds(&Vec::new()).unwrap();
        assert!(db.group_send_on().unwrap());
        // The synced state from before, the stray one not.
        for table in ["group_look", "group_first_build"] {
            m.wait(m.execute(statement(&format!("DELETE FROM {table} WHERE node<>''"), &[]).unwrap())).unwrap();
        }
        let row = r#"{"from_node":"hub-0","received_at":1,"body":"AA"}"#;
        let row = murmur::Row { id: "7".into(), value: row.into(), blob: None };
        m.wait(m.handle.put_stray("group_body", row, &[m.node_id()])).unwrap();
        assert_eq!((says(&db), rows(&db)), (0, 0));
        fresh();
        db.note_first_builds(&Vec::new()).unwrap();
        assert_eq!((db.looks(), says(&db)), (true, 1), "and tells the others");
    }

    /// Its own copy has none, but no leader answers whether that is all of it: it looks.
    #[test]
    fn without_a_leader_a_node_does_not_know_that_there_were_none() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh_stat::tests::mesh(dir.path());
        let m = db.murm.as_ref().unwrap();
        m.wait(m.handle.stop()).unwrap();
        assert!(m.wait(m.fresh()).is_err());
        db.note_first_builds(&Vec::new()).unwrap();
        assert!(db.looks());
    }
}
