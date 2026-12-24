//! The first build of each app's platforms that reads messages to several accounts, as the nodes' files last said it
//! (`group_first_build`): by it a hub withholds those that were made ordinary envelopes (`Store::unshare`) from an app
//! that would drop and acknowledge them, also once the section is gone from its file.
//!
//! Each node has a row of its own, so two that are configured differently do not write in turn; the highest of the present
//! members' counts. Read into memory (`Sharing::first`) before the hub serves, with every reload and every minute: no
//! fetch asks for it.
use super::*;
use crate::murmur::Statement;
use std::collections::{HashMap, HashSet};

/// One app's section: its name, and the first build of each platform.
pub(crate) type FirstBuilds = Vec<(String, Vec<(String, u64)>)>;

impl Db {
    /// Writes what this node is configured with where its rows say otherwise, and reads what the nodes were.
    pub(crate) fn note_first_builds(&self, configured: &FirstBuilds) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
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

    /// The first build of the app's `platform` that reads them, as far as the mesh knows.
    pub(crate) fn first_build(&self, app: &str, platform: &str) -> Option<u64> {
        let first = self.murm.as_ref()?.sharing.first.read().unwrap_or_else(PoisonError::into_inner);
        first.get(&(app.to_owned(), platform.to_owned())).copied()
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
}
