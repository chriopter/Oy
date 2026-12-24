//! The build each device's app is known not to be below (`device_build`): what a message to several accounts may be made
//! an ordinary envelope by (`Store::unshare`), when no request is there to ask.
//!
//! A row is a floor, not the build itself. Written for the first fetch that names a build which reads those messages,
//! where they are taken; then only when a fetch names one below it, or one that reads them after one that did not. An app
//! that is updated writes nothing, nor does any other fetch.
//!
//! Never above what the device last named, but for moments:
//! - A lower build goes to the mesh at once, beside the answer; failing (no majority), with this node's next minutes
//!   until it is there. Also where the messages are not taken any more: some may still wait.
//! - A higher one goes with the batch the node commits every minute anyway (`flush_mesh`), so ten thousand devices that
//!   are new to it are a few commits, not one each. Not later than `RAISED_WITHIN`: by then the device may have named a
//!   lower one elsewhere.
//! - A device without a row that names an older build than the mesh saw it with that day (`device_seen`; put back before
//!   they were switched on, say) gets its row then, in the same way: else it would be sent more of them until the day ends.
//! - A device that names a build which does not read them is remembered for `WATCHED`: a higher one another node still
//!   had to write in that time is lowered again.
//!
//! `Hub::go_back` ends the higher ones first and waits a minute for the lower ones. A fetch waits for none of it and never
//! fails by it.
use super::*;
use crate::murmur::Statement;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const LOWER: &str = "UPDATE device_build SET build=?2 WHERE device_id=?1 AND build>?2";
/// `LOWER`, also for a device without a row.
const TELL: &str = "INSERT INTO device_build(device_id,build) SELECT id,?2 FROM account_device WHERE id=?1
    ON CONFLICT(device_id) DO UPDATE SET build=excluded.build WHERE excluded.build<build";
const RAISE: &str = "INSERT INTO device_build(device_id,build) SELECT id,?2 FROM account_device WHERE id=?1
    ON CONFLICT(device_id) DO UPDATE SET build=excluded.build WHERE excluded.build>build";
/// How long after a fetch its higher build may still be written: this node's next minute, no more.
const RAISED_WITHIN: Duration = Duration::from_secs(70);
/// How long a build that does not read them is compared with what others write: their minute and this node's.
const WATCHED: Duration = Duration::from_secs(130);

/// What devices named here, until the mesh has what it needs of it.
pub(crate) type Builds = std::sync::Mutex<HashMap<DeviceId, Named>>;

pub(crate) struct Named {
    build: i64,
    /// The first build of its platform that reads them; none where they are not taken.
    first: Option<i64>,
    at: Instant,
}

/// What is to be done of a build named `build`, the mesh having `noted`.
#[derive(Debug, PartialEq)]
enum Due {
    Lower,
    Raise,
    Watch,
    Nothing,
}

fn due(noted: Option<i64>, build: i64, first: Option<i64>) -> Due {
    match (noted, first) {
        (Some(noted), _) if noted > build => Due::Lower,
        (_, None) => Due::Nothing,
        (_, Some(first)) if build < first => Due::Watch,
        (Some(noted), Some(first)) if noted >= first => Due::Nothing,
        _ => Due::Raise,
    }
}

fn noted(conn: &Connection, device: &DeviceId) -> rusqlite::Result<Option<i64>> {
    conn.prepare_cached("SELECT build FROM device_build WHERE device_id=?1")?
        .query_row([device], |r| r.get(0))
        .optional()
}

/// Whether the mesh saw the device with a build of `first` or later, which its last fetch did not name.
fn seen_newer(conn: &Connection, device: &DeviceId, first: Option<i64>) -> rusqlite::Result<bool> {
    let Some(first) = first else { return Ok(false) };
    let seen: Option<Option<String>> =
        conn.prepare_cached("SELECT app FROM device_seen WHERE id=?1")?.query_row([device], |r| r.get(0)).optional()?;
    let seen = seen.flatten().and_then(|app| crate::config::app(&app));
    Ok(seen.is_some_and(|(_, build)| i64::try_from(build).is_ok_and(|build| build >= first)))
}

impl Db {
    /// The build a device names with a fetch (0: none), `first` the first of its platform that reads messages to several
    /// accounts, if its app is configured for them (see the module).
    pub(crate) fn note_build(&self, device: &DeviceId, build: u64, first: Option<u64>) {
        // Where there never were any nothing goes by it.
        let Some(m) = self.murm.as_ref().filter(|m| m.looks()) else { return };
        let number = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        let (build, first) = (number(build), first.map(number));
        // Not readable (a schema of before, a moment ago): as if not said, the next fetch says it again.
        let Ok(noted) = noted(&self.conn(), device) else { return };
        // Whether they are taken now is the minute's to ask (`build_rows`), not every fetch's.
        let due = due(noted, build, first);
        let mut named = m.builds_named.lock().unwrap_or_else(PoisonError::into_inner);
        if due == Due::Nothing {
            named.remove(device);
            return;
        }
        let before = named.insert(*device, Named { build, first, at: Instant::now() });
        drop(named);
        // Once at once; the same again is on its way, or goes with the minute.
        let once = before.is_none_or(|before| before.build != build);
        let tell = || due == Due::Watch && noted.is_none() && seen_newer(&self.conn(), device, first).unwrap_or(false);
        if once && (due == Due::Lower || tell()) {
            let (node, args) =
                (m.handle.clone(), [murmur::Value::Blob(device.to_vec()), murmur::Value::Integer(build)]);
            m.spawn(async move {
                if let Err(error) = node.execute_synced(TELL, &args).await {
                    eprintln!("oy: a device's older build goes with the next minute: {error}");
                }
            });
        }
    }

    /// What the mesh still has to be told of the builds named here (`flush_mesh`).
    pub(super) fn build_rows(&self, conn: &Connection, out: &mut Vec<Statement>) -> rusqlite::Result<()> {
        let Some(m) = &self.murm else { return Ok(()) };
        let mut named = m.builds_named.lock().unwrap_or_else(PoisonError::into_inner);
        if named.is_empty() {
            return Ok(());
        }
        let on = self.group_send_on_at(conn)?;
        let mut left = HashSet::new();
        for (device, one) in named.iter() {
            let noted = noted(conn, device)?;
            let (due, age) = (due(noted, one.build, one.first), one.at.elapsed());
            let sql = match due {
                Due::Watch if age < WATCHED && noted.is_none() && seen_newer(conn, device, one.first)? => TELL,
                Due::Lower => LOWER,
                Due::Raise if on && age < RAISED_WITHIN => RAISE,
                Due::Watch if age < WATCHED => {
                    left.insert(*device);
                    continue;
                }
                _ => continue,
            };
            out.push(statement(sql, params![device, one.build])?);
            // Kept until it is seen there.
            left.insert(*device);
        }
        named.retain(|device, _| left.contains(device));
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const FIRST: u64 = 7;

    fn device(n: u32) -> DeviceId {
        let mut id = [0; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    }

    /// `n` accounts with a device each, in a mesh of one that takes messages to several accounts.
    fn mesh(dir: &std::path::Path, n: u32) -> Db {
        let db = mesh_stat::tests::mesh(dir);
        let store = db.murm.as_ref().unwrap();
        db.note_features().unwrap();
        db.note_first_builds(&vec![("yo".into(), vec![("ios".into(), FIRST)])]).unwrap();
        wait(|| db.group_send_on().unwrap());
        for chunk in (0..n).collect::<Vec<_>>().chunks(1000) {
            let mut rows = Vec::new();
            for id in chunk.iter().map(|n| device(*n)) {
                rows.push(
                    statement("INSERT INTO account(id,account_key,created_at) VALUES(?1,?1,0)", params![id]).unwrap(),
                );
                rows.push(
                    statement(
                        "INSERT INTO account_device(id,user_id,home_node,device_key,auth_key,push_platform,push_token,
                         created_at,last_seen_at) VALUES(?1,?1,'hub-0',?1,?1,0,x'',0,0)",
                        params![id],
                    )
                    .unwrap(),
                );
            }
            store.wait(store.batch(rows)).unwrap();
        }
        db
    }

    /// Put back on the day the mesh saw it new, before its first row: its next fetch tells, once.
    #[test]
    fn a_device_put_back_before_it_had_a_row_gets_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path(), 4);
        let store = db.murm.as_ref().unwrap();
        let seen = |n: u32, app: &str| {
            let sql = "INSERT OR REPLACE INTO device_seen(id,app,seen_day) VALUES(?1,?2,1)";
            store.wait(store.execute(statement(sql, params![device(n), app]).unwrap())).unwrap();
        };
        seen(0, "ios/7");
        seen(1, "ios/6");
        let before = commits(&db);
        for n in 0..3 {
            for _ in 0..50 {
                db.note_build(&device(n), 6, Some(FIRST));
            }
        }
        wait(|| known(&db, 0) == Some(6));
        minute(&db);
        assert_eq!((known(&db, 1), known(&db, 2)), (None, None), "known to be old as it is, or not known at all");
        assert!(commits(&db) <= before + 2, "once, and a minute's");
        // The word that it was new comes a minute later than its fetch.
        seen(2, "ios/9");
        minute(&db);
        assert_eq!(known(&db, 2), Some(6));
        // New again.
        db.note_build(&device(0), 8, Some(FIRST));
        minute(&db);
        assert_eq!(known(&db, 0), Some(8));
    }

    fn wait(mut done: impl FnMut() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("not in five seconds");
    }

    /// The mesh's log so far, as it is on the disk (what Raft says of itself comes a moment late): what one more synced
    /// commit moves on by one.
    pub(in crate::db) fn commits(db: &Db) -> u64 {
        let sql = "SELECT file FROM pragma_database_list WHERE name='synchronized'";
        let app: String = db.conn().query_row(sql, [], |r| r.get(0)).unwrap();
        let log = Connection::open(std::path::Path::new(&app).with_file_name("synchronized.db")).unwrap();
        log.query_row("SELECT max(idx) FROM raft_log", [], |r| r.get::<_, i64>(0)).unwrap() as u64
    }

    /// One minute's batch; how many rows it wrote.
    fn minute(db: &Db) -> usize {
        db.murm.as_ref().unwrap().wait(db.flush_mesh(crate::now_ms(), false)).unwrap()
    }

    fn known(db: &Db, n: u32) -> Option<i64> {
        noted(&db.conn(), &device(n)).unwrap()
    }

    fn named(db: &Db) -> usize {
        db.murm.as_ref().unwrap().builds_named.lock().unwrap().len()
    }

    /// Written once, then for no fetch of the same build, none of a newer; for an older one at once, and one commit
    /// however often it is named.
    #[test]
    fn a_build_is_written_when_it_must_be_and_no_more() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path(), 2);
        minute(&db);
        let say = |build, times| (0..times).for_each(|_| db.note_build(&device(0), build, Some(FIRST)));
        let before = commits(&db);
        say(9, 100);
        assert_eq!((commits(&db), known(&db, 0)), (before, None), "with the minute's batch, not by itself");
        assert_eq!((minute(&db), commits(&db), known(&db, 0)), (1, before + 1, Some(9)));
        for build in [9, 12, 9] {
            say(build, 100);
            assert_eq!((minute(&db), commits(&db), known(&db, 0), named(&db)), (0, before + 1, Some(9), 0), "{build}");
        }
        say(5, 100);
        wait(|| known(&db, 0) == Some(5));
        say(5, 100);
        assert_eq!((minute(&db), commits(&db)), (0, before + 2), "a step back: one, whatever the fetches");
        say(9, 100);
        assert_eq!((minute(&db), known(&db, 0), commits(&db)), (1, Some(9), before + 3), "it reads them again");
        // One that never read them is not known, and not written.
        (0..100).for_each(|_| db.note_build(&device(1), 5, Some(FIRST)));
        assert_eq!((minute(&db), commits(&db), known(&db, 1)), (0, before + 3, None));
        // Nor one that is gone.
        db.note_build(&[0xff; 16], 9, Some(FIRST));
        minute(&db);
        assert_eq!(db.conn().query_row("SELECT count(*) FROM device_build", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        db.murm.as_ref().unwrap().wait(db.delete_account(&device(0), crate::now_ms())).unwrap().done().unwrap();
        assert_eq!(known(&db, 0), None, "its account deleted");
    }

    /// Without the app's section, or while a member does not take them, nothing is written; but what is known is lowered
    /// all the same: messages of before may still wait.
    #[test]
    fn no_build_is_written_where_the_messages_are_not_taken() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path(), 2);
        minute(&db);
        let before = commits(&db);
        for build in [9, 5, 0, 9] {
            (0..100).for_each(|_| db.note_build(&device(0), build, None));
            assert_eq!((minute(&db), commits(&db), known(&db, 0), named(&db)), (0, before, None, 0));
        }
        db.note_build(&device(0), 9, Some(FIRST));
        db.note_build(&device(1), 9, Some(FIRST));
        assert_eq!(minute(&db), 2);
        db.murm.as_ref().unwrap().sharing.go_back();
        assert!(!db.group_send_on().unwrap());
        let before = commits(&db);
        db.note_build(&device(0), 5, Some(FIRST));
        db.note_build(&device(1), 5, None);
        wait(|| (known(&db, 0), known(&db, 1)) == (Some(5), Some(5)));
        assert_eq!(commits(&db), before + 2);
        (0..100).for_each(|_| db.note_build(&device(0), 9, Some(FIRST)));
        assert_eq!((minute(&db), known(&db, 0), named(&db)), (0, Some(5), 0), "no higher one any more");
    }

    /// Ten thousand devices new to it within one minute: 25 commits, no fetch one of its own.
    #[test]
    fn ten_thousand_first_fetches_are_a_few_commits() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path(), 10_000);
        minute(&db);
        let before = commits(&db);
        (0..10_000).for_each(|n| db.note_build(&device(n), 9, Some(FIRST)));
        assert_eq!(commits(&db), before);
        assert_eq!((minute(&db), commits(&db)), (10_000, before + 25));
        assert_eq!((minute(&db), commits(&db), named(&db)), (0, before + 25, 0));
    }

    /// A higher build is not written late, and one another node wrote late does not stand: this node lowers it by what the
    /// device named here since, without another fetch.
    #[test]
    fn a_higher_build_written_late_does_not_stand() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path(), 1);
        let aged = |by: Duration| {
            let mut named = db.murm.as_ref().unwrap().builds_named.lock().unwrap();
            named.values_mut().for_each(|one| one.at = one.at.checked_sub(by).unwrap());
        };
        db.note_build(&device(0), 9, Some(FIRST));
        aged(RAISED_WITHIN);
        minute(&db);
        assert_eq!((known(&db, 0), named(&db)), (None, 0));
        // Here it names 5 while another node still has its 9 to write.
        db.note_build(&device(0), 5, Some(FIRST));
        minute(&db);
        let store = db.murm.as_ref().unwrap();
        store.wait(store.execute(statement(RAISE, params![device(0), 9]).unwrap())).unwrap();
        assert_eq!(known(&db, 0), Some(9));
        minute(&db);
        assert_eq!(known(&db, 0), Some(5));
        aged(WATCHED);
        minute(&db);
        assert_eq!(named(&db), 0, "nothing of it stays here");
    }
}
