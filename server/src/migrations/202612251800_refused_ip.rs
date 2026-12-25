//! The local table `registration_refused` without its column `ip`: a refused registration is noted by app, node, reason
//! and time. Done at the start, before Murmur opens local.db (some MB: a few ten ms). No start waits for it or fails by
//! it: a larger file is not written anew, and what could not be done now the next start does. A node of an earlier
//! release starts on the table without the column, and says in its log that it notes none. Kept while a node may come
//! from a release before 0.10.

use rusqlite::Connection;

/// The largest file written anew at a start: well under two seconds of a small server.
const REWRITTEN_MOST: u64 = 32 * 1024 * 1024;

/// Takes the column out; whatever fails is said, and keeps no hub from starting.
pub(crate) fn drop(db: &Connection) {
    if let Err(error) = drop_within(db, REWRITTEN_MOST) {
        eprintln!("oy: registration_refused changes at a later start: {error}");
    }
}

/// Empties the column, what it held overwritten (`secure_delete`); writes a file of up to `most` bytes anew, so no free
/// page is left either, and takes the write-ahead log back to nothing; then drops the column. It goes last: a start cut
/// off is made up for by the next.
fn drop_within(db: &Connection, most: u64) -> rusqlite::Result<()> {
    if !crate::db::schema::has_column(db, "registration_refused", "ip")? {
        return Ok(());
    }
    db.execute_batch("PRAGMA secure_delete = ON; UPDATE registration_refused SET ip = ''")?;
    let bytes: u64 =
        db.query_row("SELECT page_count * page_size FROM pragma_page_count, pragma_page_size", [], |r| r.get(0))?;
    // Without room for it, or held by a reader: the column goes all the same, free pages are written over in time.
    if bytes > most {
        eprintln!("oy: local.db ({bytes} bytes) is not written anew at a start");
    } else if let Err(error) = db.execute_batch("VACUUM") {
        eprintln!("oy: local.db not written anew: {error}");
    }
    db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    db.execute_batch("ALTER TABLE registration_refused DROP COLUMN ip")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn before(path: &std::path::Path) -> Connection {
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE registration_refused (at INTEGER NOT NULL, ip TEXT NOT NULL, app TEXT NOT NULL,
                 node TEXT NOT NULL, reason TEXT NOT NULL);
             INSERT INTO registration_refused VALUES (1, '2001:db8:77::1', 'yo', 'hub-1', 'ip-limit');",
        )
        .unwrap();
        db
    }

    fn columns(db: &Connection) -> String {
        db.query_row("SELECT group_concat(name) FROM pragma_table_info('registration_refused')", [], |r| r.get(0))
            .unwrap()
    }

    /// A file too large to be written anew: the column goes, the notes stay, and what it held is written over.
    #[test]
    fn a_large_file_is_not_written_anew() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.db");
        let db = before(&path);
        drop_within(&db, 0).unwrap();
        assert_eq!(columns(&db), "at,app,node,reason");
        let at: i64 = db.query_row("SELECT at FROM registration_refused", [], |r| r.get(0)).unwrap();
        assert_eq!(at, 1);
        std::mem::drop(db);
        assert!(!std::fs::read(&path).unwrap().windows(13).any(|w| w == b"2001:db8:77::"));
    }

    /// Written to by another, or full: the start goes on within its patience, and a later one does it.
    #[test]
    fn what_cannot_be_done_now_is_done_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.db");
        let db = before(&path);
        db.busy_timeout(std::time::Duration::from_millis(50)).unwrap();
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        drop(&db);
        assert_eq!(columns(&db), "at,ip,app,node,reason");
        other.execute_batch("ROLLBACK").unwrap();
        // One that reads: no room is given back yet, the column goes.
        other.execute_batch("BEGIN; SELECT count(*) FROM registration_refused").unwrap();
        drop(&db);
        assert_eq!(columns(&db), "at,app,node,reason");
        drop(&db);
    }
}
