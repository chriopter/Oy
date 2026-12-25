//! Short names per device and day (spec 2.2) in the synced `name_short_day`: a device that has taken
//! `SHORT_NAMES_PER_DEVICE` new names below `LIMITED_MIN` today, by its push token or its App Attest key, gets
//! `LIMITED_MIN` for the rest of the UTC day. Kept under a hash salted with the app and the day, never the token or the
//! key id: rows of two days never link, and only today's and yesterday's stay. A challenge whose registration was
//! refused for it is noted the same way, so the name check that names it answers the higher minimum too.
//! The client's address counts too, by its bucket of the day (`Db::account_ip_bucket`, as `account_ip_day`).
//! Push tokens the operator banned (`push_banned`, by their SHA-256) register no account.
//! Registrations refused by a limit are noted on the node that refused them (`registration_refused`, local) with app and
//! reason, never the client's address, for the operator, and deleted after `REFUSED_KEPT_DAYS` (at each note and each
//! prune).

use super::Db;
use crate::murmur::params;
use crate::murmur::statement;
use rusqlite::OptionalExtension;

/// New names below `LIMITED_MIN` one device may take per UTC day (spec 2.2).
pub const SHORT_NAMES_PER_DEVICE: u64 = 3;
/// The fewest characters for a device past its short names, until the UTC day ends.
pub const LIMITED_MIN: usize = 12;

/// The table in a standalone store (`schema::upgrade`); on a mesh it comes with db/synced.sql.
pub(super) const TABLE: &str = "
CREATE TABLE IF NOT EXISTS name_short_day (
    app TEXT NOT NULL,
    day INTEGER NOT NULL,
    key BLOB NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (app, day, key)
) WITHOUT ROWID;";

/// How long a refused registration's note stays (`registration_refused`).
pub const REFUSED_KEPT_DAYS: u64 = 7;

/// The refused registrations of a standalone store (`schema::upgrade`); on a mesh in db/local.sql.
pub(super) const REFUSED: &str = "
CREATE TABLE IF NOT EXISTS registration_refused (
    at INTEGER NOT NULL,
    app TEXT NOT NULL,
    node TEXT NOT NULL,
    reason TEXT NOT NULL
);";

/// The tables in a standalone store (`schema::upgrade`); on a mesh they come with db/synced.sql.
pub(super) const BANNED: &str = "
CREATE TABLE IF NOT EXISTS push_banned (
    hash BLOB PRIMARY KEY,
    created_at INTEGER NOT NULL
) WITHOUT ROWID;";

const ADD: &str = "INSERT INTO name_short_day(app, day, key, n) VALUES (?1, ?2, ?3, ?4)
    ON CONFLICT(app, day, key) DO UPDATE SET n = n + excluded.n";
const OLD: &str = "DELETE FROM name_short_day WHERE day < ?1";

/// What a key stands for: an App Attest key, a push token, the client's address bucket of the day
/// (`Db::account_ip_bucket`), or a challenge a registration was refused with.
#[derive(Clone, Copy)]
pub enum Short<'a> {
    Device(&'a [u8; 32]),
    Token(&'a [u8]),
    Address(i64),
    Challenge(&'a [u8]),
}

impl Short<'_> {
    /// Its key in `name_short_day` for `app` on UTC `day`: 16 bytes of a salted hash.
    fn key(self, app: &str, day: u64) -> [u8; 16] {
        let bucket;
        let (kind, id): (&str, &[u8]) = match self {
            Short::Device(key) => ("device", key),
            Short::Token(token) => ("token", token),
            Short::Address(b) => {
                bucket = b.to_be_bytes();
                ("address", &bucket)
            }
            Short::Challenge(challenge) => ("challenge", challenge),
        };
        let salt = format!("oy short names\0{app}\0{day}\0{kind}\0");
        let hash = oyip::sha256(&[salt.as_bytes(), id].concat());
        hash[..16].try_into().expect("16 of 32 bytes")
    }
}

impl Db {
    /// How many short names `what` took in `app` on UTC `day`, as this copy has it.
    pub fn short_names(&self, app: &str, what: Short<'_>, day: u64) -> rusqlite::Result<u64> {
        let n: Option<i64> = self
            .conn()
            .prepare_cached("SELECT n FROM name_short_day WHERE app = ?1 AND day = ?2 AND key = ?3")?
            .query_row(params![app, day as i64, what.key(app, day)], |r| r.get(0))
            .optional()?;
        Ok(n.unwrap_or(0).max(0) as u64)
    }

    /// `by` more short names for `what` in `app` on UTC `day` (through the leader: every node counts them); the days
    /// before yesterday go with it.
    pub async fn count_short_names(&self, app: &str, what: Short<'_>, day: u64, by: u64) -> rusqlite::Result<()> {
        let (key, day, by, old) = (what.key(app, day), day as i64, by as i64, day as i64 - 1);
        match &self.murm {
            Some(murm) => {
                let batch = vec![statement(ADD, params![app, day, key, by])?, statement(OLD, params![old])?];
                murm.batch(batch).await.map(drop).map_err(crate::murmur::sql_err)
            }
            None => self.write(|tx| {
                tx.execute(ADD, params![app, day, key, by])?;
                tx.execute(OLD, params![old]).map(drop)
            }),
        }
    }
}

impl Db {
    /// Notes a registration for `app` refused by a limit (`reason`) at this node; the notes past `REFUSED_KEPT_DAYS` go
    /// with it.
    pub fn note_refused(&self, app: &str, reason: &str, now: u64) -> rusqlite::Result<()> {
        let node = self.murm.as_ref().map_or("hub".to_owned(), |m| m.node_id().to_owned());
        let old = now.saturating_sub(REFUSED_KEPT_DAYS * super::DAY_MS) as i64;
        self.local_write(|tx| {
            tx.execute(
                "INSERT INTO registration_refused(at, app, node, reason) VALUES (?1, ?2, ?3, ?4)",
                params![now as i64, app, node, reason],
            )?;
            tx.execute("DELETE FROM registration_refused WHERE at < ?1", [old]).map(drop)
        })
    }

    /// Whether the operator banned push token `token` (`push_banned`, by its SHA-256).
    pub fn push_banned(&self, token: &[u8]) -> rusqlite::Result<bool> {
        self.conn().prepare_cached("SELECT 1 FROM push_banned WHERE hash = ?1")?.exists([oyip::sha256(token)])
    }

    /// The banned tokens' hashes, newest first.
    pub fn push_bans(&self) -> rusqlite::Result<Vec<([u8; 32], u64)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare_cached("SELECT hash, created_at FROM push_banned ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
        let rows: Vec<(Vec<u8>, i64)> = rows.collect::<rusqlite::Result<_>>()?;
        Ok(rows.into_iter().filter_map(|(h, at)| Some((h.try_into().ok()?, at.max(0) as u64))).collect())
    }

    /// The push tokens of `user`'s devices, by their SHA-256 (the admin bans a squatter's token by its account).
    pub fn push_token_hashes(&self, user: &oyip::UserId) -> rusqlite::Result<Vec<[u8; 32]>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare_cached("SELECT push_token FROM account_device WHERE user_id = ?1 AND length(push_token) > 0")?;
        let tokens: Vec<Vec<u8>> = stmt.query_map([user], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(tokens.iter().map(|t| oyip::sha256(t)).collect())
    }

    /// Bans (`banned`) or lifts the bans of push tokens by their SHA-256 (through the leader).
    pub async fn set_push_bans(&self, hashes: &[[u8; 32]], banned: bool, now: u64) -> rusqlite::Result<()> {
        const BAN: &str = "INSERT OR IGNORE INTO push_banned(hash, created_at) VALUES (?1, ?2)";
        const LIFT: &str = "DELETE FROM push_banned WHERE hash = ?1";
        let now = now as i64;
        match &self.murm {
            Some(murm) => {
                let batch: rusqlite::Result<Vec<_>> = hashes
                    .iter()
                    .map(|h| if banned { statement(BAN, params![h, now]) } else { statement(LIFT, params![h]) })
                    .collect();
                murm.batch(batch?).await.map(drop).map_err(crate::murmur::sql_err)
            }
            None => self.write(|tx| {
                for h in hashes {
                    match banned {
                        true => tx.execute(BAN, params![h, now])?,
                        false => tx.execute(LIFT, params![h])?,
                    };
                }
                Ok(())
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counted per app, day and device; a challenge is its own; the days before yesterday go. Alike on a standalone
    /// hub and through a mesh's leader (a synced table: every node reads the same counts).
    fn counted_per_app_day_and_device(db: &Db) {
        let count = |what, day, by| match &db.murm {
            Some(store) => {
                store.wait(db.count_short_names("yo", what, day, by)).unwrap();
                store.wait(store.fresh()).unwrap();
            }
            None => futures_executor::block_on(db.count_short_names("yo", what, day, by)).unwrap(),
        };
        let (a, b) = ([1; 32], [2; 32]);
        count(Short::Device(&a), 10, 1);
        count(Short::Device(&a), 10, 1);
        count(Short::Challenge(&a), 10, SHORT_NAMES_PER_DEVICE);
        assert_eq!(db.short_names("yo", Short::Device(&a), 10).unwrap(), 2);
        assert_eq!(db.short_names("yo", Short::Challenge(&a), 10).unwrap(), 3);
        assert_eq!(db.short_names("yo", Short::Device(&b), 10).unwrap(), 0);
        assert_eq!(db.short_names("alpha", Short::Device(&a), 10).unwrap(), 0);
        assert_eq!(db.short_names("yo", Short::Device(&a), 11).unwrap(), 0, "a new day");
        count(Short::Device(&b), 12, 1);
        assert_eq!(db.short_names("yo", Short::Device(&a), 10).unwrap(), 0, "before yesterday: gone");
        assert_eq!(db.short_names("yo", Short::Device(&b), 12).unwrap(), 1);
        count(Short::Address(46076), 12, 3);
        assert_eq!(db.short_names("yo", Short::Address(46076), 12).unwrap(), 3);
        assert_eq!(db.short_names("yo", Short::Address(46077), 12).unwrap(), 0);
        // Refused registrations: noted here, gone after 7 days.
        let day = super::super::DAY_MS;
        db.note_refused("yo", "short-names", 10 * day).unwrap();
        db.note_refused("yo", "ip-limit", 17 * day + 1).unwrap();
        let noted: Vec<String> = db
            .conn()
            .prepare("SELECT reason FROM registration_refused")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(noted, vec!["ip-limit".to_owned()], "the first is past 7 days");
        // The prune clears them too, refusals or not.
        db.prune(25 * day, &[]).unwrap();
        let left: i64 = db.conn().query_row("SELECT count(*) FROM registration_refused", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0, "past 7 days at the prune");
        count(Short::Token(b"token"), 12, 2);
        assert_eq!(db.short_names("yo", Short::Token(b"token"), 12).unwrap(), 2);
        assert_eq!(db.short_names("yo", Short::Challenge(b"token"), 12).unwrap(), 0, "a token is not a challenge");
        // Banned tokens, by their hash.
        let ban = |hashes: &[[u8; 32]], banned| match &db.murm {
            Some(store) => {
                store.wait(db.set_push_bans(hashes, banned, 5)).unwrap();
                store.wait(store.fresh()).unwrap();
            }
            None => futures_executor::block_on(db.set_push_bans(hashes, banned, 5)).unwrap(),
        };
        ban(&[oyip::sha256(b"bad")], true);
        assert!(db.push_banned(b"bad").unwrap() && !db.push_banned(b"good").unwrap());
        assert_eq!(db.push_bans().unwrap(), vec![(oyip::sha256(b"bad"), 5)]);
        ban(&[oyip::sha256(b"bad")], false);
        assert!(!db.push_banned(b"bad").unwrap());
        // Never the key id itself.
        let stored: Vec<Vec<u8>> = db
            .conn()
            .prepare("SELECT key FROM name_short_day")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for key in &stored {
            assert_eq!(key.len(), 16);
            assert!(!a.windows(16).any(|w| w == key.as_slice()) && !b.windows(16).any(|w| w == key.as_slice()));
        }
    }

    #[test]
    fn short_names_are_counted_per_app_day_and_device() {
        counted_per_app_day_and_device(&Db::open(":memory:").unwrap());
    }

    /// The counts of a day go with the hourly prune once the day after it is over, new accounts or not.
    #[test]
    fn a_day_s_counts_go_without_a_new_account() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::test_mesh(dir.path());
        let store = db.murm.as_ref().unwrap();
        for day in [8, 9, 10] {
            for sql in [
                "INSERT INTO account_ip_day(app, day, bucket, n) VALUES ('yo', ?1, 7, 1)",
                "INSERT INTO name_short_day(app, day, key, n) VALUES ('yo', ?1, x'07', 1)",
            ] {
                store.wait(store.execute(statement(sql, params![day]).unwrap())).unwrap();
            }
        }
        db.prune(10 * super::super::DAY_MS, &[]).unwrap();
        store.wait(store.fresh()).unwrap();
        for table in ["account_ip_day", "name_short_day"] {
            let sql = format!("SELECT group_concat(day) FROM (SELECT day FROM {table} ORDER BY day)");
            let left: String = db.conn().query_row(&sql, [], |r| r.get(0)).unwrap();
            assert_eq!(left, "9,10", "{table}");
        }
    }

    #[test]
    fn through_the_leader_short_names_are_counted_per_app_day_and_device() {
        let dir = tempfile::tempdir().unwrap();
        counted_per_app_day_and_device(&Db::test_mesh(dir.path()));
    }
}
