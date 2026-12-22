//! Attestation challenges (spec 4.2) in the synced `attest_challenge`: issued by one synced write, so every node of
//! the mesh sees them after a read barrier, whichever node issued them (they were each node's memory before, and a
//! name check or registration that reached another node found none).
//!
//! Unsigned (`device` NULL): before `Register`, bound to nothing but itself, at most `MOST_OPEN` open at once in the
//! mesh; the name check only looks, a registration consumes it in the leader's write of its account
//! (`Store::register`), so it attests one account at most. Signed: one per device, its latest; `POST /attest`
//! consumes it. Each lives `ATTEST_CHALLENGE_TTL_MS`; the leader clears the expired ones (`clear_expired_challenges`).
//! A standalone hub keeps the same table in its own store.

use super::Db;
use crate::murmur::params;
use crate::murmur::statement;
use oyip::net::api;
use oyip::DeviceId;

pub(crate) type Challenge = [u8; api::ATTEST_CHALLENGE_LEN];

/// The most unsigned challenges open at once in the mesh (counted at the issuing node's copy): a flood of them from
/// many addresses fills this, not the leader's log. Each address is limited too (`Hub::limit_anonymous`).
pub(crate) const MOST_OPEN: u64 = 8192;

/// How long past its expiry a challenge may stay before the leader clears it: one write a minute at most, however
/// many expire.
const CLEARED_AFTER_MS: u64 = 60 * 1000;

/// The table in a standalone store (`schema::upgrade`); on a mesh it comes with db/synced.sql.
pub(super) const TABLE: &str = "
CREATE TABLE IF NOT EXISTS attest_challenge (
    challenge BLOB PRIMARY KEY,
    app TEXT NOT NULL,
    device BLOB,
    expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS attest_challenge_by_device ON attest_challenge(device);
CREATE INDEX IF NOT EXISTS attest_challenge_by_expiry ON attest_challenge(expires);";

/// In the leader's register batch (`Store::register`): fails the batch (`GONE`) unless the unsigned challenge is
/// open, then consumes it with the device the batch writes. Parameters: challenge, app, now, device id.
pub(super) const GUARD: &str = "INSERT INTO attest_challenge(challenge,app,expires) SELECT ?1,?2,NULL WHERE NOT EXISTS(
    SELECT 1 FROM attest_challenge WHERE challenge=?1 AND app=?2 AND device IS NULL AND expires>?3)";
pub(super) const CONSUME: &str = "DELETE FROM attest_challenge WHERE challenge=?1 AND app=?2 AND device IS NULL
    AND EXISTS(SELECT 1 FROM account_device WHERE id=?3)";
/// What a batch failed by `GUARD` says (`NOT NULL constraint failed: attest_challenge.expires`).
pub(super) const GONE: &str = "attest_challenge.expires";

/// The expired ones, cleared.
pub(super) const CLEAR: &str = "DELETE FROM attest_challenge WHERE expires<=?1";
pub(super) const OPEN: &str =
    "SELECT EXISTS(SELECT 1 FROM attest_challenge WHERE challenge=?1 AND app=?2 AND device IS NULL AND expires>?3)";

impl Db {
    /// A new challenge of `app`: for `device` (signed; its earlier one goes), or unsigned. `None` while `MOST_OPEN`
    /// unsigned ones are open.
    pub async fn issue_challenge(
        &self,
        app: &str,
        device: Option<&DeviceId>,
        now: u64,
    ) -> rusqlite::Result<Option<Challenge>> {
        if device.is_none() {
            let open: u64 = self
                .conn()
                .prepare_cached(
                    "SELECT count(*) FROM (SELECT 1 FROM attest_challenge WHERE expires>?1 AND device IS NULL LIMIT ?2)",
                )?
                .query_row(params![now, MOST_OPEN], |r| r.get(0))?;
            if open >= MOST_OPEN {
                return Ok(None);
            }
        }
        let mut challenge: Challenge = [0; api::ATTEST_CHALLENGE_LEN];
        getrandom::fill(&mut challenge).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let expires = now + api::ATTEST_CHALLENGE_TTL_MS;
        let device = device.map(|d| d.as_slice());
        const REPLACE: &str = "DELETE FROM attest_challenge WHERE device=?1";
        const INSERT: &str = "INSERT INTO attest_challenge(challenge,app,device,expires) VALUES(?1,?2,?3,?4)";
        if let Some(murm) = &self.murm {
            let insert = statement(INSERT, params![challenge, app, device, expires])?;
            match device {
                Some(device) => {
                    let batch = vec![statement(REPLACE, params![device])?, insert];
                    murm.batch(batch).await?;
                }
                None => drop(murm.execute(insert).await?),
            }
            return Ok(Some(challenge));
        }
        self.write(|tx| {
            if let Some(device) = device {
                tx.execute(REPLACE, params![device])?;
            }
            tx.execute(INSERT, params![challenge, app, device, expires])?;
            Ok(())
        })?;
        Ok(Some(challenge))
    }

    /// Whether an unsigned challenge of `app` is issued, unused and unexpired, as this copy has it (one another node
    /// issued just now is found after a read barrier: `Hub::challenge_open`).
    pub fn challenge_open(&self, app: &str, challenge: &[u8], now: u64) -> rusqlite::Result<bool> {
        self.conn().prepare_cached(OPEN)?.query_row(params![challenge, app, now], |r| r.get(0))
    }

    /// Consumes `device`'s signed challenge (`POST /attest`): it, unless there is none or it expired.
    pub async fn take_device_challenge(&self, device: &DeviceId, now: u64) -> rusqlite::Result<Option<Challenge>> {
        const TAKE: &str = "DELETE FROM attest_challenge WHERE device=?1 RETURNING challenge,expires";
        let taken: Option<(Vec<u8>, u64)> = match &self.murm {
            Some(murm) => {
                // This copy first, then the mesh's: no write for a device that has none (an old app's).
                let here = |db: &Db| -> rusqlite::Result<bool> {
                    db.conn().prepare_cached("SELECT 1 FROM attest_challenge WHERE device=?1")?.exists([device])
                };
                if !here(self)? {
                    self.fresh().await?;
                    if !here(self)? {
                        return Ok(None);
                    }
                }
                let take = statement(TAKE, params![device])?;
                let result = murm.execute(take).await?;
                match result.rows.first() {
                    Some(r) => Some((crate::murmur::field(r, 0)?, crate::murmur::field(r, 1)?)),
                    None => None,
                }
            }
            None => self.write(|tx| {
                let mut stmt = tx.prepare_cached(TAKE)?;
                let mut rows = stmt.query([device])?;
                match rows.next()? {
                    Some(r) => Ok(Some((r.get(0)?, r.get(1)?))),
                    None => Ok(None),
                }
            })?,
        };
        Ok(taken.filter(|(_, expires)| *expires > now).and_then(|(c, _)| c.try_into().ok()))
    }

    /// Clears the expired challenges: on a mesh the leader (`settle_cleanups`), once the oldest is
    /// `CLEARED_AFTER_MS` past its time; a standalone hub at its prune (`Db::prune`). How many went.
    pub(super) async fn clear_expired_challenges(&self, now: u64) -> rusqlite::Result<u64> {
        let Some(murm) = &self.murm else {
            return Ok(self.conn().execute(CLEAR, [now])? as u64);
        };
        let due: bool = self
            .conn()
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM attest_challenge WHERE expires<=?1)")?
            .query_row([now.saturating_sub(CLEARED_AFTER_MS)], |r| r.get(0))?;
        if !due {
            return Ok(0);
        }
        let clear = statement(CLEAR, params![now])?;
        Ok(murm.execute(clear).await?.changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Conflict, NewDevice, Write};
    use crate::murmur::Store;

    const NOW: u64 = 1_800_000_000_000;

    fn device(n: u8) -> NewDevice {
        NewDevice {
            device_id: [n; 16],
            device_key: [n; 32],
            auth_key: [n; 32],
            registration_id: 1,
            push_platform: 0,
            push_token: vec![],
            app: None,
            version: None,
        }
    }

    fn prekeys() -> api::Prekeys {
        let signed = |id| api::SignedPrekey { id, key: vec![1; 32].into(), signature: vec![2; 64].into() };
        api::Prekeys { signed: Some(signed(1)), last_resort: Some(signed(2)), one_time: vec![], kyber: vec![] }
    }

    /// Runs `f` to its end: on the mesh store's runtime for a mesh, else here.
    fn run<F: std::future::Future + Send>(db: &Db, f: F) -> F::Output
    where
        F::Output: Send,
    {
        match &db.murm {
            Some(store) => store.wait(f),
            None => futures_executor::block_on(f),
        }
    }

    /// A new account of `app` named `name` (key and device `n`), consuming `challenge`.
    fn register(db: &Db, app: &str, name: &str, n: u8, challenge: Option<&[u8]>) -> Write<()> {
        let (user, key, device, keys) = ([n; 16], [n; 32], device(n), prekeys());
        let (skeleton, most) = (name.as_bytes(), 10);
        let written = db.register_within(
            app, skeleton, name, &user, &key, &device, &keys, most, None, NOW, None, challenge, None, None,
        );
        match run(db, written).unwrap() {
            Write::Done(_) => Write::Done(()),
            Write::Refused(conflict) => Write::Refused(conflict),
        }
    }

    fn issue(db: &Db, app: &str, device: Option<&DeviceId>, now: u64) -> Option<Challenge> {
        run(db, db.issue_challenge(app, device, now)).unwrap()
    }

    /// A single-node mesh (its own leader), as `Db::configured` opens one.
    fn mesh(dir: &std::path::Path) -> Db {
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

    /// An unsigned challenge is open for its app until it expires, and a registration consumes it with its account:
    /// once only, and not when nothing is written. Alike on a standalone hub and through a mesh's leader.
    fn an_unsigned_challenge_attests_one_registration(db: &Db) {
        let c = issue(db, "yo", None, NOW).unwrap();
        assert!(db.challenge_open("yo", &c, NOW).unwrap());
        assert!(!db.challenge_open("other", &c, NOW).unwrap(), "another app's");
        assert!(!db.challenge_open("yo", &c, NOW + api::ATTEST_CHALLENGE_TTL_MS).unwrap(), "expired");
        assert!(!db.challenge_open("yo", &[0; 32], NOW).unwrap(), "never issued");
        // Refused for another reason (the name is taken): nothing written, the challenge stays open.
        assert!(matches!(register(db, "yo", "first", 1, None), Write::Done(())));
        assert!(matches!(register(db, "yo", "first", 2, Some(&c)), Write::Refused(Conflict::UsernameTaken)));
        if let Some(store) = &db.murm {
            store.wait(store.fresh()).unwrap();
        }
        assert!(db.challenge_open("yo", &c, NOW).unwrap(), "open after a refusal");
        assert!(matches!(register(db, "yo", "second", 3, Some(&c)), Write::Done(())));
        if let Some(store) = &db.murm {
            store.wait(store.fresh()).unwrap();
        }
        assert!(!db.challenge_open("yo", &c, NOW).unwrap(), "consumed with the account");
        assert!(matches!(register(db, "yo", "third", 4, Some(&c)), Write::Refused(Conflict::ChallengeGone)));
        assert!(matches!(register(db, "yo", "third", 4, None), Write::Done(())), "nothing written by the refusal");
        let other = issue(db, "other", None, NOW).unwrap();
        assert!(matches!(register(db, "yo", "fourth", 5, Some(&other)), Write::Refused(Conflict::ChallengeGone)));
    }

    #[test]
    fn an_unsigned_challenge_attests_one_registration_of_its_app() {
        an_unsigned_challenge_attests_one_registration(&Db::open(":memory:").unwrap());
    }

    #[test]
    fn through_the_leader_an_unsigned_challenge_attests_one_registration_of_its_app() {
        let dir = tempfile::tempdir().unwrap();
        an_unsigned_challenge_attests_one_registration(&mesh(dir.path()));
    }

    /// A device's signed challenge: its latest only, taken once, not after its time.
    fn a_signed_challenge_is_taken_once(db: &Db) {
        let (id, other) = ([1; 16], [2; 16]);
        let first = issue(db, "yo", Some(&id), NOW).unwrap();
        let second = issue(db, "yo", Some(&id), NOW + 1).unwrap();
        assert_ne!(first, second);
        assert!(!db.challenge_open("yo", &second, NOW).unwrap(), "a signed one opens no registration");
        let take = |device, now| run(db, db.take_device_challenge(device, now)).unwrap();
        assert_eq!(take(&other, NOW + 2), None);
        assert_eq!(take(&id, NOW + 2), Some(second));
        assert_eq!(take(&id, NOW + 3), None);
        issue(db, "yo", Some(&id), NOW + 10).unwrap();
        assert_eq!(take(&id, NOW + 10 + api::ATTEST_CHALLENGE_TTL_MS), None);
    }

    #[test]
    fn a_signed_challenge_is_the_devices_latest_and_taken_once() {
        a_signed_challenge_is_taken_once(&Db::open(":memory:").unwrap());
        let dir = tempfile::tempdir().unwrap();
        a_signed_challenge_is_taken_once(&mesh(dir.path()));
    }

    /// At most `MOST_OPEN` unsigned ones at once; the expired are not counted and go.
    #[test]
    fn unsigned_challenges_are_bounded_and_the_expired_cleared() {
        let db = Db::open(":memory:").unwrap();
        db.conn()
            .execute(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?1)
                 INSERT INTO attest_challenge SELECT randomblob(32),'yo',NULL,?2 FROM n",
                params![MOST_OPEN, NOW + 1],
            )
            .unwrap();
        assert_eq!(issue(&db, "yo", None, NOW), None, "full");
        assert!(issue(&db, "yo", Some(&[1; 16]), NOW).is_some(), "a device's own is not counted");
        assert!(issue(&db, "yo", None, NOW + 1).is_some(), "the expired are not counted");
        assert_eq!(run(&db, db.clear_expired_challenges(NOW + 1)).unwrap(), MOST_OPEN);
        let left: u64 = db.conn().query_row("SELECT count(*) FROM attest_challenge", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 2);
    }

    /// On a mesh the leader clears them once the oldest is a minute past its time.
    #[test]
    fn the_leader_clears_expired_challenges_a_minute_late() {
        let dir = tempfile::tempdir().unwrap();
        let db = mesh(dir.path());
        issue(&db, "yo", None, NOW).unwrap();
        let expired = NOW + api::ATTEST_CHALLENGE_TTL_MS;
        assert_eq!(run(&db, db.clear_expired_challenges(expired + CLEARED_AFTER_MS - 1)).unwrap(), 0);
        assert_eq!(run(&db, db.clear_expired_challenges(expired + CLEARED_AFTER_MS)).unwrap(), 1);
    }
}
