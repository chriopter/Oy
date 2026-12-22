//! Links between a new device and an old one (spec 2.5) in the synced `device_link`: opened, answered and taken at any
//! node of the mesh (they were each node's memory before, and a phone that reached another node found none: `404`).
//!
//! The store and the leader's log never hold what opens an account: a row is found by a hash of its link id, and the
//! bundle, sealed to the new device already, is sealed once more under a key made from the id, which is not kept.
//! A link lives `LINK_MS`; taking its bundle deletes it, and the leader clears the expired (`clear_expired_links`).
//! A standalone hub keeps the same table in its own store.

use super::Db;
use crate::murmur::params;
use crate::murmur::{sql_err, statement};
use oyip::net::api;
use oyip::seal::aead;
use rusqlite::OptionalExtension;

pub type LinkId = [u8; 16];

/// The most links open at once, per app: beyond, `503` (one app's links never use up another's).
const MOST_OPEN: u64 = 10_000;

/// The table in a standalone store (`schema::upgrade`); on a mesh it comes with db/synced.sql.
pub(super) const TABLE: &str = "
CREATE TABLE IF NOT EXISTS device_link (
    id BLOB PRIMARY KEY,
    app TEXT NOT NULL,
    expires INTEGER NOT NULL,
    bundle BLOB,
    key BLOB
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS device_link_by_expiry ON device_link(expires);";

/// What became of a bundle put into a link.
#[derive(Debug, PartialEq)]
pub enum LinkPut {
    Done,
    /// One is there already.
    There,
    /// No such link open.
    Gone,
}

/// What the store finds a link by.
fn row(id: &LinkId) -> [u8; 32] {
    oyip::sha256(&[b"oy link row".as_slice(), id].concat())
}

/// What the store keeps its bundle sealed under.
fn key(id: &LinkId) -> [u8; 32] {
    oyip::sha256(&[b"oy link bundle".as_slice(), id].concat())
}

impl Db {
    /// A new link of `app`, with a v2 link's key (spec 2.5). `None` while `MOST_OPEN` of its links are open.
    pub async fn open_link(&self, app: &str, key: Option<&[u8]>, now: u64) -> rusqlite::Result<Option<LinkId>> {
        let open: u64 = self
            .conn()
            .prepare_cached("SELECT count(*) FROM (SELECT 1 FROM device_link WHERE expires>?1 AND app=?2 LIMIT ?3)")?
            .query_row(params![now, app, MOST_OPEN], |r| r.get(0))?;
        if open >= MOST_OPEN {
            return Ok(None);
        }
        let mut id: LinkId = [0; 16];
        getrandom::fill(&mut id).map_err(sql_err)?;
        const INSERT: &str = "INSERT INTO device_link(id,app,expires,key) VALUES(?1,?2,?3,?4)";
        let (row, expires) = (row(&id), now + api::LINK_MS);
        match &self.murm {
            Some(murm) => {
                let insert = statement(INSERT, params![row, app, expires, key])?;
                murm.execute(insert).await?;
            }
            None => {
                self.conn().execute(INSERT, params![row, app, expires, key])?;
            }
        }
        Ok(Some(id))
    }

    /// `app`'s open link's key, as this copy has it: `None` without such a link open, `Some(None)` for a v1 link. One
    /// another node opened just now is found after a read barrier (`fresh`).
    pub fn link_key(&self, app: &str, id: &LinkId, now: u64) -> rusqlite::Result<Option<Option<Vec<u8>>>> {
        self.conn()
            .prepare_cached("SELECT key FROM device_link WHERE id=?1 AND app=?2 AND expires>?3")?
            .query_row(params![row(id), app, now], |r| r.get(0))
            .optional()
    }

    /// Whether `app`'s link has its bundle, as this copy has it; `None` without such a link open. One another node
    /// opened just now is found after a read barrier (`fresh`).
    pub fn link_answered(&self, app: &str, id: &LinkId, now: u64) -> rusqlite::Result<Option<bool>> {
        self.conn()
            .prepare_cached("SELECT bundle IS NOT NULL FROM device_link WHERE id=?1 AND app=?2 AND expires>?3")?
            .query_row(params![row(id), app, now], |r| r.get(0))
            .optional()
    }

    /// Puts the bundle into `app`'s link, once.
    pub async fn answer_link(&self, app: &str, id: &LinkId, bundle: &[u8], now: u64) -> rusqlite::Result<LinkPut> {
        const PUT: &str = "UPDATE device_link SET bundle=?4 WHERE id=?1 AND app=?2 AND expires>?3 AND bundle IS NULL";
        // This copy first, then the mesh's: no write for a link that is not there.
        if self.link_answered(app, id, now)?.is_none() {
            self.fresh().await?;
            if self.link_answered(app, id, now)?.is_none() {
                return Ok(LinkPut::Gone);
            }
        }
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(sql_err)?;
        let (row, sealed) = (row(id), aead::seal(&key(id), &[], bundle, nonce));
        let changed = match &self.murm {
            Some(murm) => {
                let put = statement(PUT, params![row, app, now, sealed])?;
                murm.execute(put).await?.changes
            }
            None => self.conn().execute(PUT, params![row, app, now, sealed])? as u64,
        };
        if changed > 0 {
            return Ok(LinkPut::Done);
        }
        self.fresh().await?;
        Ok(if self.link_answered(app, id, now)?.is_some() { LinkPut::There } else { LinkPut::Gone })
    }

    /// Takes the bundle out of `app`'s link, which ends with it: `None` if there is none (any more).
    pub async fn take_link(&self, app: &str, id: &LinkId, now: u64) -> rusqlite::Result<Option<Vec<u8>>> {
        const TAKE: &str =
            "DELETE FROM device_link WHERE id=?1 AND app=?2 AND expires>?3 AND bundle IS NOT NULL RETURNING bundle";
        let row = row(id);
        let kept: Option<Vec<u8>> = match &self.murm {
            Some(murm) => {
                let take = statement(TAKE, params![row, app, now])?;
                let result = murm.execute(take).await?;
                result.rows.first().map(|r| crate::murmur::field(r, 0)).transpose()?
            }
            None => self.conn().query_row(TAKE, params![row, app, now], |r| r.get(0)).optional()?,
        };
        kept.map(|kept| aead::open(&key(id), &[], &kept).ok_or_else(|| sql_err("link bundle"))).transpose()
    }

    /// Clears the expired links, with what they held (`Hub::every_minute`): on a mesh the leader, if there are any.
    pub async fn clear_expired_links(&self, now: u64) -> rusqlite::Result<()> {
        const CLEAR: &str = "DELETE FROM device_link WHERE expires<=?1";
        let Some(murm) = &self.murm else {
            self.conn().execute(CLEAR, [now])?;
            return Ok(());
        };
        if murm.handle.leader() != Some(murm.handle.id()) {
            return Ok(());
        }
        let due: bool = self
            .conn()
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM device_link WHERE expires<=?1)")?
            .query_row([now], |r| r.get(0))?;
        if due {
            let clear = statement(CLEAR, params![now])?;
            murm.execute(clear).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_executor::block_on;

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn a_link_is_answered_once_and_taken_once_before_its_time_by_its_app() {
        let db = Db::open(":memory:").unwrap();
        let id = block_on(db.open_link("yo", None, NOW)).unwrap().unwrap();
        let put = |app, now| block_on(db.answer_link(app, &id, b"bundle", now)).unwrap();
        let take = |app, now| block_on(db.take_link(app, &id, now)).unwrap();
        assert_eq!(db.link_answered("yo", &id, NOW).unwrap(), Some(false));
        assert_eq!(take("yo", NOW), None, "nothing in it yet");
        assert_eq!(put("other", NOW), LinkPut::Gone);
        assert_eq!(put("yo", NOW + api::LINK_MS), LinkPut::Gone, "expired");
        assert_eq!(put("yo", NOW), LinkPut::Done);
        assert_eq!(put("yo", NOW), LinkPut::There);
        assert_eq!(take("other", NOW), None);
        assert_eq!(take("yo", NOW + api::LINK_MS), None, "expired");
        assert_eq!(take("yo", NOW).as_deref(), Some(b"bundle".as_slice()));
        assert_eq!(take("yo", NOW), None);
        assert_eq!(put("yo", NOW), LinkPut::Gone, "ended with its bundle");
    }

    #[test]
    fn the_store_keeps_neither_the_id_nor_the_bundle_and_nothing_expired() {
        let db = Db::open(":memory:").unwrap();
        let id = block_on(db.open_link("yo", None, NOW)).unwrap().unwrap();
        block_on(db.answer_link("yo", &id, &[5; 64], NOW)).unwrap();
        let (row, kept): (Vec<u8>, Vec<u8>) =
            db.conn().query_row("SELECT id,bundle FROM device_link", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert!(!row.windows(16).any(|w| w == id));
        assert!(!kept.windows(8).any(|w| w == [5; 8]));
        assert!(aead::open(&key(&[0; 16]), &[], &kept).is_none(), "another id opens nothing");
        block_on(db.clear_expired_links(NOW + api::LINK_MS)).unwrap();
        let left: u64 = db.conn().query_row("SELECT count(*) FROM device_link", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
    }

    /// A v2 link's key is its app's, while it is open; a v1 link has none.
    #[test]
    fn a_v2_links_key_is_its_apps_while_open() {
        let db = Db::open(":memory:").unwrap();
        let v2 = block_on(db.open_link("yo", Some(&[7; 1568]), NOW)).unwrap().unwrap();
        let v1 = block_on(db.open_link("yo", None, NOW)).unwrap().unwrap();
        assert_eq!(db.link_key("yo", &v2, NOW).unwrap(), Some(Some(vec![7; 1568])));
        assert_eq!(db.link_key("yo", &v1, NOW).unwrap(), Some(None));
        assert_eq!(db.link_key("other", &v2, NOW).unwrap(), None);
        assert_eq!(db.link_key("yo", &v2, NOW + api::LINK_MS).unwrap(), None, "expired");
        assert_eq!(db.link_key("yo", &[0; 16], NOW).unwrap(), None);
    }

    /// At most `MOST_OPEN` of an app at once; the expired are not counted.
    #[test]
    fn an_apps_open_links_are_bounded() {
        let db = Db::open(":memory:").unwrap();
        db.conn()
            .execute(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?1)
                 INSERT INTO device_link SELECT randomblob(32),'yo',?2,NULL,NULL FROM n",
                params![MOST_OPEN, NOW + 1],
            )
            .unwrap();
        assert_eq!(block_on(db.open_link("yo", None, NOW)).unwrap(), None, "full");
        assert!(block_on(db.open_link("other", None, NOW)).unwrap().is_some(), "another app's are not counted");
        assert!(block_on(db.open_link("yo", None, NOW + 1)).unwrap().is_some(), "the expired are not counted");
    }
}
