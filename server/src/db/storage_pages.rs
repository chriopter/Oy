//! The storage's pages (spec 4.3): each account's friends and profile keys past what its storage record holds, on up to
//! `STORAGE_PAGES` pages, each sealed by the devices and versioned as the record is. Every write of a page takes the
//! account's next change number, so a device reads only the pages written since it last read (`storage_pages`).

use super::{Conflict, Db, Write};
use crate::murmur::{field, statement};
use oyip::net::limits::{MAX_STORAGE_PAGES_ANSWER, MAX_STORAGE_PAGES_LEN};
use oyip::{DeviceId, UserId};
use rusqlite::params;

/// The table in a standalone store (`schema::upgrade`); on a mesh it comes with db/synced.sql.
pub(super) const TABLE: &str = "
CREATE TABLE IF NOT EXISTS account_storage_page (
    user_id BLOB NOT NULL,
    page INTEGER NOT NULL,
    version INTEGER NOT NULL,
    change INTEGER NOT NULL,
    data BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, page)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_storage_page_by_change ON account_storage_page(user_id, change);";

/// A page as the hub keeps it: its number, version, change number and sealed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub page: u16,
    pub version: u64,
    pub change: u64,
    pub data: Vec<u8>,
}

/// A page to write: the version it replaces (0: none yet) and its sealed bytes.
pub struct PagePut<'a> {
    pub page: u16,
    pub replaces: u64,
    pub data: &'a [u8],
}

/// What became of a write of pages.
#[derive(Debug, PartialEq, Eq)]
pub enum PagesPut {
    /// Those not written (another writer was first), as they are now; none: all written.
    Done(Vec<Page>),
    /// One would have taken the account past `MAX_STORAGE_PAGES_LEN`: not written (others of the write may be).
    Full,
}

/// Writes one page if it is at the version it replaces and the account's pages stay within their limit, counted as
/// they are at this statement (each page of a write in turn): `?1` device, `?2` page, `?3` replaces, `?4` data,
/// `?5` now.
const PUT: &str = concat!(
    "INSERT INTO account_storage_page (user_id,page,version,change,data,updated_at)
     SELECT d.user_id,?2,?3+1,(SELECT coalesce(max(change),0)+1 FROM account_storage_page WHERE user_id=d.user_id),?4,?5
     FROM account_device d WHERE d.id=?1
     AND coalesce((SELECT version FROM account_storage_page WHERE user_id=d.user_id AND page=?2),0)=?3
     AND (SELECT coalesce(sum(length(data)),0) FROM account_storage_page WHERE user_id=d.user_id AND page<>?2)+length(?4)<=",
    "16777216",
    "
     ON CONFLICT(user_id,page) DO UPDATE SET
         version=excluded.version,change=excluded.change,data=excluded.data,updated_at=excluded.updated_at"
);
const _: () = assert!(MAX_STORAGE_PAGES_LEN == 16_777_216, "PUT's limit");

/// The pages named, as they are after the write: `?1` device.
fn after_sql(pages: &str) -> String {
    format!(
        "SELECT p.page,p.version,p.change,p.data FROM account_device d JOIN account_storage_page p ON p.user_id=d.user_id
         WHERE d.id=?1 AND p.page IN ({pages})"
    )
}

/// The outcome of a write from the pages as they are after it: those not as written are refused. One refused while
/// at the version it replaced was refused by the limit: `Full`.
fn outcome(puts: &[PagePut<'_>], after: Vec<Page>) -> PagesPut {
    let mut full = false;
    let refused: Vec<Page> = puts
        .iter()
        .filter_map(|put| {
            let now = after.iter().find(|p| p.page == put.page);
            // This very write, also one sent before whose answer was lost.
            let written = now.is_some_and(|p| p.version == put.replaces + 1 && p.data == put.data);
            full |= !written && now.map_or(0, |p| p.version) == put.replaces;
            (!written).then(|| now.cloned().unwrap_or(Page { page: put.page, version: 0, change: 0, data: Vec::new() }))
        })
        .collect();
    if full {
        return PagesPut::Full;
    }
    PagesPut::Done(refused)
}

impl Db {
    /// A user's pages written after change number `since`, by it, as many as fit `MAX_STORAGE_PAGES_ANSWER` (one at
    /// least); and whether more follow.
    pub fn storage_pages(&self, user: &UserId, since: u64) -> rusqlite::Result<(Vec<Page>, bool)> {
        let conn = self.conn();
        let mut statement = conn.prepare_cached(
            "SELECT page, version, change, data FROM account_storage_page WHERE user_id = ?1 AND change > ?2
             ORDER BY change",
        )?;
        let mut rows = statement.query(params![user, since as i64])?;
        let (mut pages, mut bytes) = (Vec::new(), 0);
        while let Some(row) = rows.next()? {
            let page = Page {
                page: row.get::<_, i64>(0)? as u16,
                version: row.get::<_, i64>(1)? as u64,
                change: row.get::<_, i64>(2)? as u64,
                data: row.get(3)?,
            };
            if !pages.is_empty() && bytes + page.data.len() > MAX_STORAGE_PAGES_ANSWER {
                return Ok((pages, true));
            }
            bytes += page.data.len();
            pages.push(page);
        }
        Ok((pages, false))
    }

    /// Writes the pages, each if it is at the version it replaces (`PagesPut`). The pages are distinct, each below
    /// `STORAGE_PAGES` (the caller checks).
    pub async fn put_storage_pages(
        &self,
        device: &DeviceId,
        puts: &[PagePut<'_>],
        now: u64,
    ) -> rusqlite::Result<Write<PagesPut>> {
        let list = puts.iter().map(|p| p.page.to_string()).collect::<Vec<_>>().join(",");
        let after = after_sql(&list);
        if let Some(m) = &self.murm {
            let mut batch = Vec::with_capacity(puts.len() + 2);
            for p in puts {
                batch.push(statement(PUT, params![device, p.page, p.replaces as i64, p.data, now as i64])?);
            }
            batch.push(statement("SELECT 1 FROM account_device WHERE id=?1", params![device])?);
            batch.push(statement(&after, params![device])?);
            let r = m.batch(batch).await?;
            let n = puts.len();
            if r[n].rows.is_empty() {
                return Ok(Write::Refused(Conflict::DeviceGone));
            }
            let after = r[n + 1]
                .rows
                .iter()
                .map(|row| {
                    Ok(Page {
                        page: field::<i64>(row, 0)? as u16,
                        version: field::<i64>(row, 1)? as u64,
                        change: field::<i64>(row, 2)? as u64,
                        data: field(row, 3)?,
                    })
                })
                .collect::<rusqlite::Result<Vec<_>>>()?;
            return Ok(Write::Done(outcome(puts, after)));
        }
        self.as_device(device, |tx, _| {
            for p in puts {
                tx.prepare_cached(PUT)?.execute(params![device, p.page, p.replaces as i64, p.data, now as i64])?;
            }
            let after = tx
                .prepare_cached(&after)?
                .query_map(params![device], |row| {
                    Ok(Page {
                        page: row.get::<_, i64>(0)? as u16,
                        version: row.get::<_, i64>(1)? as u64,
                        change: row.get::<_, i64>(2)? as u64,
                        data: row.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Write::Done(outcome(puts, after)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Past the account's limit a page is refused and the write is `Full`; one at another version is refused as it is;
    /// a page refused by its version never lets another past the limit.
    #[test]
    fn a_page_past_the_limit_is_full_and_a_stale_one_is_refused() {
        let puts = |v: u64| vec![PagePut { page: 1, replaces: v, data: b"new" }];
        let at = |version: u64| vec![Page { page: 1, version, change: 9, data: b"old".to_vec() }];
        assert_eq!(outcome(&puts(3), at(4)), PagesPut::Done(at(4)), "another writer was first");
        assert_eq!(outcome(&puts(3), at(3)), PagesPut::Full, "at its version, not written: the limit");
        assert_eq!(outcome(&puts(0), Vec::new()), PagesPut::Full, "a first one past the limit");
        let written = vec![Page { page: 1, version: 4, change: 9, data: b"new".to_vec() }];
        assert_eq!(outcome(&puts(3), written), PagesPut::Done(Vec::new()));
    }
}
