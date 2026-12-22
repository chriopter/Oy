//! What a synced write owes the stray tables: a retired device's envelopes; a deleted account's photos and reports.
//!
//! The write notes it in the synced `account_cleanup` in its own batch (`INSERT … SELECT` at the leader, so it names
//! every device the leader retires, also ones this hub has not heard of). Committed or not, the note goes with the
//! write: a write whose outcome is unknown (Murmur's `TimedOut`) and is committed later still leaves it, and so does
//! a hub that crashed or was removed after the write. The hub that made the write clears what it owes at once; what
//! is left (a holder out of reach, a page Murmur marks incomplete, an answer that never came) the leader clears every
//! few seconds (`Db::settle_cleanups`), and the note goes once all is cleared.
//!
//! A photo whose last fetch was marked but whose delete did not go through (`blobs::delete_blob`) is noted here too,
//! in this hub's `local.blob_cleanup`: no synced write owes it (the marker, a stray row, is already stored), and if
//! this hub is gone for good the photo still goes with its time. Every hub settles its own such notes.
use super::{array, Db};
use crate::murmur::params;
use crate::murmur::statement;
use oyip::seal::control::BlobId;
use oyip::{DeviceId, UserId};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Owed {
    /// A device's envelopes, once the device is retired.
    Device(DeviceId),
    /// An account's photos and reports, once the account is gone.
    Account(UserId),
}

/// The note a write's batch adds, before the statement that retires the rows: `INSERT … SELECT kind, id, since
/// … RETURNING kind, id`. `from` is the `FROM … WHERE …` of those rows, its parameters `args` with `since` last.
pub(super) fn note(
    kind: &str,
    from: &str,
    args: &[&dyn crate::murmur::Arg],
) -> rusqlite::Result<crate::murmur::Statement> {
    let since = args.len();
    statement(
        &format!(
            "INSERT OR IGNORE INTO account_cleanup(kind,id,since) SELECT '{kind}',id,?{since} {from} RETURNING kind,id"
        ),
        args,
    )
}

/// The notes a batch added (`note`'s `RETURNING` rows).
pub(super) fn noted(rows: &[Vec<murmur::Value>]) -> rusqlite::Result<Vec<Owed>> {
    rows.iter()
        .map(|r| {
            let kind: String = crate::murmur::field(r, 0)?;
            let id: [u8; 16] = array(crate::murmur::field::<Vec<u8>>(r, 1)?)?;
            Ok(if kind == "account" { Owed::Account(id) } else { Owed::Device(id) })
        })
        .collect()
}

impl Owed {
    fn key(&self) -> (&'static str, &[u8]) {
        match self {
            Owed::Device(id) => ("device", id),
            Owed::Account(id) => ("account", id),
        }
    }
}

impl Db {
    /// After the write that noted them: clears what it owes now. What fails stays noted for `settle_cleanups`; the
    /// write's answer stands either way.
    pub(super) async fn settle(&self, owed: &[Owed]) {
        for o in owed {
            if let Err(error) = self.settle_one(o).await {
                eprintln!("oy: cleanup of {o:?} left for later: {error}");
            }
        }
    }

    /// A photo's delete left for later (`blobs::delete_blob`): tried again by `settle_cleanups` until it is gone.
    pub(crate) fn owe_blob(&self, blob: &BlobId, now: u64) -> rusqlite::Result<()> {
        if self.murm.is_none() {
            return Ok(());
        }
        self.local_write(|tx| {
            tx.execute("INSERT OR IGNORE INTO local.blob_cleanup(id,since) VALUES(?1,?2)", params![blob, now as i64])?;
            Ok(())
        })
    }

    /// Everything noted, tried again (`Hub::watch_node`): this hub's photo notes, and on the leader (one hub at a
    /// time; any would do) the synced notes. Returns how many notes are left.
    pub async fn settle_cleanups(&self) -> rusqlite::Result<usize> {
        let Some(murm) = &self.murm else { return Ok(0) };
        let mut left = self.settle_blobs().await?;
        if murm.handle.leader() != Some(murm.handle.id()) {
            return Ok(left);
        }
        if let Err(error) = self.clear_expired_challenges(crate::now_ms()).await {
            eprintln!("oy: expired attestation challenges left for later: {error}");
        }
        let noted: Vec<(String, Vec<u8>)> = {
            let conn = self.conn();
            let mut stmt = conn.prepare_cached("SELECT kind,id FROM account_cleanup ORDER BY since LIMIT 256")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            rows
        };
        for (kind, id) in noted {
            let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) else { continue };
            let owed = if kind == "account" { Owed::Account(id) } else { Owed::Device(id) };
            if let Err(error) = self.settle_one(&owed).await {
                eprintln!("oy: cleanup of {owed:?} left for later: {error}");
                left += 1;
            }
        }
        Ok(left)
    }

    /// This hub's photo notes: each photo deleted where all its fetches are marked, or found gone already.
    async fn settle_blobs(&self) -> rusqlite::Result<usize> {
        let Some(murm) = &self.murm else { return Ok(0) };
        let noted: Vec<Vec<u8>> = {
            let conn = self.conn();
            let mut stmt = conn.prepare_cached("SELECT id FROM local.blob_cleanup ORDER BY since LIMIT 256")?;
            let rows = stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            rows
        };
        let mut left = 0;
        for id in noted {
            let Ok(blob) = BlobId::try_from(id.as_slice()) else { continue };
            let settled = async {
                // Gone already (deleted, or released after its time): nothing left to do.
                if let Some(meta) = murm.find_blob(&blob).await? {
                    murm.finish_blob_delete(&crate::blobs::hex(&blob), &meta).await?;
                }
                self.local_write(|tx| tx.execute("DELETE FROM local.blob_cleanup WHERE id=?1", [&id]).map(drop))
            };
            if let Err(error) = settled.await {
                eprintln!("oy: delete of blob {} left for later: {error}", crate::blobs::hex(&blob));
                left += 1;
            }
        }
        Ok(left)
    }

    /// Clears what one note owes (each step finds what is left, so a second hub or a second try does no harm), then
    /// drops the note.
    async fn settle_one(&self, owed: &Owed) -> rusqlite::Result<()> {
        let Some(murm) = &self.murm else { return Ok(()) };
        match owed {
            Owed::Device(device) => murm.clear_device_rows(&[*device]).await?,
            Owed::Account(user) => {
                murm.clear_user_blobs(user).await?;
                murm.clear_reports(user).await?;
                // This hub's own counters; every hub's expire within a day anyway.
                self.local_write(|tx| {
                    tx.execute("DELETE FROM stat_request WHERE user_id=?", [user])?;
                    tx.execute("DELETE FROM stray.blob_day WHERE user_id=?", [crate::blobs::hex(user)])?;
                    Ok(())
                })?;
            }
        }
        let (kind, id) = owed.key();
        let done = statement("DELETE FROM account_cleanup WHERE kind=?1 AND id=?2", params![kind, id])?;
        murm.execute(done).await?;
        Ok(())
    }
}
