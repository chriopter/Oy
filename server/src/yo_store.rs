//! Where this hub keeps the envelopes that wait (`message`): in `stray.db` with Murmur's other stray tables (the default),
//! or in `append.db`, a store that only appends and writes a fraction of it (`murmur::Config::append_store`). A hub's
//! own choice, hub by hub (`oy yo-store on|off`); between the hubs nothing changes.
//!
//! The choice lies in the data dir (`CHOICE`). On counts from the hub's next start, off at once: new envelopes go to
//! `stray.db` again, the others are carried back while it runs. While `append.db` holds any, two things say so:
//! - `restored-from-backup` in the data dir, Murmur's (`murmur::append_store_holds`): a release before refuses every data dir
//!   with that file, and so does not start without them;
//! - a row of `node_feature` (`YO_STORE` and the hub's name), for the other hubs, from before its first envelope goes there
//!   until after the last has left: `oy group-send-back` has to know that all lies in `stray.db`.
use crate::db::YO_STORE;
use crate::murmur::{params, sql_err, statement, Store};
use std::io::{Error, ErrorKind, Result, Write};
use std::path::Path;

/// The file with this hub's choice: `on`, or not there.
const CHOICE: &str = "yo-store";
/// What to do where Murmur finds envelopes in the file of oy 0.10.0 and 0.10.1.
pub(crate) const EARLIER: &str =
    "For a hub: put the oy of before back, start it, run `oy yo-store off`, wait until `oy yo-store` says off, then update again";

fn chosen(dir: &Path) -> Result<bool> {
    match std::fs::read_to_string(dir.join(CHOICE)) {
        Ok(text) if text.trim() == "on" => Ok(true),
        Ok(text) => Err(Error::new(ErrorKind::InvalidData, format!("{CHOICE}: \"on\" or no file, not {text:?}"))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// On the disk once it returns, whole or as before.
fn choose(dir: &Path, on: bool) -> Result<()> {
    let path = dir.join(CHOICE);
    if on {
        let new = dir.join(format!("{CHOICE}.new"));
        let mut file = std::fs::File::create(&new)?;
        file.write_all(b"on\n")?;
        file.sync_all()?;
        std::fs::rename(&new, &path)?;
    } else {
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            done => done?,
        }
    }
    std::fs::File::open(dir)?.sync_all()
}

/// This hub's choice into its node's config, before it starts: not on, what an earlier start left in `append.db` is
/// carried back.
pub(crate) fn configure(cfg: &mut murmur::Config) -> Result<()> {
    let state = if chosen(&cfg.node.data_dir)? { murmur::AppendStore::On } else { murmur::AppendStore::Back };
    cfg.append_store("message", state)
}

/// What `oy yo-store` and `oy status` say.
pub(crate) struct State {
    chosen: bool,
    held: Option<murmur::AppendState>,
}

impl State {
    /// All in `stray.db`, and so it stays: a release before may start here.
    pub(crate) fn off(&self) -> bool {
        !self.chosen && self.held.is_none()
    }

    pub(crate) fn says(&self) -> String {
        let count = |n: u64, one: &str| format!("{n} {one}{}", if n == 1 { "" } else { "s" });
        match (&self.held, self.chosen) {
            (None, false) => "off: every envelope that waits here is in stray.db".into(),
            (None, true) => "on from this hub's next start: restart it".into(),
            (Some(held), true) if held.on => {
                format!("on: {} in append.db, {} MB", count(held.rows, "envelope"), held.bytes / 1_000_000)
            }
            (Some(_), true) => "going back until this hub's next start, then on: restart it".into(),
            (Some(held), false) => format!(
                "going back: {} and {} still in append.db; no release before starts here until it says off",
                count(held.rows, "envelope"),
                count(held.deletions, "delete")
            ),
        }
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        let held = self.held.as_ref();
        serde_json::json!({"says": self.says(), "off": self.off(), "chosen": self.chosen, "on": held.is_some_and(|h| h.on),
            "rows": held.map_or(0, |h| h.rows), "deletions": held.map_or(0, |h| h.deletions),
            "bytes": held.map_or(0, |h| h.bytes)})
    }
}

impl Store {
    pub(crate) fn yo_store(&self) -> Result<State> {
        Ok(State { chosen: chosen(&self.data_dir)?, held: self.handle.append_state() })
    }

    /// `oy yo-store on`: from the next start on. The other hubs know before the first envelope can go there.
    pub(crate) async fn yo_store_on(&self) -> Result<String> {
        let _one = self.yo_choice.lock().await;
        self.note_yo_store(true).await?;
        choose(&self.data_dir, true)?;
        Ok(self.yo_store()?.says())
    }

    /// `oy yo-store off`: at once for what comes, the rest is carried back. Safe to repeat.
    pub(crate) async fn yo_store_off(&self) -> Result<String> {
        let _one = self.yo_choice.lock().await;
        // First the choice: a hub that ends in between goes on with it at its next start.
        choose(&self.data_dir, false)?;
        self.handle.append_store_back()?;
        self.yo_noted().await?;
        Ok(self.yo_store()?.says())
    }

    /// Every minute: the row the other hubs read is there while `append.db` is in use or will be, and only then.
    pub(crate) async fn keep_yo_store(&self) -> Result<()> {
        let _one = self.yo_choice.lock().await;
        self.yo_noted().await
    }

    async fn yo_noted(&self) -> Result<()> {
        let used = !self.yo_store()?.off();
        let noted = self
            .read()
            .and_then(|conn| {
                conn.prepare("SELECT 1 FROM node_feature WHERE node=?1 AND member=?2")?
                    .exists(params![self.yo_note(), self.handle.id().to_string()])
            })
            .map_err(Error::other)?;
        if used != noted {
            self.note_yo_store(used).await?;
        }
        Ok(())
    }

    fn yo_note(&self) -> String {
        format!("{YO_STORE}{}", self.node_id())
    }

    /// Committed in the mesh once it returns.
    async fn note_yo_store(&self, used: bool) -> Result<()> {
        let (note, me) = (self.yo_note(), self.handle.id().to_string());
        let write = if used {
            statement(
                "INSERT OR REPLACE INTO node_feature(node, member, fetch_all, at) VALUES (?1, ?2, 0, ?3)",
                params![note, me, crate::now_ms() as i64],
            )
        } else {
            statement("DELETE FROM node_feature WHERE node=?1", params![note])
        };
        self.batch(vec![write.map_err(Error::other)?]).await.map_err(Error::other)?;
        self.handle.read_barrier().await
    }

    /// Those of `ids` this node knows to be deleted, in whichever store.
    pub(crate) fn gone_here(&self, ids: impl Iterator<Item = u64>) -> rusqlite::Result<Vec<u64>> {
        let ids: Vec<String> = ids.map(|id| id.to_string()).collect();
        let gone = self.handle.deleted_here("message", &ids).map_err(sql_err)?;
        gone.iter().map(|id| id.parse().map_err(sql_err)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_choice_is_whole_or_as_before() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        assert!(!chosen(dir).unwrap());
        choose(dir, true).unwrap();
        choose(dir, true).unwrap();
        assert!(chosen(dir).unwrap());
        choose(dir, false).unwrap();
        choose(dir, false).unwrap();
        assert!(!chosen(dir).unwrap());
        // Never taken for one or the other: a hub that guessed would write where a release before does not look.
        std::fs::write(dir.join(CHOICE), "o").unwrap();
        assert!(chosen(dir).is_err());
    }

    #[test]
    fn it_says_when_a_release_before_may_start() {
        let held = |on| Some(murmur::AppendState { on, rows: 1, deletions: 2, bytes: 3_000_000 });
        let said = [
            (false, None, true, "off: "),
            (true, None, false, "on from this hub's next start"),
            (true, held(true), false, "on: 1 envelope in append.db, 3 MB"),
            (true, held(false), false, "going back until"),
            (false, held(false), false, "going back: 1 envelope and 2 deletes still"),
        ];
        for (chosen, held, off, says) in said {
            let state = State { chosen, held };
            assert_eq!(state.off(), off, "{says}");
            assert!(state.says().starts_with(says), "{}", state.says());
        }
    }
}
