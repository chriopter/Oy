//! The book: one table of all bot traffic, written by the executors alone. A row per Yo received or sent, with its
//! time; who it was only on one with a reminder, for a service that remembers users, or of a connected user. And
//! who connected what: a second table, of hashes.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// How long who was reminded stays readable after it is over (for the admin page); the row stays for the statistics.
const KEPT_S: i64 = 7 * 86_400;
/// A reminder this late is not sent any more.
const TOO_LATE_S: i64 = 86_400;
/// What a connected user sent, for the other side to ask for.
const ASKED: i64 = 50;
/// How long a request to connect may be allowed, and then its code turned into a key.
pub const REQUEST_S: i64 = 600;
pub const CODE_S: i64 = 300;
/// Requests of one service that wait.
const MAX_REQUESTS: i64 = 50_000;
/// Connections of one service.
const MAX_CONNECTED: i64 = 100_000;
/// Waiting reminders of one service.
const MAX_WAITING: i64 = 100_000;

/// Waiting: due and not done. Done, or far too late: over. `kind`: a connected user's, kept with its user.
const TABLE: &str = "CREATE TABLE IF NOT EXISTS NAME (
    id INTEGER PRIMARY KEY,
    bot TEXT NOT NULL,
    way TEXT NOT NULL CHECK (way IN ('received', 'sent')),
    at INTEGER NOT NULL,
    user TEXT,
    cron_due INTEGER CHECK (cron_due IS NULL OR way = 'received'),
    cron_done INTEGER,
    kind TEXT CHECK (kind IS NULL OR way = 'received'),
    CHECK (cron_due IS NOT NULL OR cron_done IS NULL),
    CHECK (user IS NULL OR cron_due IS NOT NULL OR kind IS NOT NULL)
 ) STRICT;";
/// A connection: `key` is the hash of what a call for the user carries, `out` what the other side knows them by. A
/// request: `link` is the code the app sends, `poll` the hash of what the connect page asks with, `code` that of the
/// OAuth 2 code (made of `salt` and what it asks with). `salt` of a service makes `out`.
const INDEXES: &str = "
 CREATE UNIQUE INDEX IF NOT EXISTS services_yos_waiting ON services_yos (bot, user)
    WHERE user IS NOT NULL AND cron_due IS NOT NULL AND cron_done IS NULL;
 CREATE INDEX IF NOT EXISTS services_yos_due ON services_yos (bot, cron_due)
    WHERE cron_due IS NOT NULL AND cron_done IS NULL;
 CREATE INDEX IF NOT EXISTS services_yos_user ON services_yos (bot, user) WHERE user IS NOT NULL;
 CREATE INDEX IF NOT EXISTS services_yos_at ON services_yos (bot, at);
 CREATE TABLE IF NOT EXISTS services_secrets (
    bot TEXT NOT NULL,
    user TEXT NOT NULL,
    key BLOB NOT NULL UNIQUE,
    out TEXT NOT NULL,
    PRIMARY KEY (bot, user)
 ) STRICT;
 CREATE TABLE IF NOT EXISTS services_requests (
    bot TEXT NOT NULL,
    link TEXT PRIMARY KEY,
    poll BLOB NOT NULL UNIQUE,
    salt BLOB NOT NULL,
    state TEXT NOT NULL,
    at INTEGER NOT NULL,
    user TEXT,
    declined INTEGER NOT NULL DEFAULT 0,
    code BLOB UNIQUE,
    code_at INTEGER,
    CHECK ((code IS NULL) = (code_at IS NULL) AND (code IS NULL OR user IS NOT NULL) AND (declined = 0 OR user IS NULL))
 ) STRICT;
 CREATE INDEX IF NOT EXISTS services_requests_at ON services_requests (bot, at);
 CREATE TABLE IF NOT EXISTS services_salts (bot TEXT PRIMARY KEY, salt BLOB NOT NULL) STRICT;";

pub struct Book {
    db: Mutex<Connection>,
    bot: String,
    /// On an Oy mesh (`on_mesh`): who is connected, the requests to connect, what connected users sent and the
    /// reminders are the mesh's (its shared state and timers, Oy spec 4.5); here only the counts stay.
    mesh: Option<std::path::PathBuf>,
    /// The reminder occurrences handed out by `due`, by the id they have here.
    occurrences: Mutex<std::collections::HashMap<i64, Occurrence>>,
}

/// A reminder of the mesh as Oy hands it out: its timer, that timer's occurrence, and the claim id of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Occurrence {
    pub timer: String,
    pub generation: i64,
    pub claim: String,
    due_s: i64,
}

/// What became of a request to connect.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    Waits,
    /// The code for the other side, and its state.
    Allowed(String, String),
    /// Its state.
    Declined(String),
    /// Or never there.
    Over,
}

/// A Yo of a connected user.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Kept {
    pub id: String,
    pub kind: String,
    pub at: i64,
}

/// What a job changes of the book. On the mesh all of it goes with its claim's done, in one write (Oy spec 4.5): a
/// crash or a takeover leaves all of it or none.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Changes {
    pub user: String,
    /// A Yo of a connected user, kept for the other side: its kind.
    pub keep: Option<String>,
    /// A reminder for the user at this time, instead of one that waits.
    pub remind: Option<i64>,
    /// Nothing of the user is left.
    pub forget: bool,
    /// A reminder's own job: its occurrence ends, or with `again` moves to that time.
    pub occurrence: Option<Occurrence>,
    pub again: Option<i64>,
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Reminder {
    pub id: i64,
    pub user: String,
    /// On a mesh: the timer occurrence to claim before it is sent.
    pub occurrence: Option<Occurrence>,
}

impl Book {
    pub fn open(path: &Path, bot: &str) -> rusqlite::Result<Book> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        db.pragma_update(None, "secure_delete", true)?;
        db.execute_batch(&format!("BEGIN IMMEDIATE; {}", TABLE.replace("NAME", "services_yos")))?;
        // A table of before 11/2026: no kind, and nobody without a reminder.
        let old: bool = db.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM pragma_table_info('services_yos') WHERE name = 'kind')",
            [],
            |r| r.get(0),
        )?;
        if old {
            db.execute_batch(&format!(
                "{}
                 INSERT INTO services_yos_new (id, bot, way, at, user, cron_due, cron_done)
                    SELECT id, bot, way, at, user, cron_due, cron_done FROM services_yos;
                 DROP TABLE services_yos;
                 ALTER TABLE services_yos_new RENAME TO services_yos;",
                TABLE.replace("NAME", "services_yos_new")
            ))?;
        }
        // Connections of before 11/2026 had their code in the same row.
        let old: bool = db.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('services_secrets') WHERE name = 'code')",
            [],
            |r| r.get(0),
        )?;
        if old {
            db.execute_batch("ALTER TABLE services_secrets RENAME TO services_secrets_old")?;
        }
        // Requests of before they could be declined.
        let old_requests: bool = db.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('services_requests'))
                AND NOT EXISTS (SELECT 1 FROM pragma_table_info('services_requests') WHERE name = 'declined')",
            [],
            |r| r.get(0),
        )?;
        if old_requests {
            db.execute_batch("ALTER TABLE services_requests ADD COLUMN declined INTEGER NOT NULL DEFAULT 0")?;
        }
        db.execute_batch(INDEXES)?;
        if old {
            db.execute_batch(
                "INSERT INTO services_secrets (bot, user, key, out)
                    SELECT bot, user, key, out FROM services_secrets_old WHERE key IS NOT NULL;
                 DROP TABLE services_secrets_old;",
            )?;
        }
        db.execute("INSERT INTO services_salts (bot, salt) VALUES (?1, randomblob(32)) ON CONFLICT DO NOTHING", [bot])?;
        db.execute_batch("COMMIT")?;
        Ok(Book { db: Mutex::new(db), bot: bot.to_owned(), mesh: None, occurrences: Mutex::default() })
    }

    /// From now on what is the users' lives in the mesh, through Oy's socket of this service.
    pub fn on_mesh(&mut self, socket: std::path::PathBuf) {
        self.mesh = Some(socket);
    }

    fn occurrences(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<i64, Occurrence>> {
        self.occurrences.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A Yo that came: its row.
    pub fn received(&self, now: i64) -> rusqlite::Result<i64> {
        self.row("received", now)
    }

    /// A Yo that went.
    pub fn sent(&self, now: i64) -> rusqlite::Result<i64> {
        self.row("sent", now)
    }

    fn row(&self, way: &str, now: i64) -> rusqlite::Result<i64> {
        let db = self.db();
        db.execute("INSERT INTO services_yos (bot, way, at) VALUES (?1, ?2, ?3)", params![self.bot, way, now])?;
        Ok(db.last_insert_rowid())
    }

    /// A Yo that came is a connected user's: it is kept with them.
    pub fn keep(&self, row: i64, user: &str, kind: &str) -> rusqlite::Result<()> {
        if let Some(socket) = &self.mesh {
            let _ = row;
            mesh_book::keep(socket, user, kind, crate::executor::now());
            return Ok(());
        }
        let query = "UPDATE services_yos SET user = ?3, kind = ?4 WHERE id = ?2 AND bot = ?1 AND EXISTS
            (SELECT 1 FROM services_secrets WHERE bot = ?1 AND user = ?3)";
        self.db().execute(query, params![self.bot, row, user, kind]).map(drop)
    }

    /// What a connected user sent, the newest first.
    pub fn kept(&self, user: &str, now: i64) -> rusqlite::Result<Vec<Kept>> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::kept(socket, user, now));
        }
        let db = self.db();
        let mut rows = db.prepare_cached(
            "SELECT id, kind, at FROM services_yos WHERE bot = ?1 AND user = ?2 AND kind IS NOT NULL AND at > ?3
             ORDER BY at DESC, id DESC LIMIT ?4",
        )?;
        let kept = rows.query_map(params![self.bot, user, now - KEPT_S, ASKED], |r| {
            Ok(Kept { id: r.get::<_, i64>(0)?.to_string(), kind: r.get(1)?, at: r.get(2)? })
        })?;
        kept.collect()
    }

    /// A request to connect: the code the app will send, the hash of what the connect page asks with, the other side's
    /// state. False: too many wait.
    pub fn request(&self, link: &str, poll: &[u8; 32], state: &str, now: i64) -> rusqlite::Result<bool> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::request(socket, link, poll, state, now));
        }
        let changed = self.db().execute(
            "INSERT INTO services_requests (bot, link, poll, salt, state, at) SELECT ?1, ?2, ?3, randomblob(32), ?4, ?5
             WHERE (SELECT count(*) FROM services_requests WHERE bot = ?1) < ?6",
            params![self.bot, link, poll, state, now, MAX_REQUESTS],
        )?;
        Ok(changed == 1)
    }

    /// `user` allowed a request: theirs from now on, whoever allows it too. Not one there is not, or that is over.
    pub fn allow(&self, user: &str, link: &str, now: i64) -> rusqlite::Result<bool> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::allow(socket, user, link, now));
        }
        let changed = self.db().execute(
            "UPDATE services_requests SET user = ?2
             WHERE bot = ?1 AND link = ?3 AND at > ?4 AND declined = 0 AND (user IS NULL OR user = ?2)
               AND ((SELECT count(*) FROM services_secrets WHERE bot = ?1) < ?5
                 OR EXISTS (SELECT 1 FROM services_secrets WHERE bot = ?1 AND user = ?2))",
            params![self.bot, user, link, now - REQUEST_S, MAX_CONNECTED],
        )?;
        Ok(changed == 1)
    }

    /// A request was declined, by whoever opened its link first: nobody allows it any more.
    pub fn decline(&self, link: &str, now: i64) -> rusqlite::Result<()> {
        if let Some(socket) = &self.mesh {
            mesh_book::decline(socket, link, now);
            return Ok(());
        }
        let query =
            "UPDATE services_requests SET declined = 1 WHERE bot = ?1 AND link = ?2 AND at > ?3 AND user IS NULL";
        self.db().execute(query, params![self.bot, link, now - REQUEST_S]).map(drop)
    }

    /// What became of a request, by what the connect page asks with. Once allowed its code, the same each time: an answer
    /// lost, or asked for twice, is no harm, and it becomes a key once.
    pub fn asked(&self, poll: &str, now: i64) -> rusqlite::Result<Request> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::asked(socket, poll, now));
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        let hash: [u8; 32] = Sha256::digest(poll).into();
        let found = tx
            .query_row(
                "SELECT declined, user IS NOT NULL, salt, state, coalesce(code_at + ?4 > ?3, at + ?5 > ?3)
                 FROM services_requests WHERE bot = ?1 AND poll = ?2",
                params![self.bot, hash, now, CODE_S, REQUEST_S],
                |r| {
                    let (declined, allowed): (bool, bool) = (r.get(0)?, r.get(1)?);
                    Ok((declined, allowed, r.get::<_, Vec<u8>>(2)?, r.get::<_, String>(3)?, r.get::<_, bool>(4)?))
                },
            )
            .optional()?;
        let Some((declined, allowed, salt, state, true)) = found else { return Ok(Request::Over) };
        if declined {
            return Ok(Request::Declined(state));
        }
        if !allowed {
            return Ok(Request::Waits);
        }
        let code = URL_SAFE_NO_PAD.encode(Sha256::new().chain_update(salt).chain_update(poll).finalize());
        tx.execute(
            "UPDATE services_requests SET code = ?3, code_at = ?4 WHERE bot = ?1 AND poll = ?2 AND code IS NULL",
            params![self.bot, hash, Sha256::digest(&code).as_slice(), now],
        )?;
        tx.commit()?;
        Ok(Request::Allowed(code, state))
    }

    /// `user` is connected no more, and nothing is kept of theirs but a reminder.
    /// Whether they were, or had allowed it.
    pub fn disconnect(&self, user: &str) -> rusqlite::Result<bool> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::disconnect(socket, user));
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        let who = params![self.bot, user];
        let was = tx.execute("DELETE FROM services_secrets WHERE bot = ?1 AND user = ?2", who)?;
        let allowed = tx.execute("DELETE FROM services_requests WHERE bot = ?1 AND user = ?2", who)?;
        tx.execute(
            "UPDATE services_yos SET kind = NULL, user = iif(cron_due IS NULL, NULL, user)
             WHERE bot = ?1 AND user = ?2 AND kind IS NOT NULL",
            who,
        )?;
        tx.commit()?;
        Ok(was + allowed > 0)
    }

    /// The code of a request becomes its user's key, once: the user, and the code the app sent. What the other side
    /// knows them by stays the same, also after an end.
    pub fn exchange(&self, code: &str, key: &[u8; 32], now: i64) -> rusqlite::Result<Option<(String, String)>> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::exchange(socket, code, key, now));
        }
        let mut db = self.db();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let found: Option<(String, String)> = tx
            .query_row(
                "DELETE FROM services_requests WHERE bot = ?1 AND code = ?2 AND code_at > ?3 RETURNING user, link",
                params![self.bot, Sha256::digest(code).as_slice(), now - CODE_S],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((user, _)) = &found {
            let query = "SELECT salt FROM services_salts WHERE bot = ?1";
            let salt: Vec<u8> = tx.query_row(query, [&self.bot], |r| r.get(0))?;
            let out = URL_SAFE_NO_PAD.encode(Sha256::new().chain_update(salt).chain_update(user).finalize());
            let made = tx.execute(
                "INSERT INTO services_secrets (bot, user, key, out) SELECT ?1, ?2, ?3, ?4
                 WHERE (SELECT count(*) FROM services_secrets WHERE bot = ?1) < ?5
                    OR EXISTS (SELECT 1 FROM services_secrets WHERE bot = ?1 AND user = ?2)
                 ON CONFLICT (bot, user) DO UPDATE SET key = excluded.key, out = excluded.out",
                params![self.bot, user, key, out, MAX_CONNECTED],
            )?;
            // Too many meanwhile: nothing of it is done.
            if made == 0 {
                return Ok(None);
            }
        }
        tx.commit()?;
        Ok(found)
    }

    /// Whom a call with this key is for, and what the other side knows them by.
    pub fn connected_by(&self, key: &[u8; 32]) -> rusqlite::Result<Option<(String, String)>> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::connected_by(socket, key));
        }
        let query = "SELECT user, out FROM services_secrets WHERE bot = ?1 AND key = ?2";
        self.db().query_row(query, params![self.bot, key], |r| Ok((r.get(0)?, r.get(1)?))).optional()
    }

    /// What the other side knows `user` by, if connected.
    pub fn out(&self, user: &str) -> rusqlite::Result<Option<String>> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::out(socket, user));
        }
        let query = "SELECT out FROM services_secrets WHERE bot = ?1 AND user = ?2";
        self.db().query_row(query, params![self.bot, user], |r| r.get(0)).optional()
    }

    /// How many went since `since`.
    pub fn sent_since(&self, since: i64) -> rusqlite::Result<usize> {
        self.db().query_row(
            "SELECT count(*) FROM services_yos WHERE bot = ?1 AND way = 'sent' AND at > ?2",
            params![self.bot, since],
            |r| r.get::<_, i64>(0).map(|n| n as usize),
        )
    }

    /// A reminder of `user`, on the row of the Yo that asked for it, instead of one that waits.
    pub fn remind(&self, row: i64, user: &str, due: i64) -> rusqlite::Result<()> {
        if let Some(socket) = &self.mesh {
            let _ = row;
            mesh_book::remind(socket, user, due);
            return Ok(());
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        unremind(&tx, &self.bot, user)?;
        tx.execute(
            "UPDATE services_yos SET user = ?3, cron_due = ?4 WHERE id = ?2 AND bot = ?1 AND (SELECT count(*) FROM services_yos
             WHERE bot = ?1 AND cron_due IS NOT NULL AND cron_done IS NULL) < ?5",
            params![self.bot, row, user, due, MAX_WAITING],
        )?;
        tx.commit()
    }

    /// Whether a reminder of `user` waits.
    pub fn remembers(&self, user: &str, now: i64) -> rusqlite::Result<bool> {
        if let Some(socket) = &self.mesh {
            return Ok(mesh_book::remembers(socket, user, now));
        }
        self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM services_yos WHERE bot = ?1 AND user = ?2 AND cron_done IS NULL AND cron_due > ?3)",
            params![self.bot, user, now - TOO_LATE_S],
            |r| r.get(0),
        )
    }

    /// Waiting reminders whose time has come, the oldest first.
    pub fn due(&self, now: i64) -> rusqlite::Result<Vec<Reminder>> {
        if let Some(socket) = &self.mesh {
            let due = mesh_book::due(socket, now);
            let mut occurrences = self.occurrences();
            occurrences.retain(|id, _| due.iter().any(|(n, _)| n == id));
            for (id, reminder) in &due {
                if let Some(occurrence) = &reminder.occurrence {
                    occurrences.insert(*id, occurrence.clone());
                }
            }
            return Ok(due.into_iter().map(|(_, r)| r).collect());
        }
        let db = self.db();
        let mut rows = db.prepare_cached(
            "SELECT id, user FROM services_yos WHERE bot = ?1 AND cron_due > ?2 AND cron_due <= ?3 AND cron_done IS NULL
             AND user IS NOT NULL ORDER BY cron_due LIMIT 1000",
        )?;
        let reminders = rows.query_map(params![self.bot, now - TOO_LATE_S, now], |r| {
            Ok(Reminder { id: r.get(0)?, user: r.get(1)?, occurrence: None })
        })?;
        reminders.collect()
    }

    /// Whether a reminder still waits (not forgotten or replaced meanwhile).
    pub fn waits(&self, id: i64) -> rusqlite::Result<bool> {
        if self.mesh.is_some() {
            return Ok(self.occurrences().contains_key(&id));
        }
        let query =
            "SELECT EXISTS (SELECT 1 FROM services_yos WHERE id = ?1 AND user IS NOT NULL AND cron_done IS NULL)";
        self.db().query_row(query, [id], |r| r.get(0))
    }

    /// On the mesh: a job's changes as state rows (`{key, value, version}`, each read now for compare and set) and
    /// timer changes, for its claim's done.
    pub fn job_writes(&self, changes: &Changes) -> Option<(Vec<serde_json::Value>, Vec<serde_json::Value>)> {
        self.mesh.as_ref().map(|socket| mesh_book::job_writes(socket, changes))
    }

    /// The timer occurrence of a reminder job on the mesh.
    pub fn occurrence(&self, id: i64) -> Option<Occurrence> {
        self.occurrences().get(&id).cloned()
    }

    /// A reminder job on the mesh is over (what it changed went with its done): only forgotten here.
    pub fn finished(&self, id: i64) {
        self.occurrences().remove(&id);
    }

    /// A reminder was sent.
    pub fn done(&self, id: i64, now: i64) -> rusqlite::Result<()> {
        if let Some(socket) = &self.mesh {
            let _ = now;
            // The occurrence was ended in its claim's done write; its marker goes unless a new reminder came.
            if let Some(occurrence) = self.occurrences().remove(&id) {
                let user = occurrence.timer.trim_start_matches("remind:").to_owned();
                mesh_book::sent(socket, &user, &occurrence);
            }
            return Ok(());
        }
        let query =
            "UPDATE services_yos SET cron_done = ?2 WHERE id = ?1 AND cron_due IS NOT NULL AND cron_done IS NULL";
        self.db().execute(query, [id, now]).map(drop)
    }

    /// A reminder whose send failed: on the mesh, its occurrence ended with its claim, so it is set again (the SQLite
    /// book keeps it waiting by itself).
    pub fn again(&self, id: i64, now: i64) {
        if let Some(socket) = &self.mesh {
            if let Some(occurrence) = self.occurrences().remove(&id) {
                let user = occurrence.timer.trim_start_matches("remind:").to_owned();
                mesh_book::again(socket, &user, &occurrence, now);
            }
        }
    }

    /// Nothing of `user` is left.
    pub fn forget(&self, user: &str) -> rusqlite::Result<()> {
        if let Some(socket) = &self.mesh {
            mesh_book::forget(socket, user);
            return Ok(());
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        unremind(&tx, &self.bot, user)?;
        tx.execute("UPDATE services_yos SET user = NULL WHERE bot = ?1 AND user = ?2", params![self.bot, user])?;
        tx.commit()
    }

    /// What is over for `KEPT_S` loses its user.
    pub fn tidy(&self, now: i64) -> rusqlite::Result<()> {
        if let Some(socket) = &self.mesh {
            mesh_book::tidy(socket, now);
        }
        self.db().execute(
            "UPDATE services_yos SET user = NULL
             WHERE bot = ?1 AND user IS NOT NULL AND coalesce(cron_done, cron_due + ?3, at) < ?2",
            params![self.bot, now - KEPT_S, TOO_LATE_S],
        )?;
        self.db().execute(
            "DELETE FROM services_requests WHERE bot = ?1 AND coalesce(code_at + ?3, at + ?4) <= ?2",
            params![self.bot, now, CODE_S, REQUEST_S],
        )?;
        Ok(())
    }
}

/// The waiting reminder of a user is none any more: its row a plain Yo again.
fn unremind(db: &Connection, bot: &str, user: &str) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE services_yos SET user = iif(kind IS NULL, NULL, user), cron_due = NULL
         WHERE bot = ?1 AND user = ?2 AND cron_due IS NOT NULL AND cron_done IS NULL",
        params![bot, user],
    )?;
    Ok(())
}

/// The mesh's form of the book (Oy spec 4.5): a row of shared state per thing, each changed by compare and set.
///   conn:USER    {key, out}       a connected user: the hash of their key, what the other side knows them by
///   key:HASH     USER             whom a key is of
///   req:LINK     {poll, salt, state, at, user, declined, code, code_at}   a request to connect
///   poll:HASH    LINK, code:HASH  LINK   the request a connect page or a code asks for
///   ureq:USER    [LINK]           the requests a user allowed
///   kept:USER    [{id, kind, at}] what a connected user sent, the newest first; each for 7 days (`tidy`)
///   rem:USER     DUE              a reminder waits (its timer: remind:USER); gone a day after DUE at the latest
///   gone:USER    WHEN             disconnected then: no request of before is exchanged; gone after REQUEST_S + CODE_S
/// What a job changes of these (kept, reminded, forgotten, its own reminder ended) goes with its claim's done, in one
/// write (`job_writes`).
///   salt                          what the other side's names of the users are made with
mod mesh_book {
    use super::*;
    use crate::mesh;
    use serde_json::{json, Value};
    use std::path::Path;

    pub fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2).filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()).collect()
    }

    pub fn random_hex(n: usize) -> String {
        let mut bytes = vec![0u8; n];
        let _ = getrandom::fill(&mut bytes);
        hex(&bytes)
    }

    fn get(socket: &Path, key: &str) -> Option<Value> {
        mesh::state(socket, key).0
    }

    /// Sets a row whatever it was.
    fn set(socket: &Path, key: &str, value: Option<Value>) -> bool {
        match mesh::update(socket, key, |_| (Some(value.clone()), ())) {
            Ok(()) => true,
            Err(why) => {
                eprintln!("{why}");
                false
            }
        }
    }

    /// `mesh::update`, its failure said and answered by `or`.
    fn change<T>(socket: &Path, key: &str, or: T, f: impl FnMut(Option<&Value>) -> (Option<Option<Value>>, T)) -> T {
        mesh::update(socket, key, f).unwrap_or_else(|why| {
            eprintln!("{why}");
            or
        })
    }

    /// When `user` was last disconnected: a request made before it is never exchanged, whatever raced with it.
    fn gone(socket: &Path, user: &str) -> i64 {
        get(socket, &format!("gone:{user}")).and_then(|v| v.as_i64()).unwrap_or(i64::MIN)
    }

    pub fn keep(socket: &Path, user: &str, kind: &str, now: i64) {
        if get(socket, &format!("conn:{user}")).is_none() {
            return;
        }
        let item = json!({ "id": random_hex(8), "kind": kind, "at": now });
        change(socket, &format!("kept:{user}"), (), |old| {
            let mut list: Vec<Value> = old.and_then(Value::as_array).cloned().unwrap_or_default();
            list.retain(|k| k["at"].as_i64().is_some_and(|at| at > now - KEPT_S));
            list.insert(0, item.clone());
            list.truncate(ASKED as usize);
            (Some(Some(Value::Array(list))), ())
        });
    }

    pub fn kept(socket: &Path, user: &str, now: i64) -> Vec<Kept> {
        let list = get(socket, &format!("kept:{user}")).and_then(|v| v.as_array().cloned()).unwrap_or_default();
        list.iter()
            .filter_map(|k| {
                let at = k["at"].as_i64().filter(|at| *at > now - KEPT_S)?;
                Some(Kept { id: k["id"].as_str()?.to_owned(), kind: k["kind"].as_str()?.to_owned(), at })
            })
            .take(ASKED as usize)
            .collect()
    }

    pub fn request(socket: &Path, link: &str, poll: &[u8; 32], state: &str, now: i64) -> bool {
        let made = change(socket, &format!("req:{link}"), false, |old| match old {
            Some(_) => (None, false),
            None => {
                let request = json!({ "poll": hex(poll), "salt": random_hex(32), "state": state, "at": now,
                                      "user": null, "declined": false, "code": null, "code_at": null });
                (Some(Some(request)), true)
            }
        });
        made && set(socket, &format!("poll:{}", hex(poll)), Some(json!(link)))
    }

    pub fn allow(socket: &Path, user: &str, link: &str, now: i64) -> bool {
        let allowed = change(socket, &format!("req:{link}"), false, |old| {
            let Some(request) = old.filter(|r| {
                r["at"].as_i64().unwrap_or(0) > now - REQUEST_S
                    && r["declined"] != true
                    && (r["user"].is_null() || r["user"] == user)
            }) else {
                return (None, false);
            };
            let mut request = request.clone();
            request["user"] = json!(user);
            (Some(Some(request)), true)
        });
        if allowed {
            // For `disconnect` to say it was allowed; what it revokes rests on `gone:`, not on this list.
            change(socket, &format!("ureq:{user}"), (), |old| {
                let mut links: Vec<Value> = old.and_then(Value::as_array).cloned().unwrap_or_default();
                if !links.contains(&json!(link)) {
                    links.push(json!(link));
                }
                let len = links.len();
                (Some(Some(Value::Array(links.split_off(len.saturating_sub(64))))), ())
            });
        }
        allowed
    }

    pub fn decline(socket: &Path, link: &str, now: i64) {
        change(socket, &format!("req:{link}"), (), |old| match old {
            Some(r) if r["at"].as_i64().unwrap_or(0) > now - REQUEST_S && r["user"].is_null() => {
                let mut r = r.clone();
                r["declined"] = json!(true);
                (Some(Some(r)), ())
            }
            _ => (None, ()),
        });
    }

    pub fn asked(socket: &Path, poll: &str, now: i64) -> Request {
        let hash: [u8; 32] = Sha256::digest(poll).into();
        let Some(link) = get(socket, &format!("poll:{}", hex(&hash))).and_then(|v| v.as_str().map(str::to_owned))
        else {
            return Request::Over;
        };
        let asked = change(socket, &format!("req:{link}"), Request::Over, |old| {
            let Some(r) = old else { return (None, Request::Over) };
            if r["user"].as_str().is_some_and(|user| gone(socket, user) >= r["at"].as_i64().unwrap_or(0)) {
                return (None, Request::Over);
            }
            let live = match r["code_at"].as_i64() {
                Some(at) => at + CODE_S > now,
                None => r["at"].as_i64().unwrap_or(0) + REQUEST_S > now,
            };
            let state = r["state"].as_str().unwrap_or_default().to_owned();
            if !live {
                return (None, Request::Over);
            }
            if r["declined"] == true {
                return (None, Request::Declined(state));
            }
            if r["user"].is_null() {
                return (None, Request::Waits);
            }
            let salt = unhex(r["salt"].as_str().unwrap_or_default());
            let code = URL_SAFE_NO_PAD.encode(Sha256::new().chain_update(salt).chain_update(poll).finalize());
            if !r["code"].is_null() {
                return (None, Request::Allowed(code, state));
            }
            let mut r = r.clone();
            r["code"] = json!(hex(&Sha256::digest(&code)));
            r["code_at"] = json!(now);
            (Some(Some(r)), Request::Allowed(code, state))
        });
        // The code finds its request by this, as the SQLite book by its column.
        if let Request::Allowed(code, _) = &asked {
            if !set(socket, &format!("code:{}", hex(&Sha256::digest(code))), Some(json!(link))) {
                return Request::Over;
            }
        }
        asked
    }

    pub fn exchange(socket: &Path, code: &str, key: &[u8; 32], now: i64) -> Option<(String, String)> {
        let hash = hex(&Sha256::digest(code));
        let link = get(socket, &format!("code:{hash}"))?.as_str()?.to_owned();
        // The request of this code, taken once: whoever deletes it first has it.
        let taken = change(socket, &format!("req:{link}"), None, |old| match old {
            Some(r) if r["code"] == hash.as_str() && r["code_at"].as_i64().is_some_and(|at| at > now - CODE_S) => {
                let user = r["user"].as_str().unwrap_or_default().to_owned();
                (Some(None), Some((user, r["poll"].clone(), r["at"].as_i64().unwrap_or(0))))
            }
            _ => (None, None),
        });
        let (user, poll, at) = taken?;
        set(socket, &format!("poll:{}", poll.as_str().unwrap_or_default()), None);
        set(socket, &format!("code:{hash}"), None);
        if gone(socket, &user) >= at {
            return None;
        }
        let salt = change(socket, "salt", None, |old| match old.and_then(Value::as_str) {
            Some(salt) => (None, Some(salt.to_owned())),
            None => {
                let salt = random_hex(32);
                (Some(Some(json!(salt))), Some(salt))
            }
        })?;
        let out = URL_SAFE_NO_PAD.encode(Sha256::new().chain_update(unhex(&salt)).chain_update(&user).finalize());
        // The index first: a key handed out is always found (an index without its connection finds nothing).
        if !set(socket, &format!("key:{}", hex(key)), Some(json!(user))) {
            return None;
        }
        let old_key = mesh::update(socket, &format!("conn:{user}"), |old| {
            let before = old.and_then(|c| c["key"].as_str().map(str::to_owned));
            (Some(Some(json!({ "key": hex(key), "out": out }))), before)
        })
        .ok()?;
        if let Some(old) = old_key.filter(|k| *k != hex(key)) {
            set(socket, &format!("key:{old}"), None);
        }
        // A disconnect that came meanwhile wins: what this wrote goes again.
        if gone(socket, &user) >= at {
            disconnect(socket, &user);
            return None;
        }
        Some((user, link))
    }

    pub fn connected_by(socket: &Path, key: &[u8; 32]) -> Option<(String, String)> {
        let user = get(socket, &format!("key:{}", hex(key)))?.as_str()?.to_owned();
        let connection = get(socket, &format!("conn:{user}"))?;
        // The index may be older than the connection: only the key the connection has now counts.
        if connection["key"] != hex(key).as_str() {
            return None;
        }
        Some((user, connection["out"].as_str()?.to_owned()))
    }

    pub fn out(socket: &Path, user: &str) -> Option<String> {
        get(socket, &format!("conn:{user}"))?["out"].as_str().map(str::to_owned)
    }

    pub fn disconnect(socket: &Path, user: &str) -> bool {
        set(socket, &format!("gone:{user}"), Some(json!(crate::executor::now())));
        let key = change(socket, &format!("conn:{user}"), None, |old| match old {
            Some(c) => (Some(None), Some(c["key"].as_str().unwrap_or_default().to_owned())),
            None => (None, None),
        });
        if let Some(key) = &key {
            set(socket, &format!("key:{key}"), None);
        }
        let links = change(socket, &format!("ureq:{user}"), Vec::new(), |old| match old {
            Some(l) => (Some(None), l.as_array().cloned().unwrap_or_default()),
            None => (None, Vec::new()),
        });
        let mut allowed = false;
        for link in links.iter().filter_map(Value::as_str) {
            allowed |= change(socket, &format!("req:{link}"), false, |old| match old {
                Some(r) if r["user"] == user => (Some(None), true),
                _ => (None, false),
            });
        }
        set(socket, &format!("kept:{user}"), None);
        key.is_some() || allowed
    }

    pub fn remind(socket: &Path, user: &str, due: i64) {
        set(socket, &format!("rem:{user}"), Some(json!(due)));
        mesh::set_timer(socket, &format!("remind:{user}"), due * 1000, user);
    }

    pub fn remembers(socket: &Path, user: &str, now: i64) -> bool {
        get(socket, &format!("rem:{user}")).and_then(|d| d.as_i64()).is_some_and(|due| due > now - TOO_LATE_S)
    }

    /// The reminders of the mesh this instance may send now, each with its occurrence.
    pub fn due(socket: &Path, now: i64) -> Vec<(i64, Reminder)> {
        let mut out = Vec::new();
        for timer in mesh::due(socket) {
            let (Some(id), Some(generation), Some(claim), Some(due), Some(user)) = (
                timer["id"].as_str().filter(|id| id.starts_with("remind:")),
                timer["generation"].as_i64(),
                timer["claim"].as_str(),
                timer["due"].as_i64(),
                timer["data"].as_str(),
            ) else {
                continue;
            };
            // Far too late (every instance was down a day): not sent any more.
            if due / 1000 <= now - TOO_LATE_S {
                mesh::remove_timer(socket, id);
                continue;
            }
            let number = i64::from_str_radix(&claim[..15], 16).unwrap_or(0);
            let occurrence =
                Occurrence { timer: id.to_owned(), generation, claim: claim.to_owned(), due_s: due / 1000 };
            out.push((number, Reminder { id: number, user: user.to_owned(), occurrence: Some(occurrence) }));
        }
        out
    }

    /// Sent: the reminder waits no more, unless a new one came meanwhile.
    pub fn sent(socket: &Path, user: &str, occurrence: &Occurrence) {
        change(socket, &format!("rem:{user}"), (), |old| match old.and_then(Value::as_i64) {
            Some(due) if due == occurrence.due_s => (Some(None), ()),
            _ => (None, ()),
        });
    }

    /// Not sent after all (its send failed): again in 10 minutes, unless a new reminder came meanwhile.
    pub fn again(socket: &Path, user: &str, occurrence: &Occurrence, now: i64) {
        // The marker moves with it, only if it is still this reminder's (one set meanwhile wins).
        let moved = change(socket, &format!("rem:{user}"), false, |old| match old.and_then(Value::as_i64) {
            Some(due) if due == occurrence.due_s => (Some(Some(json!(now + 600))), true),
            _ => (None, false),
        });
        if moved {
            mesh::set_timer(socket, &occurrence.timer, (now + 600) * 1000, user);
        }
    }

    pub fn forget(socket: &Path, user: &str) {
        mesh::remove_timer(socket, &format!("remind:{user}"));
        set(socket, &format!("rem:{user}"), None);
        set(socket, &format!("kept:{user}"), None);
    }

    /// A job's changes (`Changes`), as rows read now: what goes with its claim's done.
    pub fn job_writes(socket: &Path, c: &Changes) -> (Vec<Value>, Vec<Value>) {
        let user = &c.user;
        let mut state = Vec::new();
        let mut put = |key: String, version: i64, value: Option<Value>| {
            state.push(json!({ "key": key, "value": value.map(|v| v.to_string()), "version": version }));
        };
        if c.forget || c.keep.is_some() {
            let key = format!("kept:{user}");
            let (old, version) = mesh::state(socket, &key);
            if c.forget {
                if old.is_some() {
                    put(key, version, None);
                }
            } else if let Some(kind) = c.keep.as_ref().filter(|_| get(socket, &format!("conn:{user}")).is_some()) {
                let mut list: Vec<Value> = old.as_ref().and_then(Value::as_array).cloned().unwrap_or_default();
                list.retain(|k| k["at"].as_i64().is_some_and(|at| at > c.now - KEPT_S));
                list.insert(0, json!({ "id": random_hex(8), "kind": kind, "at": c.now }));
                list.truncate(ASKED as usize);
                put(key, version, Some(Value::Array(list)));
            }
        }
        let own = format!("remind:{user}");
        if c.remind.is_some() || c.forget || c.occurrence.is_some() {
            let key = format!("rem:{user}");
            let (old, version) = mesh::state(socket, &key);
            let due = old.as_ref().and_then(Value::as_i64);
            let new = match (c.remind, &c.occurrence) {
                (Some(at), _) => Some(Some(json!(at))),
                _ if c.forget => due.map(|_| None),
                // A reminder whose script failed: its own marker (one set meanwhile stays) moves with it. One that is
                // sent keeps its marker until then (`sent`; `again` needs it if the send fails).
                (None, Some(o)) if c.again.is_some() && due == Some(o.due_s) => Some(c.again.map(|at| json!(at))),
                _ => None,
            };
            if let Some(new) = new {
                put(key, version, new);
            }
        }
        let mut timers = Vec::new();
        if let Some(o) = &c.occurrence {
            timers.push(json!({ "id": o.timer, "due": c.again.map(|at| at * 1000), "generation": o.generation }));
        }
        if let Some(at) = c.remind {
            timers.push(json!({ "id": own, "due": at * 1000, "data": user }));
        } else if c.forget && c.occurrence.as_ref().is_none_or(|o| o.timer != own) {
            timers.push(json!({ "id": own, "due": null }));
        }
        (state, timers)
    }

    /// Every key of a prefix, past Oy's 1000 a listing: a full listing is listed again by each next hex digit (user
    /// ids and hashes are hex).
    fn all_keys(socket: &Path, prefix: &str) -> Vec<String> {
        let keys = mesh::keys(socket, prefix);
        if keys.len() < 1000 || prefix.len() > 80 {
            return keys;
        }
        "0123456789abcdef".chars().flat_map(|c| all_keys(socket, &format!("{prefix}{c}"))).collect()
    }

    /// Requests that are over go; and what holds a user id past its time (YoIP §3.5): what a connected user sent after
    /// `KEPT_S`, a reminder's marker once far too late, a disconnect's mark once no request of before can be exchanged.
    pub fn tidy(socket: &Path, now: i64) {
        for name in all_keys(socket, "kept:") {
            change(socket, &name, (), |old| {
                let Some(list) = old.and_then(Value::as_array) else { return (None, ()) };
                let fresh: Vec<Value> =
                    list.iter().filter(|k| k["at"].as_i64().is_some_and(|at| at > now - KEPT_S)).cloned().collect();
                match fresh.len() {
                    n if n == list.len() => (None, ()),
                    0 => (Some(None), ()),
                    _ => (Some(Some(Value::Array(fresh))), ()),
                }
            });
        }
        for name in all_keys(socket, "rem:") {
            change(socket, &name, (), |old| match old.and_then(Value::as_i64) {
                Some(due) if due <= now - TOO_LATE_S => (Some(None), ()),
                _ => (None, ()),
            });
        }
        for name in all_keys(socket, "gone:") {
            change(socket, &name, (), |old| match old.and_then(Value::as_i64) {
                Some(at) if at + REQUEST_S + CODE_S < now => (Some(None), ()),
                _ => (None, ()),
            });
        }
        tidy_requests(socket, now);
    }

    /// Requests that are over go.
    fn tidy_requests(socket: &Path, now: i64) {
        for name in mesh::keys(socket, "req:") {
            let gone = change(socket, &name, None, |old| match old {
                Some(r) => {
                    let over = match r["code_at"].as_i64() {
                        Some(at) => at + CODE_S <= now,
                        None => r["at"].as_i64().unwrap_or(0) + REQUEST_S <= now,
                    };
                    (over.then_some(None), over.then(|| (r["poll"].clone(), r["code"].clone())))
                }
                None => (None, None),
            });
            // Its indexes go with it.
            if let Some((poll, code)) = gone {
                set(socket, &format!("poll:{}", poll.as_str().unwrap_or_default()), None);
                if let Some(code) = code.as_str() {
                    set(socket, &format!("code:{code}"), None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn book() -> Book {
        Book::open(Path::new(":memory:"), "DST").unwrap()
    }

    fn count(book: &Book, clause: &str) -> i64 {
        book.db().query_row(&format!("SELECT count(*) FROM services_yos WHERE {clause}"), [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn plain_traffic_has_a_time_and_nobody() {
        let book = book();
        book.received(10).unwrap();
        book.sent(11).unwrap();
        assert_eq!((book.sent_since(10).unwrap(), book.sent_since(11).unwrap()), (1, 0));
        assert_eq!(count(&book, "user IS NULL AND cron_due IS NULL"), 2);
        for bad in ["'received', 1, 'a', NULL, NULL", "'sent', 1, 'a', 5, NULL", "'received', 1, NULL, NULL, 5"] {
            let row = format!("INSERT INTO services_yos (bot, way, at, user, cron_due, cron_done) VALUES ('X', {bad})");
            assert!(book.db().execute(&row, []).is_err(), "no user without a reminder, whatever asks for it: {bad}");
        }
    }

    #[test]
    fn a_reminder_comes_due_once_and_is_done() {
        let book = book();
        let row = book.received(10).unwrap();
        book.remind(row, "a", 100).unwrap();
        assert_eq!(count(&book, "1"), 1, "on the Yo's own row");
        assert!(book.remembers("a", 50).unwrap() && !book.remembers("b", 50).unwrap());
        assert_eq!(book.due(99).unwrap(), []);
        assert_eq!(book.due(100).unwrap(), [Reminder { id: row, user: "a".into(), occurrence: None }]);
        book.done(row, 101).unwrap();
        book.done(row, 102).unwrap();
        assert_eq!(count(&book, "cron_done = 101"), 1);
        assert!(book.due(1000).unwrap().is_empty() && !book.waits(row).unwrap() && !book.remembers("a", 102).unwrap());
        book.tidy(101 + KEPT_S).unwrap();
        assert_eq!(count(&book, "user = 'a'"), 1);
        book.tidy(102 + KEPT_S).unwrap();
        assert_eq!(count(&book, "user IS NULL AND cron_done = 101"), 1);
    }

    #[test]
    fn one_waits_per_user_and_forgetting_leaves_nothing() {
        let book = book();
        let (first, second, other) = (book.received(1).unwrap(), book.received(2).unwrap(), book.received(3).unwrap());
        book.remind(first, "a", 50).unwrap();
        book.remind(second, "a", 60).unwrap();
        book.remind(other, "b", 70).unwrap();
        assert!(!book.waits(first).unwrap() && book.waits(second).unwrap());
        assert_eq!(count(&book, "cron_due IS NOT NULL"), 2, "the first is a plain Yo again");
        book.forget("a").unwrap();
        assert_eq!(count(&book, "user = 'a' OR cron_due = 60"), 0);
        assert_eq!(book.due(80).unwrap().len(), 1);
    }

    #[test]
    fn too_late_is_never_sent_and_loses_its_user() {
        let book = book();
        let row = book.received(1).unwrap();
        book.remind(row, "a", 100).unwrap();
        assert_eq!(book.due(100 + TOO_LATE_S - 1).unwrap().len(), 1);
        assert_eq!(book.due(100 + TOO_LATE_S).unwrap(), []);
        assert!(!book.remembers("a", 100 + TOO_LATE_S).unwrap());
        book.tidy(101 + TOO_LATE_S + KEPT_S).unwrap();
        assert_eq!(count(&book, "user IS NULL AND cron_due = 100"), 1);
    }

    #[test]
    fn a_connection_is_made_once_and_its_yos_are_kept() {
        let book = book();
        let code = |poll: &str, now| match book.asked(poll, now).unwrap() {
            Request::Allowed(code, state) => {
                assert_eq!(state, "s");
                code
            }
            other => panic!("{other:?}"),
        };
        let request = |link: &str, poll: &str, now| {
            assert!(book.request(link, &Sha256::digest(poll).into(), "s", now).unwrap());
        };
        assert!(!book.allow("a", "l", 100).unwrap(), "no request, nothing allowed");
        request("l", "p", 100);
        assert_eq!((book.asked("p", 101).unwrap(), book.asked("x", 101).unwrap()), (Request::Waits, Request::Over));
        assert_eq!(book.asked("p", 100 + REQUEST_S).unwrap(), Request::Over);
        assert!(!book.allow("a", "l", 100 + REQUEST_S).unwrap(), "too late");
        assert!(book.allow("a", "l", 101).unwrap() && book.allow("a", "l", 102).unwrap());
        assert!(!book.allow("b", "l", 102).unwrap(), "the first is the one");
        assert_eq!(book.out("a").unwrap(), None);
        let first = code("p", 110);
        assert_eq!(code("p", 111), first);
        assert_eq!(book.asked("p", 110 + CODE_S).unwrap(), Request::Over);
        assert_eq!(book.exchange("p", &[2; 32], 111).unwrap(), None);
        assert_eq!(book.exchange(&first, &[2; 32], 110 + CODE_S).unwrap(), None, "too late");
        assert_eq!(book.exchange(&first, &[2; 32], 111).unwrap(), Some(("a".into(), "l".into())));
        assert_eq!(book.exchange(&first, &[3; 32], 112).unwrap(), None, "once");
        assert_eq!(book.asked("p", 112).unwrap(), Request::Over);
        assert!(!book.allow("a", "l", 112).unwrap(), "no second time");
        let out = book.out("a").unwrap().unwrap();
        assert_eq!(book.connected_by(&[2; 32]).unwrap(), Some(("a".into(), out.clone())));
        assert_eq!(book.connected_by(&[3; 32]).unwrap(), None);
        request("m", "q", 200);
        book.allow("a", "m", 201).unwrap();
        let second = code("q", 202);
        assert!(book.connected_by(&[2; 32]).unwrap().is_some(), "until the new one is made");
        book.exchange(&second, &[4; 32], 203).unwrap().unwrap();
        assert_eq!(book.connected_by(&[2; 32]).unwrap(), None);
        assert_eq!(book.out("a").unwrap(), Some(out.clone()), "the same as before");
        request("n", "r", 300);
        book.allow("b", "n", 301).unwrap();
        let third = code("r", 302);
        assert!(book.disconnect("b").unwrap() && !book.disconnect("b").unwrap());
        assert_eq!(book.exchange(&third, &[5; 32], 303).unwrap(), None, "ended");
        // An approval that failed, and a disconnect: nothing of it comes later.
        request("late", "late", 350);
        {
            let db = book.db();
            db.execute_batch(
                "CREATE TEMP TRIGGER full BEFORE UPDATE ON services_requests BEGIN SELECT RAISE(ABORT, 'full'); END",
            )
            .unwrap();
        }
        assert!(book.allow("a", "late", 351).is_err());
        assert!(book.disconnect("a").unwrap());
        book.db().execute_batch("DROP TRIGGER full").unwrap();
        assert_eq!(book.asked("late", 352).unwrap(), Request::Waits);
        assert_eq!(book.out("a").unwrap(), None);
        request("more", "more", 353);
        book.allow("a", "more", 354).unwrap();
        book.disconnect("a").unwrap();
        assert!(book.asked("more", 355).unwrap() == Request::Over && !book.allow("a", "more", 355).unwrap());
        request("again", "again", 356);
        book.allow("a", "again", 357).unwrap();
        book.exchange(&code("again", 358), &[6; 32], 359).unwrap().unwrap();
        request("u", "v", 400);
        book.decline("u", 401).unwrap();
        assert_eq!(book.asked("v", 402).unwrap(), Request::Declined("s".into()));
        assert!(!book.allow("a", "u", 402).unwrap(), "declined stays");
        request("w", "y", 400);
        book.allow("a", "w", 401).unwrap();
        book.decline("w", 402).unwrap();
        code("y", 403);
        {
            let db = book.db();
            db.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
                INSERT INTO services_secrets SELECT 'DST', 'n' || i, randomblob(32), 'o' FROM n",
            )
            .unwrap();
        }
        request("full", "full", 400);
        assert!(!book.allow("new", "full", 401).unwrap(), "as many as there may be");
        book.db().execute("UPDATE services_requests SET user = 'new' WHERE link = 'full'", []).unwrap();
        let late = code("full", 402);
        assert_eq!(book.exchange(&late, &[8; 32], 403).unwrap(), None, "nor at the exchange");
        book.db().execute("DELETE FROM services_secrets WHERE user LIKE 'n%'", []).unwrap();
        request("o", "t", 400);
        book.tidy(400 + REQUEST_S).unwrap();
        let left: i64 = book.db().query_row("SELECT count(*) FROM services_requests", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);

        let (first, second) = (book.received(10).unwrap(), book.received(20).unwrap());
        book.keep(first, "a", "yo").unwrap();
        book.keep(second, "a", "picture").unwrap();
        let ids: Vec<_> = book.kept("a", 30).unwrap().into_iter().map(|k| (k.id, k.kind, k.at)).collect();
        assert_eq!(ids, [(second.to_string(), "picture".into(), 20), (first.to_string(), "yo".into(), 10)]);
        book.remind(second, "a", 100).unwrap();
        book.remind(first, "a", 100).unwrap();
        assert_eq!(book.kept("a", 30).unwrap().len(), 2, "another reminder takes none of them away");
        assert!(book.kept("b", 30).unwrap().is_empty());
        book.keep(first, "b", "yo").unwrap();
        assert!(book.kept("b", 30).unwrap().is_empty(), "not connected");
        book.disconnect("a").unwrap();
        assert!(book.kept("a", 30).unwrap().is_empty() && book.out("a").unwrap().is_none());
        assert_eq!(count(&book, "user IS NOT NULL"), 1, "the reminder stays");
        book.tidy(30 + KEPT_S + TOO_LATE_S + 100).unwrap();
        assert_eq!(count(&book, "user IS NOT NULL"), 0);
    }

    #[test]
    fn a_book_of_before_is_taken_over() {
        let path = std::env::temp_dir().join(format!("yo-book-old-{}", std::process::id()));
        let old = "CREATE TABLE services_yos (id INTEGER PRIMARY KEY, bot TEXT NOT NULL, way TEXT NOT NULL,
            at INTEGER NOT NULL, user TEXT, cron_due INTEGER, cron_done INTEGER,
            CHECK (cron_due IS NOT NULL OR (user IS NULL AND cron_done IS NULL))) STRICT;
            CREATE TABLE services_secrets (bot TEXT NOT NULL, user TEXT NOT NULL, code BLOB, code_at INTEGER,
            key BLOB UNIQUE, out TEXT, PRIMARY KEY (bot, user)) STRICT;
            INSERT INTO services_secrets VALUES ('DST', 'a', NULL, NULL, zeroblob(32), 'o'), ('DST', 'b', x'01', 1, NULL, NULL);
            CREATE TABLE services_requests (bot TEXT NOT NULL, link TEXT PRIMARY KEY, poll BLOB NOT NULL UNIQUE,
            salt BLOB NOT NULL, state TEXT NOT NULL, at INTEGER NOT NULL, user TEXT, code BLOB UNIQUE, code_at INTEGER) STRICT;
            CREATE UNIQUE INDEX services_yos_waiting ON services_yos (bot, user)
                WHERE user IS NOT NULL AND cron_done IS NULL;
            INSERT INTO services_yos VALUES (7, 'DST', 'received', 1, 'a', 50, NULL);";
        Connection::open(&path).unwrap().execute_batch(old).unwrap();
        for _ in 0..2 {
            let book = Book::open(&path, "DST").unwrap();
            assert_eq!(book.due(60).unwrap(), [Reminder { id: 7, user: "a".into(), occurrence: None }]);
            assert_eq!(book.connected_by(&[0; 32]).unwrap(), Some(("a".into(), "o".into())));
            assert_eq!(book.out("b").unwrap(), None);
            let _ = book.request("l", &Sha256::digest("p").into(), "s", 1);
            book.decline("l", 2).unwrap();
            assert_eq!(book.asked("p", 3).unwrap(), Request::Declined("s".into()));
            let row = book.received(2).unwrap();
            book.keep(row, "a", "yo").unwrap();
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn one_book_keeps_the_services_apart() {
        let path = std::env::temp_dir().join(format!("yo-book-{}", std::process::id()));
        let (a, b) = (Book::open(&path, "A").unwrap(), Book::open(&path, "B").unwrap());
        let row = a.received(1).unwrap();
        b.remind(row, "u", 5).unwrap();
        assert!(!a.remembers("u", 1).unwrap(), "no row of another bot");
        a.remind(row, "u", 5).unwrap();
        assert!(!b.remembers("u", 1).unwrap() && b.due(9).unwrap().is_empty());
        b.forget("u").unwrap();
        assert!(a.waits(row).unwrap());
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}

#[cfg(test)]
mod on_a_mesh {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::sync::Arc;

    /// Each key's value (None: removed) and version; and the timers, each `(due ms, generation, data)`.
    type Rows = HashMap<String, (Option<String>, i64)>;
    type Timers = HashMap<String, (i64, i64, String)>;

    /// The fake's whole state, for a test to look at.
    #[derive(Default)]
    struct Fake {
        rows: Rows,
        timers: Timers,
        generation: i64,
        /// Claims done: `id` → round.
        done: HashMap<String, i64>,
    }

    /// Oy's service socket as far as the book uses it: state with compare and set, timers taken and forgotten.
    fn oy() -> std::path::PathBuf {
        oy_with().0
    }

    /// Oy's socket and what is behind it. `/claim/done` as Oy has it: the claim's round, every state row's version and
    /// every timer's generation checked first, then all of it written, or nothing.
    #[allow(clippy::map_entry)] // a claim is checked first, and taken only once all of its write holds
    fn oy_with() -> (std::path::PathBuf, Arc<Mutex<Fake>>) {
        let path = std::env::temp_dir().join(format!("book-mesh-{}-{}.sock", std::process::id(), rand_n()));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let fake: Arc<Mutex<Fake>> = Arc::default();
        let state = fake.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut request = Vec::new();
                let mut buf = [0u8; 65536];
                loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    request.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .and_then(|l| l.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= length || n == 0 {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&request).into_owned();
                let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let mut words = head.split(' ');
                let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
                let mut fake = state.lock().unwrap();
                let Fake { rows, timers, generation, done } = &mut *fake;
                let (status, answer) = match (method, path) {
                    ("POST", "/claim/done") => {
                        let asked: serde_json::Value = serde_json::from_str(body).unwrap();
                        let id = asked["id"].as_str().unwrap().to_owned();
                        let empty = Vec::new();
                        let changes = asked["state"].as_array().unwrap_or(&empty);
                        let moves = asked["timers"].as_array().unwrap_or(&empty);
                        let version = |key: &str| rows.get(key).map_or(0, |r| r.1);
                        if done.contains_key(&id) {
                            (409, serde_json::json!({ "lost": true }))
                        } else if changes
                            .iter()
                            .any(|c| c["version"].as_i64() != Some(version(c["key"].as_str().unwrap())))
                        {
                            (412, serde_json::json!({}))
                        } else if moves.iter().any(|t| {
                            t["generation"]
                                .as_i64()
                                .is_some_and(|g| timers.get(t["id"].as_str().unwrap()).is_none_or(|x| x.1 != g))
                        }) {
                            (410, serde_json::json!({ "gone": true }))
                        } else {
                            for c in changes {
                                let key = c["key"].as_str().unwrap().to_owned();
                                let next = rows.get(&key).map_or(0, |r| r.1) + 1;
                                rows.insert(key, (c["value"].as_str().map(str::to_owned), next));
                            }
                            for t in moves {
                                let id = t["id"].as_str().unwrap().to_owned();
                                match t["due"].as_i64() {
                                    Some(due) => {
                                        *generation += 1;
                                        let data = t["data"].as_str().map(str::to_owned);
                                        let data =
                                            data.or_else(|| timers.get(&id).map(|x| x.2.clone())).unwrap_or_default();
                                        timers.insert(id, (due, *generation, data));
                                    }
                                    None => drop(timers.remove(&id)),
                                }
                            }
                            done.insert(id, asked["round"].as_i64().unwrap_or(0));
                            (204, serde_json::Value::Null)
                        }
                    }
                    ("PUT", p) if p.starts_with("/timers/") => {
                        let asked: serde_json::Value = serde_json::from_str(body).unwrap();
                        *generation += 1;
                        let data = asked["data"].as_str().unwrap_or_default().to_owned();
                        timers.insert(p[8..].to_owned(), (asked["due"].as_i64().unwrap(), *generation, data));
                        (204, serde_json::Value::Null)
                    }
                    ("DELETE", p) if p.starts_with("/timers/") => {
                        timers.remove(&p[8..]);
                        (204, serde_json::Value::Null)
                    }
                    ("GET", p) if p.starts_with("/state?prefix=") => {
                        let prefix = &p["/state?prefix=".len()..];
                        // As Oy lists them: sorted, at most 1000.
                        let mut keys: Vec<&String> =
                            rows.keys().filter(|k| k.starts_with(prefix) && rows[*k].0.is_some()).collect();
                        keys.sort();
                        keys.truncate(1000);
                        (200, serde_json::json!({ "keys": keys }))
                    }
                    ("GET", p) if p.starts_with("/state/") => match rows.get(&p[7..]) {
                        Some((Some(v), version)) => (200, serde_json::json!({ "value": v, "version": version })),
                        Some((None, version)) => (404, serde_json::json!({ "version": version })),
                        None => (404, serde_json::json!({ "version": 0 })),
                    },
                    ("PUT", p) if p.starts_with("/state/") => {
                        let asked: serde_json::Value = serde_json::from_str(body).unwrap();
                        let row = rows.entry(p[7..].to_owned()).or_insert((None, 0));
                        if asked["version"].as_i64() == Some(row.1) {
                            *row = (asked["value"].as_str().map(str::to_owned), row.1 + 1);
                            (200, serde_json::json!({ "version": row.1 }))
                        } else {
                            (409, serde_json::json!({ "value": row.0, "version": row.1 }))
                        }
                    }
                    ("GET", "/timers/due") => (200, serde_json::json!({ "timers": [] })),
                    _ => (204, serde_json::Value::Null),
                };
                let body = if answer.is_null() { String::new() } else { answer.to_string() };
                let _ = write!(stream, "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n{body}", body.len());
            }
        });
        (path, fake)
    }

    fn rand_n() -> u64 {
        let mut n = [0u8; 8];
        getrandom::fill(&mut n).unwrap();
        u64::from_le_bytes(n)
    }

    fn book() -> Book {
        let db = std::env::temp_dir().join(format!("book-mesh-{}-{}.sqlite", std::process::id(), rand_n()));
        let mut book = Book::open(&db, "IFTTT").unwrap();
        book.on_mesh(oy());
        book
    }

    #[test]
    fn a_connection_is_made_once_and_ends_with_a_disconnect() {
        let (one, two) = (book(), book());
        let two = Book { mesh: one.mesh.clone(), ..two }; // two instances, one mesh
        let now = 1_800_000_000;
        assert!(one.request("LINK", &Sha256::digest("POLL").into(), "STATE", now).unwrap());
        assert_eq!(two.asked("POLL", now).unwrap(), Request::Waits);
        assert!(two.allow("alice", "LINK", now).unwrap());
        assert!(!one.allow("bob", "LINK", now).unwrap(), "theirs once allowed");
        let Request::Allowed(code, state) = one.asked("POLL", now).unwrap() else { panic!("not allowed") };
        assert_eq!(state, "STATE");
        assert_eq!(two.asked("POLL", now).unwrap(), Request::Allowed(code.clone(), state), "the same code again");
        let key = [7u8; 32];
        let (user, link) = two.exchange(&code, &key, now).unwrap().unwrap();
        assert_eq!((user.as_str(), link.as_str()), ("alice", "LINK"));
        assert_eq!(one.exchange(&code, &[8u8; 32], now).unwrap(), None, "a code becomes a key once");
        let out = one.out("alice").unwrap().unwrap();
        assert_eq!(two.connected_by(&key).unwrap(), Some(("alice".into(), out)));
        assert_eq!(one.connected_by(&[8u8; 32]).unwrap(), None);
        assert!(two.disconnect("alice").unwrap());
        assert_eq!((one.connected_by(&key).unwrap(), one.out("alice").unwrap()), (None, None));
    }

    #[test]
    fn a_request_allowed_before_a_disconnect_is_never_exchanged() {
        let book = book();
        let now = 1_800_000_000;
        assert!(book.request("L2", &Sha256::digest("P2").into(), "S", now).unwrap());
        assert!(book.allow("carol", "L2", now).unwrap());
        let Request::Allowed(code, _) = book.asked("P2", now).unwrap() else { panic!("not allowed") };
        // carol disconnects after allowing, before the other side turns the code into a key.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        book.disconnect("carol").unwrap();
        assert_eq!(book.exchange(&code, &[9u8; 32], crate::executor::now()).unwrap(), None);
        assert_eq!(book.connected_by(&[9u8; 32]).unwrap(), None);
    }

    #[test]
    fn what_a_connected_user_sent_is_kept_and_a_reminder_remembered() {
        let book = book();
        let now = crate::executor::now();
        book.keep(1, "dave", "yo").unwrap();
        assert!(book.kept("dave", now).unwrap().is_empty(), "only of a connected user");
        assert!(!book.remembers("dave", now).unwrap());
        book.remind(1, "dave", now + 60).unwrap();
        assert!(book.remembers("dave", now).unwrap());
        book.forget("dave").unwrap();
        assert!(!book.remembers("dave", now).unwrap());
    }

    fn value(fake: &Arc<Mutex<Fake>>, key: &str) -> Option<serde_json::Value> {
        let fake = fake.lock().unwrap();
        fake.rows.get(key).and_then(|r| r.0.as_deref()).map(|v| serde_json::from_str(v).unwrap())
    }

    /// A connected user, on a book of its own mesh.
    fn connected(user: &str) -> (Book, Arc<Mutex<Fake>>) {
        let (socket, fake) = oy_with();
        let db = std::env::temp_dir().join(format!("book-mesh-{}-{}.sqlite", std::process::id(), rand_n()));
        let mut book = Book::open(&db, "IFTTT").unwrap();
        book.on_mesh(socket);
        let conn = serde_json::json!({ "key": "00", "out": "o" }).to_string();
        fake.lock().unwrap().rows.insert(format!("conn:{user}"), (Some(conn), 1));
        (book, fake)
    }

    fn commit(book: &Book, claim: &str, changes: &Changes) -> crate::mesh::Done {
        let (state, timers) = book.job_writes(changes).unwrap();
        crate::mesh::done_job(book.mesh.as_ref().unwrap(), claim, 1, state, timers)
    }

    #[test]
    fn a_job_s_changes_go_with_its_done_or_not_at_all() {
        use crate::mesh::Done;
        let (book, fake) = connected("erin");
        let now = crate::executor::now();
        let changes =
            Changes { user: "erin".into(), keep: Some("yo".into()), remind: Some(now + 60), now, ..Changes::default() };
        // The instance dies after reading, before its done: nothing of the job is there.
        let _ = book.job_writes(&changes).unwrap();
        assert_eq!((value(&fake, "kept:erin"), value(&fake, "rem:erin")), (None, None));
        assert!(fake.lock().unwrap().timers.is_empty());
        // Another instance takes the Yo over and does it: all of it, at once.
        assert_eq!(commit(&book, "CLAIM", &changes), Done::Committed);
        assert_eq!(value(&fake, "kept:erin").unwrap().as_array().unwrap().len(), 1);
        assert_eq!(value(&fake, "rem:erin"), Some(serde_json::json!(now + 60)));
        assert_eq!(fake.lock().unwrap().timers["remind:erin"].0, (now + 60) * 1000);
        // The first one comes back and writes what it read before: refused, nothing twice.
        let (state, timers) = (
            vec![serde_json::json!({ "key": "kept:erin", "value": "[]", "version": 0 })],
            vec![serde_json::json!({ "id": "remind:erin", "due": 1, "data": "erin" })],
        );
        let stale = crate::mesh::done_job(book.mesh.as_ref().unwrap(), "OTHER", 1, state, timers);
        assert_eq!(stale, Done::Moved);
        assert_eq!(value(&fake, "kept:erin").unwrap().as_array().unwrap().len(), 1, "kept once");
        // The same claim again (a done of unknown outcome, replayed): Oy has it done, nothing changes.
        assert_eq!(commit(&book, "CLAIM", &changes), Done::Lost);
        assert_eq!(value(&fake, "kept:erin").unwrap().as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_reminder_ends_or_moves_with_its_own_done() {
        use crate::mesh::Done;
        let (book, fake) = connected("finn");
        let now = crate::executor::now();
        let set = Changes { user: "finn".into(), remind: Some(now), now, ..Changes::default() };
        assert_eq!(commit(&book, "C1", &set), Done::Committed);
        let generation = fake.lock().unwrap().timers["remind:finn"].1;
        let occurrence = Occurrence { timer: "remind:finn".into(), generation, claim: "C2".into(), due_s: now };
        // Its script failed: moved on, marker and timer in the one write.
        let again = Changes {
            user: "finn".into(),
            occurrence: Some(occurrence.clone()),
            again: Some(now + 600),
            now,
            ..Changes::default()
        };
        assert_eq!(commit(&book, "C2", &again), Done::Committed);
        assert_eq!(value(&fake, "rem:finn"), Some(serde_json::json!(now + 600)));
        let (due, generation, data) = fake.lock().unwrap().timers["remind:finn"].clone();
        assert_eq!((due, data.as_str()), ((now + 600) * 1000, "finn"));
        // The next occurrence: ended with its done; its marker stays until it is sent (a failed send sets it again).
        let occurrence = Occurrence { generation, due_s: now + 600, claim: "C3".into(), ..occurrence };
        let sent = Changes { user: "finn".into(), occurrence: Some(occurrence.clone()), now, ..Changes::default() };
        assert_eq!(commit(&book, "C3", &sent), Done::Committed);
        assert!(fake.lock().unwrap().timers.is_empty());
        assert_eq!(value(&fake, "rem:finn"), Some(serde_json::json!(now + 600)));
        book.occurrences().insert(3, occurrence.clone());
        book.again(3, now);
        assert_eq!(value(&fake, "rem:finn"), Some(serde_json::json!(now + 600)), "set again");
        assert_eq!(fake.lock().unwrap().timers["remind:finn"].0, (now + 600) * 1000);
        let generation = fake.lock().unwrap().timers["remind:finn"].1;
        let occurrence = Occurrence { generation, claim: "C6".into(), ..occurrence };
        let sent = Changes { user: "finn".into(), occurrence: Some(occurrence.clone()), now, ..Changes::default() };
        assert_eq!(commit(&book, "C6", &sent), Done::Committed);
        book.occurrences().insert(6, occurrence);
        book.done(6, now).unwrap();
        assert_eq!(value(&fake, "rem:finn"), None, "sent: its marker goes");
        assert!(fake.lock().unwrap().timers.is_empty());
        // An occurrence replaced meanwhile (a new reminder): its old job changes nothing.
        assert_eq!(commit(&book, "C4", &set), Done::Committed);
        assert_eq!(commit(&book, "C5", &sent), Done::Lost);
        assert_eq!(value(&fake, "rem:finn"), Some(serde_json::json!(now)));
    }

    #[test]
    fn forgetting_takes_all_of_the_user_in_one_write() {
        let (book, fake) = connected("gina");
        let now = crate::executor::now();
        let set =
            Changes { user: "gina".into(), keep: Some("yo".into()), remind: Some(now + 60), now, ..Changes::default() };
        commit(&book, "C1", &set);
        let forget = Changes { user: "gina".into(), forget: true, now, ..Changes::default() };
        assert_eq!(commit(&book, "C2", &forget), crate::mesh::Done::Committed);
        assert_eq!((value(&fake, "kept:gina"), value(&fake, "rem:gina")), (None, None));
        assert!(fake.lock().unwrap().timers.is_empty());
    }

    #[test]
    fn nothing_holds_a_user_id_past_its_time() {
        let (book, fake) = connected("hank");
        let now = crate::executor::now();
        let old = serde_json::json!([{ "id": "a", "kind": "yo", "at": now - 10 }, { "id": "b", "kind": "yo", "at": now - KEPT_S - 1 }]);
        let rows = [
            ("kept:hank", old.to_string()),
            ("kept:ivy", serde_json::json!([{ "id": "c", "kind": "yo", "at": now - KEPT_S - 5 }]).to_string()),
            ("rem:jon", (now - TOO_LATE_S - 1).to_string()),
            ("rem:kim", (now + 60).to_string()),
            ("gone:lou", (now - REQUEST_S - CODE_S - 1).to_string()),
            ("gone:max", (now - 5).to_string()),
        ];
        for (key, v) in rows {
            fake.lock().unwrap().rows.insert(key.into(), (Some(v), 1));
        }
        book.tidy(now).unwrap();
        assert_eq!(value(&fake, "kept:hank").unwrap().as_array().unwrap().len(), 1, "only what is within 7 days");
        for gone in ["kept:ivy", "rem:jon", "gone:lou"] {
            assert_eq!(value(&fake, gone), None, "{gone}");
        }
        for stays in ["rem:kim", "gone:max", "conn:hank"] {
            assert!(value(&fake, stays).is_some(), "{stays}");
        }
        // Past Oy's 1000 a listing: what ran out behind a thousand fresh ones goes too.
        for n in 0..1001 {
            let fresh = serde_json::json!([{ "id": "x", "kind": "yo", "at": now }]).to_string();
            fake.lock().unwrap().rows.insert(format!("kept:0{n:031x}"), (Some(fresh), 1));
        }
        let stale = serde_json::json!([{ "id": "y", "kind": "yo", "at": now - KEPT_S - 9 }]).to_string();
        fake.lock().unwrap().rows.insert(format!("kept:f{:031x}", 1), (Some(stale), 1));
        book.tidy(now).unwrap();
        assert_eq!(value(&fake, &format!("kept:f{:031x}", 1)), None);
        // A disconnect leaves only its mark, and that goes once no request of before can be exchanged.
        assert!(book.disconnect("hank").unwrap());
        assert_eq!((value(&fake, "conn:hank"), value(&fake, "kept:hank")), (None, None));
        assert!(value(&fake, "gone:hank").is_some());
        book.tidy(now + REQUEST_S + CODE_S + 2).unwrap();
        assert_eq!(value(&fake, "gone:hank"), None);
    }
}
