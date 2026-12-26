//! WAL snapshots and compare-and-swap persistence for the client.

pub(crate) mod cipher;
mod tables;

use crate::error::{Error, Result};
use crate::AppContent;
use crate::Store;
pub use cipher::Report;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How long an access waits for another process's (a write, the last connection's checkpoint).
const BUSY: Duration = Duration::from_secs(3);
/// How long the checkpoint after a write waits for other connections (Signal's `maxBusyTimeoutMs`).
const CHECKPOINT_BUSY: Duration = Duration::from_millis(50);

/// A save whose turn was taken back meanwhile (iOS ended the background time, an extension's request ended): the
/// step runs again in a later turn. Not a failure of the database, so never reported as one (`cipher::report_failure`).
pub const TURN_ENDED: &str = "the turn on the state ended";
/// A save over a state that is no longer the one in the database although the turn was held: another writer went
/// without the turn. Reported ("Stale"): it would be a bug.
pub const STALE: &str = "an older state";

/// A database snapshot for a live client. Encrypted tables can be loaded without sealing them again.
pub enum Loaded<C> {
    Same,
    Newer { word: String, state: Box<crate::state::State<C>>, records: crate::signal::Entries },
    Gone,
}

/// Around each access to the database (a connection's whole life, its transaction and checkpoint in it): the app keeps
/// itself from being suspended until `end`, as iOS ends a process suspended with a lock on a file in a shared container
/// (0xdead10cc). `begin` false refuses the access (no time left to finish it): nothing is read or written.
pub trait Access: Send + Sync {
    fn begin(&self) -> bool;
    fn end(&self);
}

/// The database file (`-wal` and `-shm` beside it).
pub struct StateDb {
    path: PathBuf,
    cipher: cipher::Cipher,
    access: Mutex<Option<Arc<dyn Access>>>,
    /// Without an access guard (a process that is never suspended: Android, the CLI, the bots) one connection stays
    /// open, as Signal keeps its database open: a connection per step made and deleted the `-wal` and `-shm` files every
    /// time, and on a phone that was most of a save.
    kept: Mutex<Option<Connection>>,
    /// The rows of the state last read or written here, under its word: a write that replaces that state compares
    /// with them instead of reading every row back (each word is one state's). With the number of clears: a read or
    /// write begun before a clear never puts its rows back.
    snapshot: Mutex<(Option<Snapshot>, u64)>,
    /// The kinds of the contacts' own rows the database had when read on demand (`load_backed`): what a write there
    /// deletes of a contact it rewrites.
    contact_kinds: Mutex<Vec<String>>,
    /// For tests: how many more saves the disk has room for, and how many it had none for (`full_after_for_tests`).
    #[cfg(any(test, feature = "test-support"))]
    room: Mutex<(Option<usize>, usize)>,
}

struct Snapshot {
    word: String,
    rows: tables::Rows,
    /// The contacts the rows were written from (none after a read: the next write compares each once).
    written: tables::Written,
    /// Without the records read on demand (`load_backed`): a write of every record reads them all first.
    lazy: bool,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.rows.values_mut().for_each(Zeroize::zeroize);
    }
}

/// Checkpoints and truncates the WAL after a guarded write (iOS); busy connections leave it for the next one. A kept
/// connection leaves it to SQLite's own checkpoint every 1000 pages, as Signal's Android database does: no fsync on a
/// step's way (WAL with `synchronous = NORMAL`: a crash of the app loses nothing, a power cut at most the last step).
fn checkpoint(conn: &Connection) {
    if conn.busy_timeout(CHECKPOINT_BUSY).is_ok() {
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }
    // A kept connection goes on with the access's patience.
    let _ = conn.busy_timeout(BUSY);
}

/// Apple's SQLite uses this flag for the database and its WAL sidecars.
fn protected(flags: OpenFlags) -> OpenFlags {
    #[cfg(any(target_os = "ios", target_os = "watchos"))]
    let flags = flags | OpenFlags::from_bits_retain(0x0030_0000);
    flags
}

/// A new word for a write: 128 random bits, never one a deleted state had.
fn new_word() -> String {
    crate::state::hex(&crate::identity::random::<16>())
}

impl StateDb {
    pub fn open_fresh(path: impl Into<PathBuf>, key: [u8; 32], report: Report) -> Result<Self> {
        let path = path.into();
        let cipher = cipher::Cipher::open_fresh(&path, key, report)?;
        Ok(Self {
            path,
            cipher,
            access: Mutex::new(None),
            kept: Mutex::new(None),
            snapshot: Mutex::new((None, 0)),
            contact_kinds: Mutex::new(Vec::new()),
            #[cfg(any(test, feature = "test-support"))]
            room: Mutex::new((None, 0)),
        })
    }

    /// For tests: the disk is full after `saves` more saves and stays so; none: there is room again.
    #[cfg(any(test, feature = "test-support"))]
    pub fn full_after_for_tests(&self, saves: Option<usize>) {
        *self.room.lock().unwrap() = (saves, 0);
    }

    /// For tests: how many saves found the disk full.
    #[cfg(any(test, feature = "test-support"))]
    pub fn full_for_tests(&self) -> usize {
        self.room.lock().unwrap().1
    }

    /// SQLite's own `SQLITE_FULL`, with all of the save written but not committed: the database may not grow, and is
    /// written on until it would have to.
    #[cfg(any(test, feature = "test-support"))]
    fn room_for_tests(&self, conn: &Connection) -> Result<()> {
        let mut room = self.room.lock().unwrap();
        match &mut room.0 {
            None => return Ok(()),
            Some(0) => room.1 += 1,
            Some(left) => {
                *left -= 1;
                return Ok(());
            }
        }
        let pragma = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).map_err(cipher::sqlite_error);
        let pages = pragma("PRAGMA page_count")?;
        pragma(&format!("PRAGMA max_page_count = {}", pages + 1))?;
        let full = conn.execute_batch("CREATE TABLE no_room(x); INSERT INTO no_room VALUES (zeroblob(50000000))");
        pragma("PRAGMA max_page_count = 1073741823")?;
        let error = full.expect_err("the disk is full");
        assert_eq!(error.sqlite_error_code(), Some(rusqlite::ErrorCode::DiskFull));
        Err(cipher::sqlite_error(error))
    }

    /// Every later access runs within `access` (none: unguarded, a process that is never suspended).
    pub fn set_access(&self, access: Option<Arc<dyn Access>>) {
        // The kept connection first, as an access takes them: one under way finishes before it goes.
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        // A guarded process opens and closes its connection within each access.
        if access.is_some() {
            *kept = None;
        }
        *self.access.lock().unwrap_or_else(PoisonError::into_inner) = access;
    }

    /// Every access goes through here. Guarded, its connection is opened and closed within: no SQLite lock outlives a
    /// call. Unguarded, the kept connection (no transaction outlives a call either).
    /// `operation` is told whether the access is guarded.
    fn on_cipher<T>(&self, operation: impl FnOnce(&cipher::Cipher, &mut Connection, bool) -> Result<T>) -> Result<T> {
        let cipher = &self.cipher;
        let access = self.access.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if access.as_ref().is_some_and(|access| !access.begin()) {
            // Expected in the background: not counted as a failure.
            return Err(Error::Save("Busy".into()));
        }
        // Ended when dropped, also when the access panics.
        struct Ends(Option<Arc<dyn Access>>);
        impl Drop for Ends {
            fn drop(&mut self) {
                if let Some(access) = &self.0 {
                    access.end();
                }
            }
        }
        let ends = Ends(access);
        let result = if ends.0.is_some() {
            cipher.connect(&self.path, false).and_then(|mut conn| operation(cipher, &mut conn, true))
        } else {
            let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
            let conn = match kept.take() {
                Some(conn) => Ok(conn),
                None => cipher.connect(&self.path, false),
            };
            conn.and_then(|mut conn| {
                let result = operation(cipher, &mut conn, false);
                // A failed access starts again on a new connection; a guard set meanwhile closes it.
                if result.is_ok() && self.access.lock().unwrap_or_else(PoisonError::into_inner).is_none() {
                    *kept = Some(conn);
                }
                result
            })
        };
        drop(ends);
        if let Err(error) = &result {
            cipher::report_failure(&cipher.report, error);
        }
        result
    }

    pub fn load<C: AppContent>(&self, known: Option<&str>, key: &[u8; 32]) -> Result<Loaded<C>> {
        self.load_with(known, key, false)
    }

    /// `load` without the sessions, identities and contacts: each read when needed (`signal::Records::backed`,
    /// `Contacts::set_source`). The CLI's, and an extension's beside the app (iOS's notification service, with its
    /// small memory): another process may write meanwhile, and what is read then may be newer than the rest, but no save
    /// goes over its state (each is checked against the state's word, `write_tables`), so a conflict is a reload.
    pub fn load_backed<C: AppContent>(
        self: &Arc<Self>,
        key: &[u8; 32],
    ) -> Result<(Loaded<C>, Arc<dyn crate::signal::Backing>)> {
        self.load_backed_since(None, key)
    }

    /// `load_backed` unless the state is still the one of `known` (`Loaded::Same`: one row read): what a process
    /// beside another asks before each step, so it reads again only what another one changed.
    pub fn load_backed_since<C: AppContent>(
        self: &Arc<Self>,
        known: Option<&str>,
        key: &[u8; 32],
    ) -> Result<(Loaded<C>, Arc<dyn crate::signal::Backing>)> {
        let mut loaded = self.load_with(known, key, true)?;
        // Its contacts too: each read when used, and the questions about all of them asked of their index.
        if let Loaded::Newer { state, .. } = &mut loaded {
            state.contacts.set_source(Arc::new(Backed(self.clone())));
            // The storage's friends and keys likewise, a user or a page at a time.
            state.lists.set_source(Arc::new(Backed(self.clone())));
        }
        Ok((loaded, Arc::new(Backed(self.clone()))))
    }

    fn load_with<C: AppContent>(&self, known: Option<&str>, key: &[u8; 32], lazy: bool) -> Result<Loaded<C>> {
        self.on_cipher(|cipher, conn, _| {
            if key != &*cipher.key {
                return Err(Error::State);
            }
            let clears = self.snapshot().1;
            let tx = conn.transaction().map_err(cipher::sqlite_error)?;
            Ok(match cipher::Cipher::word(&tx)? {
                None => Loaded::Gone,
                Some(word) if Some(word.as_str()) == known => Loaded::Same,
                // Nothing held: each write compares with the database or writes what is noted changed.
                Some(word) if lazy => {
                    // The contacts' index and the storage pages' first, if this database has none yet (after an
                    // update, or a save of the state whole): in a transaction that writes from its start, so another
                    // process writing meanwhile is waited for, never a lock turned from a read's into a write's.
                    if tables::needs_build(&tx)? {
                        drop(tx);
                        let tx = conn
                            .transaction_with_behavior(TransactionBehavior::Immediate)
                            .map_err(cipher::sqlite_error)?;
                        // The state as it is now, under the write lock: another process may have saved (or cleared)
                        // since the read above; built, read and returned in this one transaction.
                        let word = match cipher::Cipher::word(&tx)? {
                            None => return Ok(Loaded::Gone),
                            Some(now) if Some(now.as_str()) == known => return Ok(Loaded::Same),
                            Some(now) => now,
                        };
                        tables::build_index(&tx, &cipher.key)?;
                        let (state, mut records, _) = tables::read_lazy::<C>(&tx, &cipher.key)?;
                        records.values_mut().for_each(zeroize::Zeroize::zeroize);
                        tables::build_pages(&tx, &cipher.key, &state.account_secret)?;
                        drop(state);
                        let (state, records, kinds) = tables::read_lazy(&tx, &cipher.key)?;
                        tx.commit().map_err(cipher::sqlite_error)?;
                        self.forget();
                        *self.contact_kinds.lock().unwrap_or_else(PoisonError::into_inner) = kinds;
                        return Ok(Loaded::Newer { word, state: Box::new(state), records });
                    }
                    let (state, records, kinds) = tables::read_lazy(&tx, &cipher.key)?;
                    self.forget();
                    *self.contact_kinds.lock().unwrap_or_else(PoisonError::into_inner) = kinds;
                    Loaded::Newer { word, state: Box::new(state), records }
                }
                Some(word) => {
                    let (state, records, rows) = tables::read(&tx, &cipher.key, false)?;
                    let written = tables::Written::new();
                    self.keep(clears, Snapshot { word: word.clone(), rows, written, lazy });
                    Loaded::Newer { word, state: Box::new(state), records }
                }
            })
        })
    }

    /// Whether the state here finished its registration: false for none, or one still waiting for the hub's answer.
    pub fn registered<C: AppContent>(&self) -> Result<bool> {
        Ok(match self.load::<C>(None, &self.cipher.key)? {
            Loaded::Newer { state, .. } => state.registering.is_none(),
            Loaded::Same | Loaded::Gone => false,
        })
    }

    /// Which file this is: another one for a copy (its inode, and when it was made), the same for every process, through
    /// a checkpoint, `VACUUM` or a move, and after a restart. None: the platform does not say.
    pub fn file(&self) -> Option<String> {
        let file = std::fs::metadata(&self.path).ok()?;
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(&file);
        #[cfg(not(unix))]
        let inode = 0;
        let made = file.created().ok().and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok());
        let made = made.map_or(0, |at| at.as_nanos());
        (inode != 0 || made != 0).then(|| format!("{inode}.{made}"))
    }

    pub fn word(&self) -> Result<Option<String>> {
        self.on_cipher(|_, conn, _| cipher::Cipher::word(conn))
    }

    fn snapshot(&self) -> std::sync::MutexGuard<'_, (Option<Snapshot>, u64)> {
        self.snapshot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The rows read or written by a step begun after `clears` clears: kept unless the state was cleared since.
    fn keep(&self, clears: u64, snapshot: Snapshot) {
        let mut kept = self.snapshot();
        if kept.1 == clears {
            kept.0 = Some(snapshot);
        }
    }

    /// No rows of the state held here in the clear any more, nor put back by a step under way.
    fn forget(&self) {
        let mut kept = self.snapshot();
        kept.0 = None;
        kept.1 += 1;
    }

    fn write_tables<C: AppContent>(
        &self,
        known: Option<&str>,
        state: &crate::state::State<C>,
        records: tables::Signal<'_>,
        held: Option<&dyn Fn() -> bool>,
    ) -> Result<String> {
        self.on_cipher(|cipher, conn, guarded| {
            let clears = self.snapshot().1;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(cipher::sqlite_error)?;
            // The turn first: a turn taken back lets another process write, and its newer state is no stale save.
            if held.is_some_and(|held| !held()) {
                return Err(Error::Save(TURN_ENDED.into()));
            }
            if cipher::Cipher::word(&tx)?.as_deref() != known {
                return Err(Error::Save(STALE.into()));
            }
            // The rows of the state replaced, if they are the ones known here (checked against the word above), and
            // hold the records this write compares (none read on demand: a write of all of them reads them first).
            let id = self as *const StateDb as usize;
            if let tables::Signal::Held(on_demand) = &records {
                if on_demand.backing() == Some(id) {
                    self.forget();
                    let kinds = self.contact_kinds.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    tables::write_lazy(&tx, &cipher.key, state, on_demand, id, &kinds)?;
                    let word = new_word();
                    cipher::Cipher::set_word(&tx, Some(&word))?;
                    if held.is_some_and(|held| !held()) {
                        return Err(Error::Save(TURN_ENDED.into()));
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    self.room_for_tests(&tx)?;
                    tx.commit().map_err(cipher::sqlite_error)?;
                    if guarded {
                        checkpoint(conn);
                    }
                    return Ok(word);
                }
            }
            let lazy = false;
            let baseline = self.snapshot().0.take().filter(|s| Some(s.word.as_str()) == known && (lazy || !s.lazy));
            let known = baseline.is_some();
            let mut snapshot = baseline.unwrap_or_else(|| Snapshot {
                word: String::new(),
                rows: tables::Rows::new(),
                written: tables::Written::new(),
                lazy,
            });
            snapshot.lazy = lazy;
            tables::write(&tx, &cipher.key, state, &records, (&mut snapshot.rows, &mut snapshot.written), known, id)?;
            let word = new_word();
            cipher::Cipher::set_word(&tx, Some(&word))?;
            if held.is_some_and(|held| !held()) {
                return Err(Error::Save(TURN_ENDED.into()));
            }
            #[cfg(any(test, feature = "test-support"))]
            self.room_for_tests(&tx)?;
            tx.commit().map_err(cipher::sqlite_error)?;
            snapshot.word = word.clone();
            self.keep(clears, snapshot);
            if guarded {
                checkpoint(conn);
            }
            Ok(word)
        })
    }

    /// Signed out: the state goes, whatever was written last, and its rows held here in the clear with it.
    pub fn clear(&self) -> Result<()> {
        // Forgotten first, also when the clear fails, and again after it.
        self.forget();
        self.on_cipher(|_, conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(cipher::sqlite_error)?;
            tables::clear(&tx).map_err(cipher::sqlite_error)?;
            cipher::Cipher::set_word(&tx, None)?;
            tx.commit().map_err(cipher::sqlite_error)?;
            self.forget();
            // Signed out: what was in the WAL goes now, whoever keeps the connection.
            checkpoint(conn);
            Ok(())
        })
    }
}

/// A state written to the tables of a database in memory and read back: what a restart would read (tests).
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn round_trip<C: AppContent>(
    state: &crate::state::State<C>,
    records: &crate::signal::Entries,
) -> Result<(crate::state::State<C>, crate::signal::Entries)> {
    let mut conn = Connection::open_in_memory().map_err(cipher::sqlite_error)?;
    conn.execute_batch(include_str!("statedb/schema.sql")).map_err(cipher::sqlite_error)?;
    let tx = conn.transaction().map_err(cipher::sqlite_error)?;
    let records = tables::Signal::Entries(records);
    tables::write(&tx, &[0; 32], state, &records, (&mut tables::Rows::new(), &mut tables::Written::new()), false, 0)?;
    tables::read(&tx, &[0; 32], false).map(|(state, records, _)| (state, records))
}

/// The database as the records' backing: a session or identity read when used (`StateDb::load_backed`).
struct Backed(Arc<StateDb>);

impl crate::signal::Backing for Backed {
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.0.on_cipher(|cipher, conn, _| tables::read_record(conn, &cipher.key, name))
    }

    fn all(&self, prefix: &str) -> Result<crate::signal::Entries> {
        self.0.on_cipher(|cipher, conn, _| tables::read_records(conn, &cipher.key, prefix))
    }

    fn id(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }
}

impl crate::lists::ListSource for Backed {
    fn entry(&self, user: &str) -> std::result::Result<Option<crate::lists::Entry>, String> {
        self.0.on_cipher(|cipher, conn, _| tables::read_list_entry(conn, &cipher.key, user)).map_err(|e| e.to_string())
    }

    fn page_users(&self, page: u16) -> std::result::Result<Vec<String>, String> {
        self.0.on_cipher(|_, conn, _| tables::page_users(conn, page)).map_err(|e| e.to_string())
    }

    fn unopened(&self, page: u16) -> std::result::Result<Option<Vec<u8>>, String> {
        self.0.on_cipher(|cipher, conn, _| tables::read_unopened(conn, &cipher.key, page)).map_err(|e| e.to_string())
    }
}

impl crate::state::ContactSource for Backed {
    fn contact(&self, user: &str) -> std::result::Result<Option<crate::state::Contact>, String> {
        self.0.on_cipher(|cipher, conn, _| tables::read_contact(conn, &cipher.key, user)).map_err(|e| e.to_string())
    }

    fn indexed(&self, ix: &crate::state::Ix) -> std::result::Result<Vec<String>, String> {
        self.0.on_cipher(|cipher, conn, _| tables::indexed(conn, &cipher.key, ix)).map_err(|e| e.to_string())
    }

    fn count(&self) -> std::result::Result<usize, String> {
        self.0.on_cipher(|_, conn, _| tables::count_contacts(conn)).map_err(|e| e.to_string())
    }

    fn users(&self, after: Option<&str>, limit: usize) -> std::result::Result<Vec<String>, String> {
        self.0.on_cipher(|_, conn, _| tables::contact_users(conn, after, limit)).map_err(|e| e.to_string())
    }

    fn page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> std::result::Result<Vec<(String, crate::state::Contact)>, String> {
        self.0
            .on_cipher(|cipher, conn, _| tables::read_contacts(conn, &cipher.key, after, limit))
            .map_err(|e| e.to_string())
    }
}

/// A client's `Store` on a `StateDb`: a save replaces the state this client read or wrote last in one transaction,
/// never another process's newer one. `held`: whether the process still has its turn, asked before each write.
pub struct DbStore {
    db: Arc<StateDb>,
    known: Mutex<Option<String>>,
    held: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    saved: AtomicBool,
    /// The state may be read on demand from here (`read_on_demand`).
    on_demand: bool,
}

impl DbStore {
    /// `known`: the word of the state the client opened (none: a new one, made by the first save).
    pub fn new(db: Arc<StateDb>, known: Option<String>, held: Option<Box<dyn Fn() -> bool + Send + Sync>>) -> Self {
        DbStore { db, known: Mutex::new(known), held, saved: AtomicBool::new(false), on_demand: false }
    }

    /// A store whose client reads its state on demand from it (`StateDb::load_backed`) once saved there, also one just
    /// registered (`Client::backed`): the CLI's, and a process's beside others on one database (`load_backed`).
    pub fn read_on_demand(mut self) -> Self {
        self.on_demand = true;
        self
    }

    pub fn db(&self) -> &Arc<StateDb> {
        &self.db
    }

    /// Whether its client reads the state on demand (`read_on_demand`).
    pub fn on_demand(&self) -> bool {
        self.on_demand
    }

    /// `load` on demand (`StateDb::load_backed_since` under the word known here).
    pub fn load_backed<C: AppContent>(&self, key: &[u8; 32]) -> Result<(Loaded<C>, Arc<dyn crate::signal::Backing>)> {
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner).clone();
        self.db.load_backed_since(known.as_deref(), key)
    }

    pub fn load<C: AppContent>(&self, key: &[u8; 32]) -> Result<Loaded<C>> {
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        self.db.load(known.as_deref(), key)
    }

    /// The client took in the state of `word` (`Loaded::Newer`), or none is its own any more (`Gone`).
    pub fn took(&self, word: Option<String>) {
        *self.known.lock().unwrap_or_else(PoisonError::into_inner) = word;
    }

    /// Whether a save went through since the last ask.
    pub fn take_saved(&self) -> bool {
        self.saved.swap(false, Ordering::Relaxed)
    }
}

impl DbStore {
    fn save_with(&self, write: impl FnOnce(Option<&str>) -> Result<String>) -> std::result::Result<(), String> {
        if self.held.as_ref().is_some_and(|held| !held()) {
            return Err(TURN_ENDED.into());
        }
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        let word = write(known.as_deref()).map_err(|error| match error {
            Error::Save(message) => message,
            other => other.to_string(),
        })?;
        *known = Some(word);
        self.saved.store(true, Ordering::Relaxed);
        Ok(())
    }
}

impl<C: AppContent> Store<C> for DbStore {
    fn save_state(
        &self,
        state: &crate::state::State<C>,
        records: crate::signal::Entries,
    ) -> std::result::Result<(), String> {
        self.save_with(|known| {
            let held = self.held.as_deref().map(|held| held as &dyn Fn() -> bool);
            self.db.write_tables(known, state, tables::Signal::Entries(&records), held)
        })
    }

    /// Only the records changed since the client's last save are written (and compared): none is copied.
    fn save_records(
        &self,
        state: &crate::state::State<C>,
        records: &crate::signal::Records,
    ) -> std::result::Result<(), String> {
        self.save_with(|known| {
            let held = self.held.as_deref().map(|held| held as &dyn Fn() -> bool);
            self.db.write_tables(known, state, tables::Signal::Held(records), held)
        })
    }

    fn backing_id(&self) -> Option<usize> {
        Some(Arc::as_ptr(&self.db) as usize)
    }

    fn file(&self) -> Option<String> {
        self.db.file()
    }

    fn backable(&self) -> Option<Arc<StateDb>> {
        let guarded = self.db.access.lock().unwrap_or_else(PoisonError::into_inner).is_some();
        (self.on_demand && !guarded && self.held.is_none()).then(|| self.db.clone())
    }

    fn trail(&self, user: &str) -> std::result::Result<Option<crate::state::Trail>, String> {
        self.db.on_cipher(|cipher, conn, _| tables::read_trail(conn, &cipher.key, user)).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type C = crate::demo::Demo;
    #[allow(dead_code)]
    type Client<X = C> = crate::Client<X>;
    #[allow(dead_code)]
    type State<X = C> = crate::state::State<X>;
    #[allow(dead_code)]
    type Event<X = C> = crate::Event<X>;
    #[allow(dead_code)]
    type Message<X = C> = crate::Message<X>;
    #[allow(unused_imports)]
    use crate::demo::Demo;
    #[allow(unused_imports)]
    use oyip::seal::control::Control;

    pub(super) struct Dir(pub(super) PathBuf);
    impl Dir {
        pub(super) fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("yo-statedb-{name}-{}", new_word()));
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const KEY: [u8; 32] = [7; 32];

    fn open(path: &std::path::Path) -> StateDb {
        StateDb::open_fresh(path, KEY, Arc::new(|_| {})).unwrap()
    }

    struct Offline;
    impl crate::Transport for Offline {
        fn request(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<crate::Response, String> {
            Err("offline".into())
        }
    }

    fn initial() -> crate::state::State<C> {
        let push = oyip::net::api::Push::none();
        crate::Client::registering(Arc::new(Offline), "JO", None, None, None, push, None).unwrap().saved().state
    }

    fn write(db: &StateDb, known: Option<&str>, state: &crate::state::State<C>) -> Result<String> {
        db.write_tables(known, state, tables::Signal::Entries(&Default::default()), None)
    }

    fn read(db: &StateDb) -> (String, crate::state::State<C>) {
        let Loaded::Newer { word, state, .. } = db.load::<C>(None, &KEY).unwrap() else {
            panic!("expected a stored state");
        };
        (word, *state)
    }

    /// The lists (what waits for the app, say) go to their rows and come back item by item, whatever is in them: no
    /// list, or text that must be escaped, changes nothing.
    #[test]
    fn the_lists_come_back_as_they_were() {
        use crate::{demo::Demo, Event};
        let text = |t: &str| Event::Message { user: "ab".into(), sent_at_ms: 7, content: Demo::Text(t.into()) };
        let odd = ["", "\"],\"events\":[", "\\", "line\nbreak\u{0}", "ü 李 🎉"];
        for events in
            [vec![], odd.iter().map(|t| text(t)).collect::<Vec<_>>(), (0..12).map(|i| text(&i.to_string())).collect()]
        {
            let dir = Dir::new("lists");
            let db = Arc::new(open(&dir.0.join("state.sqlite")));
            let mut state = initial();
            state.events = events;
            state.handed = vec![text("handed")];
            state.group_held = vec![("g".into(), text("held"))];
            state.deferred = [vec![1, 2, 255], vec![]].into();
            write(&db, None, &state).unwrap();
            let as_json = |s: &crate::state::State<C>| serde_json::to_value(s).unwrap();
            let (_, whole) = read(&db);
            let (Loaded::Newer { state: lazy, .. }, _) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
            for name in ["events", "handed", "group_held", "deferred", "outbox", "user_id", "seen"] {
                assert_eq!(as_json(&whole)[name], as_json(&state)[name], "{name}");
                assert_eq!(as_json(&lazy)[name], as_json(&state)[name], "{name}, on demand");
            }
        }
    }

    /// A build of before `Event::NotSent` still opens the state: it stands in rows of its own, which that build does
    /// not know, and goes from them once the app has it.
    #[test]
    fn what_was_not_sent_is_no_event_to_an_older_build() {
        use crate::{demo::Demo, Event};
        let text = || Event::Message { user: "ab".into(), sent_at_ms: 7, content: Demo::Ping };
        let not_sent = |n| Event::NotSent { user: "ab".into(), group: None, sent_at_ms: n, content: Demo::Ping };
        let dir = Dir::new("notsent");
        let db = Arc::new(open(&dir.0.join("state.sqlite")));
        let kinds = || -> Vec<(String, u32)> {
            let conn = db.cipher.connect(&db.path, false).unwrap();
            let query =
                "SELECT kind, count(*) FROM rows WHERE kind LIKE 'events%' OR kind LIKE 'handed%' GROUP BY kind";
            let mut stmt = conn.prepare(query).unwrap();
            let found = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            found.map(|r| r.unwrap()).collect()
        };
        let mut state = initial();
        state.events = vec![not_sent(1), text(), not_sent(2)];
        state.handed = vec![not_sent(3)];
        let word = write(&db, None, &state).unwrap();
        let rows = [("events", 1), ("events.later", 2), ("handed.later", 1)];
        assert_eq!(kinds(), rows.map(|(kind, n)| (kind.to_owned(), n)));
        let (_, whole) = read(&db);
        let (Loaded::Newer { state: lazy, .. }, _) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        for held in [&whole, &*lazy] {
            assert_eq!(held.events, [not_sent(1), text(), not_sent(2)]);
            assert_eq!(held.handed, [not_sent(3)]);
        }
        (state.events, state.handed) = (vec![], vec![]);
        write(&db, Some(&word), &state).unwrap();
        assert_eq!(kinds(), []);
    }

    #[test]
    fn wal_and_compare_and_swap() {
        let dir = Dir::new("cas");
        let db = open(&dir.0.join("state.sqlite"));
        let conn = db.cipher.connect(&db.path, false).unwrap();
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        assert!(matches!(db.load::<C>(None, &KEY).unwrap(), Loaded::Gone));
        let mut state = initial();
        let first = write(&db, None, &state).unwrap();
        assert!(write(&db, None, &state).is_err());
        assert!(matches!(db.load::<C>(Some(&first), &KEY).unwrap(), Loaded::Same));
        state.next_seq += 1;
        let second = write(&db, Some(&first), &state).unwrap();
        assert!(write(&db, Some(&first), &state).is_err());
        assert_eq!(read(&db).1.next_seq, state.next_seq);
        db.clear().unwrap();
        assert!(write(&db, Some(&second), &state).is_err());
        assert!(matches!(db.load::<C>(None, &KEY).unwrap(), Loaded::Gone));
    }

    #[test]
    fn readers_see_a_snapshot_while_a_write_is_under_way() {
        let dir = Dir::new("snapshot");
        let db = open(&dir.0.join("state.sqlite"));
        let first = write(&db, None, &initial()).unwrap();
        let mut writer = db.cipher.connect(&db.path, false).unwrap();
        let tx = writer.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        cipher::Cipher::set_word(&tx, Some("second")).unwrap();
        let started = std::time::Instant::now();
        assert_eq!(read(&db).0, first);
        assert!(started.elapsed() < Duration::from_millis(500));
        tx.commit().unwrap();
        assert_eq!(read(&db).0, "second");
    }

    #[test]
    fn concurrent_writers_preserve_every_increment() {
        let dir = Dir::new("turns");
        let db = open(&dir.0.join("state.sqlite"));
        let state = initial();
        write(&db, None, &state).unwrap();
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let db = open(&db.path);
                std::thread::spawn(move || {
                    for _ in 0..10 {
                        loop {
                            let (word, mut state) = read(&db);
                            state.next_seq += 1;
                            if write(&db, Some(&word), &state).is_ok() {
                                break;
                            }
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(read(&db).1.next_seq, state.next_seq + 40);
    }

    #[test]
    fn a_save_after_the_turn_ended_writes_nothing() {
        let dir = Dir::new("held");
        let db = Arc::new(open(&dir.0.join("state.sqlite")));
        let held = Arc::new(AtomicBool::new(true));
        let flag = held.clone();
        let store = DbStore::new(db.clone(), None, Some(Box::new(move || flag.load(Ordering::Relaxed))));
        let mut state = initial();
        store.save_state(&state, Default::default()).unwrap();
        assert!(store.take_saved());
        assert!(!store.take_saved());
        let word = read(&db).0;
        held.store(false, Ordering::Relaxed);
        state.next_seq += 1;
        assert!(store.save_state(&state, Default::default()).is_err());
        assert!(matches!(db.load::<C>(Some(&word), &KEY).unwrap(), Loaded::Same));
    }

    /// A turn taken back is no failure of the database (iOS ended the time; not counted), a stale save under a held
    /// turn is ("Stale"); a turn taken back while another process wrote says the turn ended, not stale.
    #[test]
    fn a_turn_taken_back_is_not_reported_and_a_stale_save_is() {
        let dir = Dir::new("report");
        let kinds = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = kinds.clone();
        let report: Report = Arc::new(move |kind| seen.lock().unwrap().push(kind));
        let db = StateDb::open_fresh(dir.0.join("state.sqlite"), KEY, report).unwrap();
        let mut state = initial();
        let first = write(&db, None, &state).unwrap();
        state.next_seq += 1;
        write(&db, Some(&first), &state).unwrap();
        let ended =
            db.write_tables(Some(&first), &state, tables::Signal::Entries(&Default::default()), Some(&|| false));
        assert!(matches!(ended, Err(Error::Save(kind)) if kind == TURN_ENDED));
        assert!(kinds.lock().unwrap().is_empty());
        let stale = db.write_tables(Some(&first), &state, tables::Signal::Entries(&Default::default()), Some(&|| true));
        assert!(matches!(stale, Err(Error::Save(kind)) if kind == STALE));
        assert_eq!(*kinds.lock().unwrap(), ["Stale"]);
    }

    /// The snapshot read or written last is the baseline: a small save after opening (with full dedup lists) reads
    /// no row back, and one after another process wrote compares with the database again.
    #[test]
    fn a_small_save_reads_nothing_back() {
        let dir = Dir::new("baseline");
        let path = dir.0.join("state.sqlite");
        let mut state = initial();
        state.seen = (0..crate::SEEN as u32).map(|i| crate::sha256(&i.to_be_bytes())).collect();
        state.received = state.seen.clone();
        let other = open(&path);
        write(&other, None, &state).unwrap();
        let db = open(&path);
        let loads = || tables::LOADS.with(|loads| loads.get());
        let (mut word, _) = read(&db);
        let before = loads();
        let started = std::time::Instant::now();
        for _ in 0..20 {
            state.signed_until += 1;
            word = write(&db, Some(&word), &state).unwrap();
        }
        eprintln!("20 small saves, {} dedup hashes: {:?}", 2 * crate::SEEN, started.elapsed());
        assert_eq!(loads(), before, "compared with the snapshot, nothing read back");
        assert_eq!(read(&db).1.signed_until, state.signed_until);
        // Another process wrote: the next save here compares with the database, whose word it checked.
        state.next_seq += 1;
        word = write(&other, Some(&word), &state).unwrap();
        let before = loads();
        state.next_seq += 1;
        write(&db, Some(&word), &state).unwrap();
        assert_eq!(loads(), before + 1);
        assert_eq!(read(&other).1.next_seq, state.next_seq);
    }

    /// A read begun before a sign-out's clear, ending after it, does not put the old account's rows back in the
    /// handle held open; a clear that fails forgets them too.
    #[test]
    fn a_reader_over_a_clear_keeps_nothing_in_the_clear() {
        let dir = Dir::new("clear");
        let db = open(&dir.0.join("state.sqlite"));
        write(&db, None, &initial()).unwrap();
        let held = |db: &StateDb| db.snapshot().0.is_some();
        assert!(held(&db));
        // The reader's view: begun before the clear (its count), its rows read.
        let clears = db.snapshot().1;
        let mut reader = db.cipher.connect(&db.path, false).unwrap();
        let tx = reader.transaction().unwrap();
        let word = cipher::Cipher::word(&tx).unwrap().unwrap();
        let (_, _, rows) = tables::read::<C>(&tx, &db.cipher.key, false).unwrap();
        db.clear().unwrap();
        db.keep(clears, Snapshot { word, rows, written: tables::Written::new(), lazy: false });
        drop(tx);
        assert!(!held(&db), "the reader's rows are not kept");
        // A failed clear (another process writing) forgets them as well.
        write(&db, None, &initial()).unwrap();
        assert!(held(&db));
        let mut writer = db.cipher.connect(&db.path, false).unwrap();
        let busy = writer.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        assert!(db.clear().is_err());
        assert!(!held(&db));
        drop(busy);
    }

    /// Each access begins and ends within its call, its connection closed: afterwards another process can take the
    /// database exclusively and truncate the WAL at once (no transaction, read mark or lock left behind). A refused
    /// access touches nothing.
    #[test]
    fn no_lock_outlives_an_access() {
        #[derive(Default)]
        struct Counted {
            open: std::sync::atomic::AtomicI32,
            begun: std::sync::atomic::AtomicI32,
            refuse: AtomicBool,
        }
        impl Access for Counted {
            fn begin(&self) -> bool {
                if self.refuse.load(Ordering::SeqCst) {
                    return false;
                }
                self.begun.fetch_add(1, Ordering::SeqCst);
                assert_eq!(self.open.fetch_add(1, Ordering::SeqCst), 0, "accesses do not nest");
                true
            }
            fn end(&self) {
                self.open.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let dir = Dir::new("access");
        let db = open(&dir.0.join("state.sqlite"));
        let counted = Arc::new(Counted::default());
        db.set_access(Some(counted.clone()));
        let other = Connection::open(&db.path).unwrap();
        let free = || {
            assert_eq!(counted.open.load(Ordering::SeqCst), 0);
            other.execute_batch("BEGIN EXCLUSIVE; COMMIT").expect("no lock left on the database");
            let busy: i64 = other.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0)).unwrap();
            assert_eq!(busy, 0, "no reader left on the WAL");
        };
        let mut state = initial();
        let word = write(&db, None, &state).unwrap();
        free();
        assert!(matches!(db.load::<C>(Some(&word), &KEY).unwrap(), Loaded::Same));
        free();
        let (word, _) = read(&db);
        free();
        assert!(db.registered::<C>().is_ok());
        free();
        state.next_seq += 1;
        assert!(write(&db, Some("an older one"), &state).is_err());
        free();
        let word = write(&db, Some(&word), &state).unwrap();
        free();
        assert_eq!(counted.begun.load(Ordering::SeqCst), 6);
        counted.refuse.store(true, Ordering::SeqCst);
        state.next_seq += 1;
        assert!(matches!(write(&db, Some(&word), &state), Err(Error::Save(kind)) if kind == "Busy"));
        assert!(db.clear().is_err());
        assert_eq!(counted.begun.load(Ordering::SeqCst), 6);
        counted.refuse.store(false, Ordering::SeqCst);
        assert_eq!(db.word().unwrap().as_deref(), Some(word.as_str()));
        db.clear().unwrap();
        free();
    }

    #[test]
    fn fresh_database_rejects_a_future_schema() {
        let dir = Dir::new("fresh");
        let path = dir.0.join("state.sqlite");
        let db = open(&path);
        let conn = db.cipher.connect(&path, false).unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
        assert!(matches!(
            StateDb::open_fresh(&path, KEY, Arc::new(|_| {})),
            Err(Error::Save(kind)) if kind == "UnsupportedVersion"
        ));
    }

    #[test]
    fn a_failure_keeps_sqlites_extended_code_and_is_reported_by_its_class() {
        let failure = |code| rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), Some("/a/path".into()));
        let kind = |error| match cipher::sqlite_error(error) {
            Error::Save(kind) => kind,
            other => panic!("{other:?}"),
        };
        assert_eq!(kind(failure(rusqlite::ffi::SQLITE_IOERR_SHMMAP)), "Io/5386");
        assert_eq!(kind(failure(rusqlite::ffi::SQLITE_CANTOPEN)), "Io/14");
        assert_eq!(kind(failure(rusqlite::ffi::SQLITE_BUSY)), "Busy");
        assert_eq!(kind(failure(rusqlite::ffi::SQLITE_FULL)), "Full");
        assert_eq!(kind(rusqlite::Error::QueryReturnedNoRows), "Sqlite");
        let reported = Arc::new(Mutex::new(Vec::new()));
        let into = reported.clone();
        let report: Report = Arc::new(move |kind| into.lock().unwrap().push(kind));
        cipher::report_failure(&report, &cipher::sqlite_error(failure(rusqlite::ffi::SQLITE_IOERR_SHMMAP)));
        cipher::report_failure(&report, &Error::Save("something else".into()));
        assert_eq!(*reported.lock().unwrap(), ["Io/5386", "Write"]);
    }

    /// Records read on demand (`load_backed`): whatever changes (put, removed, put back by a rollback, a failed save
    /// in between), the database ends as a save of every record would leave it, and the records read back are the
    /// ones the client has; nothing of the sessions is held after a save.
    #[test]
    fn records_on_demand_save_what_changed_and_read_what_was_saved() {
        let dir = Dir::new("backed");
        let path = dir.0.join("state.sqlite");
        let db = Arc::new(open(&path));
        let state = initial();
        let mut mirror = crate::signal::Entries::new();
        for i in 0..50u32 {
            mirror.insert(format!("s/{i:032x}.1"), vec![i as u8; 300]);
            mirror.insert(format!("i/{i:032x}"), vec![1; 33]);
            mirror.insert(format!("g/{:064x}/u/d", i % 9), vec![2; 200]);
        }
        mirror.insert("sp/1".into(), vec![9; 40]);
        mirror.insert("seen".into(), Vec::new());
        DbStore::new(db.clone(), None, None).save_state(&state, mirror.clone()).unwrap();
        let (Loaded::Newer { word, state, records: entries }, backing) = db.load_backed::<C>(&KEY).unwrap() else {
            panic!("a state")
        };
        assert!(entries.keys().all(|name| !tables::lazy_name(name)), "no session read: {:?}", entries.keys());
        let mut records = crate::signal::Records::backed(backing, entries, &[5; 32], 1).unwrap();
        let store = DbStore::new(db.clone(), Some(word), None);
        let mut dice = 0x9E37_79B9_7F4A_7C15u64;
        let mut roll = |n: u64| {
            dice ^= dice << 13;
            dice ^= dice >> 7;
            dice ^= dice << 17;
            (dice % n) as usize
        };
        for round in 0..300u32 {
            let name = match roll(6) {
                0 => format!("i/{:032x}", roll(60)),
                5 => format!("g/{:064x}/u/d", roll(9)),
                1 => format!("sp/{}", 1 + roll(3)),
                _ => format!("s/{:032x}.{}", roll(60), 1 + roll(2)),
            };
            match roll(6) {
                0 => {
                    records.set(&name, None);
                    mirror.remove(&name);
                }
                1 => {
                    records.begin();
                    records.set(&name, Some(round.to_be_bytes().to_vec()));
                    records.rollback();
                }
                2 => {
                    // An operation that stands, inside one rolled back: both undone.
                    records.begin();
                    records.set(&name, Some(vec![1]));
                    records.begin();
                    records.set(&name, None);
                    records.commit();
                    records.rollback();
                }
                3 => {
                    // Saved in the middle of an operation that is then rolled back: what it put back is what was there
                    // before it, not what the save wrote.
                    records.begin();
                    records.set(&name, Some(vec![7; 3]));
                    records.before_save().unwrap();
                    <DbStore as Store<C>>::save_records(&store, &state, &records).unwrap();
                    records.saved();
                    records.rollback();
                }
                _ => {
                    let value = vec![round as u8; 1 + roll(500)];
                    records.set(&name, Some(value.clone()));
                    mirror.insert(name.clone(), value);
                }
            }
            if roll(4) != 0 {
                records.before_save().unwrap();
                <DbStore as Store<C>>::save_records(&store, &state, &records).unwrap();
                records.saved();
                let Loaded::Newer { records: back, .. } = db.load::<C>(None, &KEY).unwrap() else { panic!() };
                assert_eq!(back, mirror, "round {round}: what the database has");
                // The snapshot read just now is a full one: the next save of the backed records reads nothing back.
                let _ = db.load_with::<C>(None, &KEY, true).unwrap();
                assert!(records.changed(Some(Arc::as_ptr(&db) as usize)).unwrap().is_empty());
            }
            for (name, value) in &mirror {
                if name != "seen" {
                    assert_eq!(records.get(name).unwrap().as_deref(), Some(value.as_slice()), "round {round}: {name}");
                }
            }
        }
        assert_eq!(records.export().unwrap(), mirror);
    }

    /// A client whose records are read on demand saves only to their own database: another store would get none of
    /// what stayed there, and letting go of what it saved would lose a session's steps.
    #[test]
    fn records_on_demand_are_saved_only_to_their_database() {
        let dir = Dir::new("own");
        let db = Arc::new(open(&dir.0.join("state.sqlite")));
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&initial(), entries).unwrap();
        let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        let (mut client, _) = Client::from_backed_snapshot(Arc::new(Offline), *state, records, backing).unwrap();
        let elsewhere = Arc::new(crate::testing::Memory::<C>::default());
        assert!(matches!(client.persist_to(elsewhere.clone(), KEY), Err(Error::Internal(_))));
        assert!(elsewhere.last().is_none(), "nothing saved there");
        client.persist_to(Arc::new(DbStore::new(db, Some(word), None)), KEY).unwrap();
    }

    /// A state read on demand (`load_backed`): contacts changed through `Contacts` (each noted), their trails taken in
    /// before a change and let go after each save, the rest changed freely, saves failing now and then (another
    /// writer): the database ends as a save of the whole state would leave it, each time.
    #[test]
    fn a_state_read_on_demand_saves_what_a_save_of_everything_saves() {
        use crate::state::{Contact, Slot};
        let dir = Dir::new("lazy");
        let path = dir.0.join("state.sqlite");
        let db = Arc::new(open(&path));
        let mut truth = initial();
        for i in 0..40u32 {
            let user = crate::state::hex(&u128::from(i).to_be_bytes());
            let key = oyip::sha256(user.as_bytes());
            let contact = Contact {
                account_key: key,
                handles: vec![format!("p{i}")],
                devices: vec![Slot { key, slot: 1 }],
                sent: (0..3u8).map(|n| vec![n; 20]).collect(),
                sent_devices: (0..3u64).map(|n| (n, vec![key])).collect(),
                ..Default::default()
            };
            truth.contacts.insert(user, contact);
        }
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&truth, entries).unwrap();
        let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        let mut lazy = *state;
        assert!(lazy
            .contacts
            .values()
            .all(|c| c.trail_out && c.sent.is_empty() && c.sent_devices.is_empty() && c.sent_keys.is_empty()));
        let records = crate::signal::Records::backed(backing, records, &[5; 32], 1).unwrap();
        let store = DbStore::new(db.clone(), Some(word), None);
        let mut dice = 0x2545_F491_4F6C_DD1Du64;
        let mut roll = |n: u64| {
            dice ^= dice << 13;
            dice ^= dice >> 7;
            dice ^= dice << 17;
            (dice % n) as usize
        };
        let mut taken = Vec::new();
        for state in [&mut truth, &mut lazy] {
            for i in 0..20u32 {
                let user = crate::state::hex(&u128::from(i).to_be_bytes());
                state.insert_friend_for_tests(&user, Default::default());
                state.storage.groups.insert(
                    format!("g{i}"),
                    oyip::seal::storage::GroupEntry { key: format!("k{i}"), ..Default::default() },
                );
            }
        }
        for round in 0..400u32 {
            let user = crate::state::hex(&(roll(45) as u128).to_be_bytes());
            // As the client does: the trail in before what touches it.
            let take = |lazy: &mut crate::state::State<C>, taken: &mut Vec<String>| {
                if lazy.contacts.get(&user).is_some_and(|c| c.trail_out) {
                    let trail = <DbStore as Store<C>>::trail(&store, &user).unwrap().unwrap();
                    let contact = lazy.contacts.unnoted(&user).unwrap();
                    (contact.sent, contact.sent_devices, contact.sent_keys, contact.trail_out) =
                        (trail.sent, trail.sent_devices, trail.sent_keys, false);
                    taken.push(user.clone());
                }
            };
            match roll(9) {
                0 => {
                    take(&mut lazy, &mut taken);
                    for state in [&mut truth, &mut lazy] {
                        if let Some(c) = state.contacts.get_mut(&user) {
                            c.sent.push_back(round.to_be_bytes().to_vec());
                            c.sent_devices.insert(u64::from(round), vec![[round as u8; 32]]);
                            c.sent_keys.insert(
                                u64::from(round),
                                crate::state::SentKey { seed: [round as u8; 32], signing_key: [1; 32] },
                            );
                            if c.sent.len() > 5 {
                                c.sent.pop_front();
                            }
                        }
                    }
                }
                1 => {
                    for state in [&mut truth, &mut lazy] {
                        if let Some(c) = state.contacts.get_mut(&user) {
                            c.receipt_due = !c.receipt_due;
                            c.handles.push(format!("h{round}"));
                        }
                    }
                }
                2 => {
                    for state in [&mut truth, &mut lazy] {
                        state.contacts.remove(&user);
                    }
                }
                3 => {
                    for state in [&mut truth, &mut lazy] {
                        state
                            .contacts
                            .insert(user.clone(), Contact { name: Some(format!("n{round}")), ..Default::default() });
                    }
                }
                4 => {
                    // Every contact, as a rotation walks them: listed a page at a time, each changed through `get_mut`.
                    for state in [&mut truth, &mut lazy] {
                        let mut users = Vec::new();
                        state.contacts.each(|user, _| {
                            users.push(user.to_owned());
                            true
                        });
                        for user in users {
                            state.contacts.get_mut(&user).unwrap().key_resent_at = u64::from(round);
                        }
                    }
                }
                5 => {
                    // A rolled back operation: the contacts as before it, what it changed noted still.
                    let before = lazy.contacts.clone();
                    if let Some(c) = lazy.contacts.get_mut(&user) {
                        c.blocked = !c.blocked;
                    }
                    lazy.contacts = lazy.contacts.rolled_back(before);
                }
                6 => {
                    let at = u64::from(round);
                    for state in [&mut truth, &mut lazy] {
                        let friend = oyip::seal::storage::Friend {
                            name: (Some(format!("f{round}")), at).into(),
                            ..Default::default()
                        };
                        state.insert_friend_for_tests(&user, friend);
                        state.insert_key_for_tests(&user, (Some(format!("k{round}")), at).into());
                        if round % 3 == 0 {
                            let page = state.page_of(&user);
                            state.lists.entry(&user, page).friend = None;
                            state.storage.icon = (Some(format!("i{round}")), at).into();
                        }
                    }
                }
                _ => {
                    let asked = format!("{:x}", roll(30));
                    for state in [&mut truth, &mut lazy] {
                        state.next_seq += 1;
                        state.seen.push_back([round as u8; 32]);
                        state.roster_asked.insert(asked.clone(), u64::from(round));
                        state.commands.insert(asked.clone(), crate::once::Done::for_tests(u64::from(round)));
                        if round % 7 == 0 {
                            state.commands.pop_first();
                        }
                    }
                }
            }
            if roll(10) == 0 {
                // Another writer: this save fails (stale), the next goes through.
                let word = db.word().unwrap();
                let (_, other) = read(&db);
                write(&db, word.as_deref(), &other).unwrap();
                assert!(<DbStore as Store<C>>::save_records(&store, &lazy, &records).is_err());
                store.took(db.word().unwrap());
            }
            if roll(3) == 0 {
                <DbStore as Store<C>>::save_records(&store, &lazy, &records).unwrap();
                lazy.contacts.saved();
                lazy.lists.saved();
                for user in taken.drain(..) {
                    if let Some(c) = lazy.contacts.unnoted(&user) {
                        (c.sent, c.sent_devices, c.sent_keys, c.trail_out) =
                            (Default::default(), Default::default(), Default::default(), true);
                    }
                }
                let (_, saved) = read(&db);
                assert_eq!(saved.contacts, truth.contacts, "round {round}: contacts");
                assert_eq!(
                    (saved.next_seq, &saved.seen, &saved.roster_asked, &saved.commands),
                    (truth.next_seq, &truth.seen, &truth.roster_asked, &truth.commands)
                );
                assert_eq!(saved.storage, truth.storage, "round {round}: storage");
                // And read on demand again: the same.
                let (Loaded::Newer { state: again, .. }, _) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
                assert_eq!(again.storage, truth.storage, "round {round}: storage read on demand");
                // The friends and keys: none read at the start, each there when asked (a page at a time).
                assert_eq!(again.lists.held().count(), 0, "no friend read at the start");
                assert_eq!(saved.storage_friends(), truth.storage_friends(), "round {round}: friends");
                assert_eq!(saved.storage_keys(), truth.storage_keys(), "round {round}: keys");
                assert_eq!(again.storage_friends(), truth.storage_friends(), "round {round}: friends on demand");
                assert_eq!(again.storage_keys(), truth.storage_keys(), "round {round}: keys on demand");
                // Read on demand: none held, each there when asked, and counted without reading them.
                assert_eq!(again.contacts.keys().count(), 0, "no contact read at the start");
                let mut users = Vec::new();
                again.contacts.each(|user, _| {
                    users.push(user.to_owned());
                    true
                });
                assert_eq!(users, truth.contacts.keys().cloned().collect::<Vec<_>>());
                assert_eq!(again.contacts.len(), truth.contacts.len());
                for (user, contact) in &truth.contacts {
                    let key = crate::state::Ix::Key(contact.account_key);
                    assert_eq!(again.contacts.indexed(&key).contains(user), !contact.gone, "round {round}: index");
                }
            }
        }
    }

    /// The app's list a page at a time, from a state read on demand: the same as all of it, in order; and a state
    /// asked again under its word is not read again.
    #[test]
    fn the_contacts_page_by_page_are_the_list() {
        let dir = Dir::new("pages");
        let db = Arc::new(open(&dir.0.join("state.sqlite")));
        let mut state = initial();
        for i in 0..40u32 {
            let contact = crate::state::Contact {
                handles: vec![format!("p{i}")],
                chat: i % 3 > 0,
                accepted: i % 4 == 0,
                probe_service: i % 5 == 0,
                ..Default::default()
            };
            state.contacts.insert(crate::state::hex(&u128::from(i).to_be_bytes()), contact);
        }
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&state, entries).unwrap();
        let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        let (client, _) = Client::from_backed_snapshot(Arc::new(Offline), *state, records, backing).unwrap();
        let (mut paged, mut after) = (Vec::new(), None::<String>);
        loop {
            let (page, next) = client.contacts_page(after.as_deref(), 7);
            paged.extend(page);
            let Some(next) = next else { break };
            after = Some(next);
        }
        assert_eq!(paged, client.contacts());
        // Every one but a probe without a chat.
        assert_eq!(paged.len(), (0..40).filter(|i| i % 5 != 0 || i % 3 > 0).count());
        // The requests, from the index: those of the list not said yes to.
        let requests: Vec<String> = paged.iter().filter(|c| !c.accepted).map(|c| c.user.clone()).collect();
        assert_eq!(client.request_users(), requests);
        assert!(matches!(db.load_backed_since::<C>(Some(&word), &KEY).unwrap().0, Loaded::Same));
    }
    /// The contacts' index of a database that has none (the first open after the update) is built in one
    /// transaction: an open that dies halfway leaves entries without the mark that it is built (here: made up), and
    /// the next open builds it anew, right, whatever was there.
    #[test]
    fn a_half_built_index_is_built_again() {
        use crate::state::{Contact, Ix};
        let dir = Dir::new("ixcrash");
        let path = dir.0.join("state.sqlite");
        let db = Arc::new(open(&path));
        let mut state = initial();
        let key = |i: u32| oyip::sha256(&i.to_be_bytes());
        for i in 0..30u32 {
            state.contacts.insert(format!("{i:032x}"), Contact { account_key: key(i), ..Default::default() });
        }
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&state, entries).unwrap();
        // Halfway: entries of a few, one of them wrong, and no mark.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            for (owner, user) in [("ffff", "00000000000000000000000000000001"), ("eeee", "nobody")] {
                conn.execute("INSERT INTO rows (kind, owner, entry, value) VALUES ('ix', ?1, ?2, x'')", [owner, user])
                    .unwrap();
            }
            conn.execute("DELETE FROM rows WHERE kind = 'ix.v'", []).unwrap();
        }
        let (Loaded::Newer { state: lazy, .. }, _) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        for i in 0..30u32 {
            let found = lazy.contacts.find(&Ix::Key(key(i))).map(|(user, _)| user);
            assert_eq!(found, Some(format!("{i:032x}")));
        }
        let conn = rusqlite::Connection::open(&path).unwrap();
        let made_up: i64 = conn
            .query_row("SELECT COUNT(*) FROM rows WHERE kind = 'ix' AND owner IN ('ffff', 'eeee')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(made_up, 0, "what was there before is gone");
    }
    /// A client read on demand beside another process (a guest's, an extension's) catches up with what that one saved:
    /// only when it saved (its word: nothing read again before), then reads what it needs on demand, holding none.
    #[test]
    fn a_client_on_demand_catches_up_with_another_process() {
        let dir = Dir::new("catchup");
        let path = dir.0.join("state.sqlite");
        let db = Arc::new(open(&path));
        let mut first = initial();
        first.contacts.insert("aa".repeat(16), crate::state::Contact { chat: true, ..Default::default() });
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&first, entries.clone()).unwrap();
        let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        let (mut client, _) =
            Client::from_backed_snapshot_as(Arc::new(Offline), *state, records, backing, true).unwrap();
        let store = Arc::new(DbStore::new(db.clone(), Some(word.clone()), None).read_on_demand());
        client.keep_in(store.clone(), KEY);
        assert!(matches!(store.load_backed::<C>(&KEY).unwrap().0, Loaded::Same), "nothing new: not read again");
        assert!(client.catch_up(&store).unwrap());
        assert!(client.contact_info(&"bb".repeat(16)).is_none());
        // The app, a process of its own on the same file, adds a contact.
        let app = Arc::new(open(&path));
        let mut second = first.clone();
        second.contacts.insert("bb".repeat(16), crate::state::Contact { chat: true, ..Default::default() });
        DbStore::new(app, Some(word), None).save_state(&second, entries).unwrap();
        assert!(client.catch_up(&store).unwrap());
        assert!(client.contact_info(&"bb".repeat(16)).is_some(), "the app's contact, read on demand");
        assert_eq!(client.state.contacts.keys().count(), 0, "none held for it");
    }
    /// What another process saved may hold a message of a device newer than the one asked about: with its state taken in,
    /// read whole or on demand, whom the hub was asked about is asked about again. Nothing saved meanwhile: it is not.
    #[test]
    fn whom_the_hub_was_asked_about_is_forgotten_with_another_process_s_state() {
        for on_demand in [false, true] {
            let dir = Dir::new(if on_demand { "asked-on-demand" } else { "asked-whole" });
            let path = dir.0.join("state.sqlite");
            let db = Arc::new(open(&path));
            let (first, entries) = (initial(), crate::signal::Entries::from([("seen".to_owned(), Vec::new())]));
            DbStore::new(db.clone(), None, None).save_state(&first, entries.clone()).unwrap();
            let Loaded::Newer { word, state, records } = db.load::<C>(None, &KEY).unwrap() else { panic!() };
            let (mut client, _) = Client::from_snapshot(Arc::new(Offline), *state, records, true).unwrap();
            let store = DbStore::new(db.clone(), Some(word.clone()), None);
            let store = Arc::new(if on_demand { store.read_on_demand() } else { store });
            client.keep_in(store.clone(), KEY);
            let asked = ([1; 32], std::collections::BTreeSet::from([[2; 32]]));
            client.refreshed = asked.clone();
            assert!(client.catch_up(&store).unwrap());
            assert!(client.refreshed == asked, "nothing new, on demand {on_demand}");
            DbStore::new(Arc::new(open(&path)), Some(word), None).save_state(&first, entries).unwrap();
            assert!(client.catch_up(&store).unwrap());
            assert!(client.refreshed.1.is_empty(), "another process saved, on demand {on_demand}");
        }
    }
    /// An account turned stateless owes no receipt and holds nobody, those of its contacts too that are only in the
    /// database (spec 3.3, 4.3).
    #[test]
    fn turned_stateless_the_contacts_on_disk_are_owed_nothing() {
        let dir = Dir::new("stateless-owed");
        let db = Arc::new(open(&dir.0.join("state.sqlite")));
        let mut state = initial();
        let owed = |receipt_due: bool, due: u64| crate::state::Contact {
            accepted: true,
            devices: vec![crate::state::Slot { key: [5; 32], slot: 1 }],
            receipt_due,
            turns: vec![crate::state::Turn { device: [5; 32], sent: 1, early: 0, due }],
            ..Default::default()
        };
        state.contacts.insert("aa".repeat(16), owed(false, 1));
        state.contacts.insert("bb".repeat(16), owed(true, 0));
        let held = crate::state::Contact { unconfirmed: true, ..Default::default() };
        state.contacts.insert("cc".repeat(16), held);
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&state, entries).unwrap();
        let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        let (mut client, _) =
            Client::from_backed_snapshot_as(Arc::new(Offline), *state, records, backing, false).unwrap();
        client.keep_in(Arc::new(DbStore::new(db.clone(), Some(word), None).read_on_demand()), KEY);
        assert_eq!(client.state.contacts.indexed(&crate::state::Ix::Answer).len(), 2);
        client.set_stateless().unwrap();
        assert!(client.state.contacts.indexed(&crate::state::Ix::Answer).is_empty(), "nothing owed");
        let (Loaded::Newer { state: saved, .. }, _) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        assert!(saved.stateless && saved.contacts.indexed(&crate::state::Ix::Answer).is_empty(), "saved so");
        assert!(!saved.contacts.get(&"cc".repeat(16)).unwrap().unconfirmed, "held no more");
    }
    /// A read that failed (iOS refused the access, the app in the background) holds saves back only until the next
    /// step: it reads the state again, though no other process saved meanwhile.
    #[test]
    fn a_failed_read_is_over_with_the_next_catch_up() {
        struct Gate(AtomicBool);
        impl Access for Gate {
            fn begin(&self) -> bool {
                self.0.load(Ordering::Relaxed)
            }
            fn end(&self) {}
        }
        let dir = Dir::new("gate");
        let db = Arc::new(open(&dir.0.join("state.sqlite")));
        let mut first = initial();
        let user = "aa".repeat(16);
        first.contacts.insert(user.clone(), crate::state::Contact { chat: true, ..Default::default() });
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&first, entries).unwrap();
        let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        let gate = Arc::new(Gate(AtomicBool::new(true)));
        db.set_access(Some(gate.clone()));
        let (mut client, _) = Client::from_backed_snapshot(Arc::new(Offline), *state, records, backing).unwrap();
        let store = Arc::new(DbStore::new(db, Some(word), None).read_on_demand());
        client.persist_to(store.clone(), KEY).unwrap();
        // Refused: not known, and no save goes on it.
        gate.0.store(false, Ordering::Relaxed);
        assert!(client.contact_info(&user).is_none());
        assert!(client.reads_failed());
        assert!(client.catch_up(&store).is_err(), "refused still");
        gate.0.store(true, Ordering::Relaxed);
        assert!(client.persist().is_err(), "held back");
        // The next step.
        assert!(client.catch_up(&store).unwrap());
        assert!(!client.reads_failed());
        assert!(client.contact_info(&user).is_some());
        client.persist().unwrap();
        assert!(client.catch_up(&store).unwrap());
    }
    /// The first open after the update killed (SIGKILL, as iOS ends an app) wherever it is while it builds the
    /// contacts' index: the database keeps every contact, and a later open builds the index whole.
    #[test]
    #[cfg(unix)]
    fn an_open_killed_while_it_builds_the_index_loses_nothing() {
        use crate::state::{Contact, Ix};
        const CONTACTS: u32 = 1500;
        let key = |i: u32| oyip::sha256(&i.to_be_bytes());
        if let Ok(path) = std::env::var("OY_KILL_DB") {
            let db = Arc::new(open(std::path::Path::new(&path)));
            std::fs::write(format!("{path}.up"), b"").unwrap();
            drop(db.load_backed::<C>(&KEY).unwrap());
            std::fs::write(format!("{path}.built"), b"").unwrap();
            return;
        }
        let dir = Dir::new("kill");
        let path = dir.0.join("state.sqlite");
        let mut state = initial();
        for i in 0..CONTACTS {
            state.contacts.insert(format!("{i:032x}"), Contact { account_key: key(i), ..Default::default() });
        }
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(Arc::new(open(&path)), None, None).save_state(&state, entries).unwrap();
        let mark = |name: &str| std::path::PathBuf::from(format!("{}.{name}", path.display()));
        let (mut killed, mut wait) = (0, 1);
        // Killed later and later into the build, until one is through.
        while !mark("built").exists() {
            let _ = std::fs::remove_file(mark("up"));
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "statedb::tests::an_open_killed_while_it_builds_the_index_loses_nothing"])
                .env("OY_KILL_DB", &path)
                .spawn()
                .unwrap();
            while !mark("up").exists() {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            std::thread::sleep(std::time::Duration::from_millis(wait));
            child.kill().unwrap();
            let ended = child.wait().unwrap();
            wait += wait.div_ceil(4);
            if mark("built").exists() {
                break;
            }
            assert!(!ended.success(), "killed, not failed or through");
            killed += 1;
            // What it left: every contact, and no index that says it is whole.
            let conn = rusqlite::Connection::open(&path).unwrap();
            let count = |query: &str| conn.query_row(query, [], |r| r.get::<_, u32>(0)).unwrap();
            assert_eq!(count("SELECT COUNT(*) FROM rows WHERE kind = 'contacts'"), CONTACTS);
            if count("SELECT COUNT(*) FROM rows WHERE kind = 'ix.v'") > 0 {
                break; // through, killed before it could say so
            }
            assert_eq!(count("SELECT COUNT(*) FROM rows WHERE kind = 'ix'"), 0, "none of it, or all");
        }
        assert!(killed >= 3, "killed {killed} times in the build");
        let db = Arc::new(open(&path));
        let (Loaded::Newer { state: lazy, .. }, _) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        for i in (0..CONTACTS).step_by(50) {
            let found = lazy.contacts.find(&Ix::Key(key(i))).map(|(user, _)| user);
            assert_eq!(found, Some(format!("{i:032x}")));
        }
        let (_, whole) = read(&db);
        assert_eq!(whole.contacts.len(), CONTACTS as usize);
        println!("killed {killed} times, the last {wait} ms into the build");
    }
    /// What is parked while an inbox answer is received is in every save on the way (the hub may be told it is
    /// taken), and out of the state in memory, where each envelope's transaction would copy it.
    #[test]
    fn a_save_while_receiving_keeps_what_is_parked() {
        let dir = Dir::new("parked");
        let db = Arc::new(open(&dir.0.join("state.sqlite")));
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&initial(), entries).unwrap();
        let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        let (mut client, _) = Client::from_backed_snapshot(Arc::new(Offline), *state, records, backing).unwrap();
        client.persist_to(Arc::new(DbStore::new(db.clone(), Some(word), None)), KEY).unwrap();
        client.parked = [vec![1, 2, 3]].into();
        client.persist().unwrap();
        assert!(client.state.deferred.is_empty());
        assert_eq!(read(&db).1.deferred, [vec![1, 2, 3]]);
        client.parked.clear();
        client.persist().unwrap();
        assert!(read(&db).1.deferred.is_empty());
    }
    /// Three processes on one database, as the app, its notification service and its widget: the app reads the state
    /// whole, the other two (each a process of its own) on demand; each changes a contact and adds one per round at the
    /// same time, and a save that lost to another's reads again and tries anew. Nothing is lost, the app sees the
    /// others' changes once it reads again, one reading on demand never reads an older state after a newer one, and the
    /// contacts' index stays right with the app's saves.
    #[test]
    fn three_processes_two_on_demand_lose_nothing() {
        use crate::state::{Contact, Ix};
        const ROUNDS: u64 = 25;
        struct Always;
        impl Access for Always {
            fn begin(&self) -> bool {
                true
            }
            fn end(&self) {}
        }
        let user = |name: &str| crate::state::hex(&oyip::sha256(name.as_bytes())[..16]);
        let contact = |name: &str| Contact { account_key: oyip::sha256(name.as_bytes()), ..Default::default() };
        let stale = |e: &str| e.contains(STALE) || e.contains("Busy") || e.contains("busy") || e.contains("locked");
        // The service's side, in the child.
        if let (Ok(path), Ok(role)) = (std::env::var("OY_TWO_DB"), std::env::var("OY_TWO_ROLE")) {
            let db = Arc::new(open(std::path::Path::new(&path)));
            db.set_access(Some(Arc::new(Always)));
            std::fs::write(format!("{path}.{role}"), b"").unwrap();
            let (mut retries, mut most) = (0, 0);
            for round in 0..ROUNDS {
                std::thread::sleep(std::time::Duration::from_millis(3));
                loop {
                    let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<C>(&KEY).unwrap() else {
                        panic!()
                    };
                    let mut state = *state;
                    assert!(state.contacts.keys().next().is_none(), "nothing read at the start");
                    // Never fewer than seen before: a state read after another's write is that one or newer.
                    let now = state.contacts.len();
                    assert!(now >= most, "{role}: {now} contacts after {most}");
                    most = now;
                    let records = crate::signal::Records::backed(backing, records, &[5; 32], 1).unwrap();
                    let shared = state.contacts.get_mut(&user(&format!("c{}", round % 5))).unwrap();
                    shared.key_resent_at += 1;
                    state.contacts.insert(user(&format!("{role}{round}")), contact(&format!("{role}{round}")));
                    match <DbStore as Store<C>>::save_records(
                        &DbStore::new(db.clone(), Some(word), None),
                        &state,
                        &records,
                    ) {
                        Ok(()) => break,
                        Err(e) if stale(&e) => retries += 1,
                        Err(e) => panic!("{e}"),
                    }
                }
            }
            eprintln!("three processes: {role}'s saves made again {retries} times");
            return;
        }
        let dir = Dir::new("two");
        let path = dir.0.join("state.sqlite");
        let db = Arc::new(open(&path));
        let mut first = initial();
        for i in 0..5 {
            first.contacts.insert(user(&format!("c{i}")), contact(&format!("c{i}")));
        }
        let entries = crate::signal::Entries::from([("seen".to_owned(), Vec::new())]);
        DbStore::new(db.clone(), None, None).save_state(&first, entries).unwrap();
        // The index built once, as the service's first open does.
        drop(db.load_backed::<C>(&KEY).unwrap());
        db.set_access(Some(Arc::new(Always)));
        let children: Vec<_> = ["nse", "wid"]
            .iter()
            .map(|role| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "statedb::tests::three_processes_two_on_demand_lose_nothing", "--nocapture"])
                    .env("OY_TWO_DB", &path)
                    .env("OY_TWO_ROLE", role)
                    .spawn()
                    .unwrap()
            })
            .collect();
        // All at once: the app starts once both processes are up.
        while !["nse", "wid"].iter().all(|role| std::path::Path::new(&format!("{}.{role}", path.display())).exists()) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // The app's side: the state whole, read again only when another process wrote (`Loaded::Same` otherwise).
        // One store for the app, as the bindings keep it: the word it saved or read last is its own (never asked anew,
        // which could take another's newer word for this state).
        let store = DbStore::new(db.clone(), None, None);
        let mut held: Option<(State<C>, crate::signal::Entries)> = None;
        let (mut seen_service, mut retries) = (0, 0);
        for round in 0..ROUNDS {
            std::thread::sleep(std::time::Duration::from_millis(3));
            loop {
                match store.load::<C>(&KEY).unwrap() {
                    Loaded::Newer { word, state, records } => {
                        let service = (0..ROUNDS).filter(|r| state.contacts.contains_key(&user(&format!("nse{r}"))));
                        seen_service = seen_service.max(service.count());
                        store.took(Some(word));
                        held = Some((*state, records));
                    }
                    Loaded::Same => {}
                    Loaded::Gone => panic!(),
                }
                let (state, records) = held.as_mut().unwrap();
                let mut next = state.clone();
                next.contacts.get_mut(&user(&format!("c{}", round % 5))).unwrap().key_gen += 1;
                next.contacts.insert(user(&format!("app{round}")), contact(&format!("app{round}")));
                match store.save_state(&next, records.clone()) {
                    Ok(()) => {
                        *state = next;
                        break;
                    }
                    Err(e) if stale(&e) => retries += 1,
                    Err(e) => panic!("{e}"),
                }
            }
        }
        for child in children {
            assert!(child.wait_with_output().unwrap().status.success(), "a process on demand");
        }
        let Loaded::Newer { state, .. } = db.load::<C>(None, &KEY).unwrap() else { panic!() };
        let (sent, given): (u64, u32) =
            state.contacts.values().fold((0, 0), |(s, g), c| (s + c.key_resent_at, g + c.key_gen));
        assert_eq!((sent, given), (2 * ROUNDS, ROUNDS as u32), "every change of all three is there");
        for round in 0..ROUNDS {
            for side in ["app", "nse", "wid"] {
                assert!(state.contacts.contains_key(&user(&format!("{side}{round}"))), "{side}{round} lost");
            }
        }
        // The app sees the service's last change when it reads again (only what changed: its `known` word).
        if let Loaded::Newer { state, .. } = store.load::<C>(&KEY).unwrap() {
            let service = (0..ROUNDS).filter(|r| state.contacts.contains_key(&user(&format!("nse{r}"))));
            seen_service = seen_service.max(service.count());
        }
        assert_eq!(seen_service, ROUNDS as usize, "the app sees every change of the service");
        eprintln!("three processes: the app's saves taken back and made again {retries} times");
        // The index, as the service asks it: every contact by its key, the app's too.
        let (Loaded::Newer { state: lazy, .. }, _) = db.load_backed::<C>(&KEY).unwrap() else { panic!() };
        for name in (0..ROUNDS).flat_map(|r| [format!("app{r}"), format!("nse{r}"), format!("wid{r}")]) {
            let found = lazy.contacts.find(&Ix::Key(oyip::sha256(name.as_bytes()))).map(|(u, _)| u);
            assert_eq!(found, Some(user(&name)), "index: {name}");
        }
        assert_eq!(lazy.contacts.len(), 5 + 3 * ROUNDS as usize);
    }
    /// `OY_SHAPE=contacts,sent,sent_bytes,sent_devices,sessions,session_bytes [OY_LAZY=1] cargo test -p oy-client --lib
    /// open_peak -- --ignored --nocapture`: the memory of opening and saving a state of that shape (a bot's: YoGPT's is
    /// 3781,7,200,7,4180,4200), in a process of its own (`OY_DB`); `OY_LAZY` reads its records on demand.
    #[test]
    #[ignore = "a measurement"]
    fn open_peak() {
        let peak = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let kb = |name: &str| {
                let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap().to_owned();
                line.trim().trim_end_matches("kB").trim().parse::<u64>().unwrap() >> 10
            };
            format!("{}/{}/anon {}", kb("VmHWM:"), kb("VmRSS:"), kb("RssAnon:"))
        };
        if std::env::var_os("OY_DB").is_some() {
            println!("PEAK start {}", peak());
        }
        if let Ok(path) = std::env::var("OY_DB") {
            let started = std::time::Instant::now();
            let db = Arc::new(StateDb::open_fresh(&path, KEY, Arc::new(|_| {})).unwrap());
            let lazy = std::env::var_os("OY_LAZY").is_some();
            let (loaded, backing) = match lazy {
                true => db.load_backed::<C>(&KEY).map(|(l, b)| (l, Some(b))).unwrap(),
                false => (db.load::<C>(None, &KEY).unwrap(), None),
            };
            let Loaded::Newer { word, state, records } = loaded else { panic!() };
            println!("PEAK loaded {} {}ms", peak(), started.elapsed().as_millis());
            let (mut client, _) = match backing {
                Some(backing) => Client::from_backed_snapshot(Arc::new(Offline), *state, records, backing).unwrap(),
                None => Client::from_snapshot(Arc::new(Offline), *state, records, false).unwrap(),
            };
            println!("PEAK client {}", peak());
            client.persist_to(Arc::new(DbStore::new(db, Some(word), None)), KEY).unwrap();
            println!("PEAK saved {} {}ms", peak(), started.elapsed().as_millis());
            return;
        }
        let shape: Vec<usize> =
            std::env::var("OY_SHAPE").unwrap().split(',').map(|n| n.trim().parse().unwrap()).collect();
        let [contacts, sent, sent_bytes, sent_devices, sessions, session_bytes] = shape[..6] else { panic!() };
        let with_friends = shape.get(6).is_none_or(|f| *f > 0);
        let dir = Dir::new("peak");
        let path = dir.0.join("state.sqlite");
        {
            let mut state = initial();
            let mut records = crate::signal::Entries::new();
            for i in 0..contacts {
                let user = crate::state::hex(&(i as u128).to_be_bytes());
                let key = oyip::sha256(user.as_bytes());
                let contact = crate::state::Contact {
                    account_key: key,
                    probe_reply_tag: key,
                    handles: vec![format!("person{i:06}")],
                    devices: vec![crate::state::Slot { key, slot: 1 }],
                    chat: true,
                    accepted: true,
                    profile_key: Some(key),
                    sent: (0..sent).map(|n| vec![n as u8; sent_bytes]).collect(),
                    sent_devices: (0..sent_devices as u64).map(|n| (1_700_000_000_000 + n, vec![key])).collect(),
                    ..Default::default()
                };
                state.contacts.insert(user.clone(), contact);
                records.insert(format!("i/{user}"), vec![5; 33]);
                let name = (Some(format!("Person {i}")), 1_700_000_000_000).into();
                let friend = oyip::seal::storage::Friend { name, ..Default::default() };
                if with_friends {
                    state.insert_friend_for_tests(&user, friend);
                    let key = (Some(oyip::b64(&key)), 1_700_000_000_000).into();
                    state.insert_key_for_tests(&user, key);
                }
            }
            for i in 0..sessions {
                records.insert(format!("s/{:032x}.1", i), vec![(i % 251) as u8; session_bytes]);
            }
            records.insert("seen".into(), Vec::new());
            let db = Arc::new(open(&path));
            DbStore::new(db, None, None).save_state(&state, records).unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len() >> 20;
        // Twice: the first open after an update may build what it keeps beside the state (the contacts' index).
        for open in ["first", "again"] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "statedb::tests::open_peak", "--nocapture"])
                .env("OY_DB", &path)
                .envs(std::env::vars().filter(|(k, _)| k == "OY_LAZY"))
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let peaks: Vec<&str> = text.lines().filter(|l| l.starts_with("PEAK")).collect();
            println!("SHAPE {shape:?} db {size} MB {open}: {peaks:?}");
        }
    }
}
