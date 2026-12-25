//! The store's schema (`SCHEMA`, schema 12). A database of another schema is refused, never half migrated; one from
//! before the mesh (schemas 1 to 11) comes up to it by `migrations::before_the_mesh`.

use super::migrations::before_the_mesh::{skeletons_of_today, to_10, to_11, to_12};
use rusqlite::Connection;

/// Brings the database to this schema: each step does nothing where it was done before.
pub(super) fn upgrade(conn: &mut Connection) -> rusqlite::Result<()> {
    check_version(conn)?;
    if user_version(conn)? < SCHEMA_VERSION {
        if user_version(conn)? < 11 {
            to_10(conn)?;
            to_11(conn)?;
        }
        to_12(conn)?;
    }
    conn.execute_batch(SCHEMA)?;
    // A column of its own, no schema step, so the hub before it still opens the store (#8).
    if !has_column(conn, "account_device", "ohttp_at")? {
        conn.execute_batch("ALTER TABLE account_device ADD COLUMN ohttp_at INTEGER")?;
    }
    if !has_column(conn, "name_reserved", "kind")? {
        conn.execute_batch(super::RESERVED_KIND)?;
    }
    // Attestation challenges (db/challenge.rs): a table of their own, no schema step.
    conn.execute_batch(super::challenge::TABLE)?;
    // The vault's (db/vault.rs): tables of their own, no schema step.
    conn.execute_batch(super::vault::TABLES)?;
    // Links (db/link.rs), likewise.
    conn.execute_batch(super::link::TABLE)?;
    // The operator's checks (db/ops.rs), likewise.
    conn.execute_batch(super::ops::TABLE)?;
    // The admin page's rows (db/admin_rows.rs), likewise.
    conn.execute_batch(super::admin_rows::TABLE)?;
    // Short names per attested device and day (db/short_names.rs), likewise.
    conn.execute_batch(super::short_names::TABLE)?;
    conn.execute_batch(super::short_names::BANNED)?;
    conn.execute_batch(super::short_names::REFUSED)?;
    super::migrations::refused_ip::drop(conn);
    // The storage's pages (db/storage_pages.rs), likewise.
    conn.execute_batch(super::storage_pages::TABLE)?;
    // Dormant devices (db/dormant.rs), likewise.
    conn.execute_batch(super::dormant::TABLES)?;
    skeletons_of_today(conn)
}

/// The schema this hub writes; another is refused, never half migrated (older ones are brought up by
/// `migrations::before_the_mesh`).
const SCHEMA_VERSION: i64 = 12;

pub(super) const SCHEMA: &str = "
-- `app`: the app the account belongs to ([apps.NAME] in oy.toml, schema 12): its names, groups and limits are that
-- app's.
CREATE TABLE IF NOT EXISTS account (
    id BLOB PRIMARY KEY,
    account_key BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    bot INTEGER NOT NULL DEFAULT 0,
    app TEXT NOT NULL DEFAULT 'yo'
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_by_app ON account(app);
-- Every account key a user ever had: a key belongs to one user forever.
CREATE TABLE IF NOT EXISTS account_key (
    key BLOB PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES account(id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_key_by_user ON account_key(user_id);
-- How people find a user: a username by its skeleton (spec 2.2); kind 1, a phone number as its HMAC, is no longer
-- made. `spelling`: a username as its owner writes it (\"YoGPT\"); NULL for names from before spellings were kept,
-- shown as their skeleton (`migrate` adds the column to such a database).
CREATE TABLE IF NOT EXISTS account_name (
    app TEXT NOT NULL DEFAULT 'yo',
    kind INTEGER NOT NULL,
    value BLOB NOT NULL,
    user_id BLOB NOT NULL REFERENCES account(id),
    spelling TEXT,
    PRIMARY KEY (app, kind, value)
) WITHOUT ROWID;
-- Usernames nobody may claim, by skeleton (spec 2.2): seeded from the operator's list at every start (INSERT OR
-- IGNORE), never deleted by the hub. A user who has such a name keeps it.
CREATE TABLE IF NOT EXISTS name_reserved (
    app TEXT NOT NULL DEFAULT 'yo',
    skeleton TEXT NOT NULL,
    spelling TEXT NOT NULL,
    note TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (app, skeleton)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_name_by_user ON account_name(user_id, kind);
CREATE TABLE IF NOT EXISTS account_device (
    id BLOB PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES account(id),
    device_key BLOB NOT NULL UNIQUE,
    auth_key BLOB NOT NULL,
    push_platform INTEGER NOT NULL,
    push_token BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    app TEXT,
    registration_id INTEGER NOT NULL DEFAULT 0,
    number INTEGER NOT NULL DEFAULT 1,
    -- The highest one-time prekey id it uploaded: one not above it is one it uploaded before (a repeat), never taken
    -- again, so a key handed out once is not handed out again.
    prekey_max INTEGER NOT NULL DEFAULT 0,
    -- The version its app named with it (`Yo-App`, spec 4.1: 1.0.0-RC36), if any.
    version TEXT,
    -- When it last made a request inside OHTTP (spec 4.1), to the hour and written once a day; none before it did.
    ohttp_at INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_device_by_user ON account_device(user_id);
-- Devices that were replaced: their own requests answer 410.
CREATE TABLE IF NOT EXISTS account_device_gone (
    id BLOB PRIMARY KEY,
    gone_at INTEGER NOT NULL
) WITHOUT ROWID;
-- When a device was removed, by its key, for its contacts (`LOOKUP_REMOVED`, spec 3.2): what the hub took from it
-- before is still theirs to read. Written as it goes (the trigger: whichever node and way), or with the roster that
-- leaves it out (`put_vault`): the first time counts. Kept 30 days, and with its account.
CREATE TABLE IF NOT EXISTS account_device_removed (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    device_key BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, device_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_device_removed_by_time ON account_device_removed(at);
-- A device number that went, and when: not given to a new device for a while.
CREATE TABLE IF NOT EXISTS account_slot_gone (
    user_id BLOB NOT NULL,
    number INTEGER NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, number)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS device_removed AFTER DELETE ON account_device
WHEN EXISTS (SELECT 1 FROM account WHERE id=OLD.user_id) AND EXISTS (SELECT 1 FROM account_device_gone WHERE id=OLD.id)
BEGIN
    INSERT OR IGNORE INTO account_device_removed(user_id, device_key, at)
        SELECT OLD.user_id, OLD.device_key, gone_at FROM account_device_gone WHERE id=OLD.id;
    DELETE FROM account_device_removed
        WHERE at < (SELECT gone_at FROM account_device_gone WHERE id=OLD.id) - 2592000000;
    INSERT OR REPLACE INTO account_slot_gone(user_id, number, at)
        SELECT OLD.user_id, OLD.number, gone_at FROM account_device_gone WHERE id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS account_numbers_gone AFTER DELETE ON account
BEGIN DELETE FROM account_slot_gone WHERE user_id=OLD.id; END;
-- Each device's prekeys (spec 3.1), as it uploaded them: kind 0 its signed prekey, 1 its last resort Kyber prekey
-- (one of each), 2 one-time EC prekeys, 3 one-time Kyber prekeys (each handed out once).
CREATE TABLE IF NOT EXISTS account_prekey (
    device_id BLOB NOT NULL,
    kind INTEGER NOT NULL,
    id INTEGER NOT NULL,
    key BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (device_id, kind, id)
) WITHOUT ROWID;
-- AUTOINCREMENT: an id is never handed out twice, so an ack can never delete an envelope it did not see.
CREATE TABLE IF NOT EXISTS message (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id BLOB NOT NULL,
    envelope BLOB NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS message_by_device ON message(device_id, id);
CREATE INDEX IF NOT EXISTS message_by_age ON message(received_at);
-- Each user's backup record (spec 2.4), as the client sent it: found by the user id or by its locator, handed out to a
-- request signed by one of its doors' auth keys (the passkey's NULL without one).
CREATE TABLE IF NOT EXISTS account_backup (
    user_id BLOB PRIMARY KEY REFERENCES account(id),
    locator BLOB UNIQUE,
    record BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    auth_passkey BLOB,
    auth_code BLOB
) WITHOUT ROWID;
-- Users reported (spec 4.2), for the operator to review: the reporting install id (`with_installs`; never an
-- account), the reported user, why (1 spam, 2 abuse, 3 other), when. One row per pair, the latest report. No
-- content: the hub has none. Gone with the reported account.
CREATE TABLE IF NOT EXISTS support_report (
    reporter BLOB NOT NULL,
    reported_id BLOB NOT NULL,
    reason INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (reporter, reported_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS support_report_by_reported ON support_report(reported_id);
-- Signed requests (4.10) each sender sent, per hour: a count, nothing of to whom; kept 25 hours, for the operator's
-- Users page (strangers' floods). Sealed deliveries are never counted by sender (6.6).
CREATE TABLE IF NOT EXISTS stat_answer (
    hour INTEGER NOT NULL,
    kind TEXT NOT NULL,
    hist TEXT NOT NULL,
    PRIMARY KEY (hour, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stat_request (
    user_id BLOB NOT NULL,
    hour INTEGER NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (user_id, hour)
) WITHOUT ROWID;
-- The hub's hourly summaries, counts only, nothing of who (spec 1/6.6).
-- One row per metric, key and hour (hours since the epoch), kept for good, never pruned or folded.
CREATE TABLE IF NOT EXISTS stat (
    metric TEXT NOT NULL,
    key TEXT NOT NULL DEFAULT '',
    hour INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (metric, key, hour)
) WITHOUT ROWID;
-- Events per minute (minutes since the epoch), a count of each kind and nothing else: no user, device, envelope,
-- blob or group (6.6). `yo-in` a Yo accepted into an inbox, `yo-out` one a device fetched and acknowledged,
-- `media-in` a blob uploaded (`media-in-bytes` its bytes), `media-out` a blob fetched, `group-create` a group made;
-- `yo-in-bot`, `latency-*`, `push-ok`/`push-fail`, `push-folded`/`push-paced`, `http`/`http-4xx`/`http-429`/`http-5xx`, `account-gone` (spec 4.1).
-- The last 2 hours per minute for the live strip; the hours go to stat.
CREATE TABLE IF NOT EXISTS stat_minute (
    kind TEXT NOT NULL,
    minute INTEGER NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (kind, minute)
) WITHOUT ROWID;
-- Each user's access key as a check, never the key (spec 3.3): a delivery that shows it is a contact's; else it
-- is a request, signed by its sender (`requests_open` is kept, unused: the switch is the device's). Gone with the
-- account. (The table keeps its
-- name from the contact keys before Signal's access keys: a check of the old kind matches no delivery, and every
-- client tells its new one.)
CREATE TABLE IF NOT EXISTS account_contact_key (
    user_id BLOB PRIMARY KEY REFERENCES account(id),
    current BLOB NOT NULL,
    requests_open INTEGER NOT NULL DEFAULT 1
) WITHOUT ROWID;
-- The checks of the access keys a user had before (spec 3.3), since when (ms): only a friend's new key is taken so.
CREATE TABLE IF NOT EXISTS account_retired_key (
    user_id BLOB NOT NULL REFERENCES account(id),
    n INTEGER NOT NULL,
    key BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, n)
) WITHOUT ROWID;
-- The devices that said with their last fetch that they know what comes with a key of before (`HEADER_TAKES`).
CREATE TABLE IF NOT EXISTS device_takes_earlier (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE
) WITHOUT ROWID;
-- Each user's storage (spec 4.3), sealed by its devices under a key the hub never has; `version` counts its writes,
-- so one writer never overwrites another's unseen. Gone with the account.
CREATE TABLE IF NOT EXISTS account_storage (
    user_id BLOB PRIMARY KEY,
    version INTEGER NOT NULL,
    data BLOB NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;
-- Photos and videos (spec 4.3): the file is on disk, by its id; here what the hub needs to hand it out and delete it.
-- `user_id` is the uploader (for its quota), never a recipient. Gone after the last fetch, or after its time.
-- `gets_left`: persisted abuse budget for GETs (three per original fetch).
-- `fetching`: reserved by older hub versions; recovered once at startup.
-- `ready`: 0 until the file is in place; such a blob is not handed out, and one left
-- so (a crash in between) is removed at the next start, or within the hour.
CREATE TABLE IF NOT EXISTS message_blob (
    id BLOB PRIMARY KEY,
    user_id BLOB NOT NULL,
    size INTEGER NOT NULL,
    fetches_left INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    fetching INTEGER NOT NULL DEFAULT 0,
    gets_left INTEGER NOT NULL DEFAULT 192,
    ready INTEGER NOT NULL DEFAULT 1
) WITHOUT ROWID;
-- Fetches acknowledged with a tag (`Yo-Blob-Ack`): the same one again counts once. Gone with the blob.
CREATE TABLE IF NOT EXISTS message_blob_ack (
    blob_id BLOB NOT NULL,
    tag BLOB NOT NULL,
    PRIMARY KEY (blob_id, tag)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS message_blob_gone AFTER DELETE ON message_blob BEGIN
    DELETE FROM message_blob_ack WHERE blob_id = OLD.id;
END;
CREATE INDEX IF NOT EXISTS message_blob_by_user ON message_blob(user_id);
CREATE INDEX IF NOT EXISTS message_blob_by_age ON message_blob(created_at);
-- Each user's profile key commitment (zkgroup's `ProfileKeyCommitment`, spec 3.4), told with its access key: what
-- profile key credentials are issued against. Gone with the account.
CREATE TABLE IF NOT EXISTS account_profile (
    user_id BLOB PRIMARY KEY,
    commitment BLOB NOT NULL
) WITHOUT ROWID;
-- Groups (spec 3.4, Signal's Groups v2): by their identifier, the `GroupPublicParams`, the revision and the state
-- (`GroupState`), whose members and title are encrypted under the group's key. The last member out ends the row.
CREATE TABLE IF NOT EXISTS grp (
    id BLOB PRIMARY KEY,
    params BLOB NOT NULL,
    revision INTEGER NOT NULL,
    state BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    -- When it was made (ms); NULL for groups made before hubs kept it.
    created_at INTEGER,
    -- The app of the account that made it (schema 12): only that app's requests reach it.
    app TEXT NOT NULL DEFAULT 'yo'
) WITHOUT ROWID;
-- Groups ended (their last member left), by identifier: never made again (whoever has an old key cannot bring one
-- back under its members' eyes). Kept for good, 32 bytes and a time each.
CREATE TABLE IF NOT EXISTS grp_gone (
    id BLOB PRIMARY KEY,
    at INTEGER NOT NULL
) WITHOUT ROWID;
-- How many blobs, and bytes, each user uploaded on a day (days since the epoch, UTC); kept two days.
CREATE TABLE IF NOT EXISTS message_blob_quota (
    user_id BLOB NOT NULL,
    day INTEGER NOT NULL,
    count INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    PRIMARY KEY (user_id, day)
) WITHOUT ROWID;
-- Device attestation (spec 4.2), the last verdict per user.
CREATE TABLE IF NOT EXISTS account_attestation (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK(state IN ('attested','failed')),
    platform TEXT NOT NULL CHECK(platform IN ('ios','android')),
    reason TEXT, level TEXT, at_ms INTEGER NOT NULL
) WITHOUT ROWID;
-- Help threads by install id (spec 4): `from_team` 1 the team's answers.
CREATE TABLE IF NOT EXISTS support (
    id INTEGER PRIMARY KEY AUTOINCREMENT, install BLOB NOT NULL,
    from_team INTEGER NOT NULL CHECK(from_team IN (0,1)), text TEXT NOT NULL,
    created_at INTEGER NOT NULL, read_at INTEGER, app_version TEXT NOT NULL DEFAULT '', done_at INTEGER,
    app TEXT NOT NULL DEFAULT 'yo');
CREATE INDEX IF NOT EXISTS support_by_install ON support(install, created_at, id);
-- Crash and error groups (spec 4), one per problem; its builds, the uuids it was sent under and the installs per day.
CREATE TABLE IF NOT EXISTS diag (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('crash','error')),
    signature TEXT NOT NULL UNIQUE, count INTEGER NOT NULL DEFAULT 1,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    app TEXT NOT NULL, os TEXT NOT NULL, model TEXT NOT NULL,
    payload TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0,
    done_builds TEXT, done_at INTEGER
);
CREATE INDEX IF NOT EXISTS diag_recent ON diag(last_seen DESC);
CREATE TABLE IF NOT EXISTS diag_build (
    diagnostic_id INTEGER NOT NULL REFERENCES diag(id) ON DELETE CASCADE, app TEXT NOT NULL,
    count INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY(diagnostic_id, app)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS diag_seen (uuid TEXT PRIMARY KEY,
    diagnostic_id INTEGER NOT NULL REFERENCES diag(id) ON DELETE CASCADE) WITHOUT ROWID;
-- Which install sent a group on which day (`at` its last report that day, to the hour); kept 90 days.
CREATE TABLE IF NOT EXISTS diag_install (
    diagnostic_id INTEGER NOT NULL REFERENCES diag(id) ON DELETE CASCADE, install BLOB NOT NULL,
    day INTEGER NOT NULL, at INTEGER, PRIMARY KEY(diagnostic_id, install, day)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS diag_install_by_day ON diag_install(day);
CREATE TRIGGER IF NOT EXISTS diag_stat_deleted AFTER DELETE ON diag BEGIN
    DELETE FROM stat WHERE metric = 'diag' AND key = CAST(OLD.id AS TEXT);
END;
";

fn check_version(conn: &Connection) -> rusqlite::Result<()> {
    let version = user_version(conn)?;
    let tables: i64 =
        conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table'", [], |row| row.get(0))?;
    match version {
        SCHEMA_VERSION | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 => Ok(()),
        // An empty database needs none of the legacy tables.
        0 if tables == 0 => conn.pragma_update(None, "user_version", SCHEMA_VERSION),
        _ => Err(rusqlite::Error::InvalidParameterName(format!(
            "database schema {version}, this hub writes {SCHEMA_VERSION}: start from an empty database"
        ))),
    }
}

pub(super) fn has_table(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1")?.exists([table])
}

pub(super) fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    conn.prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?.exists([table, column])
}

pub(super) fn user_version(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
}
