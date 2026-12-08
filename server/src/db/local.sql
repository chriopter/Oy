CREATE TABLE IF NOT EXISTS local.message_clock (id INTEGER PRIMARY KEY, tick INTEGER NOT NULL);
INSERT OR IGNORE INTO local.message_clock VALUES(1,0);
CREATE TABLE IF NOT EXISTS local.message_blob_quota (
    user_id BLOB NOT NULL,
    day INTEGER NOT NULL,
    count INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    PRIMARY KEY (user_id, day)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local.stat_request (
    user_id BLOB NOT NULL,
    hour INTEGER NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (user_id, hour)
) WITHOUT ROWID;
-- This node's answer times per hour and kind of request (answer_time.rs): a histogram as text, merged every minute.
CREATE TABLE IF NOT EXISTS local.stat_answer (
    hour INTEGER NOT NULL,
    kind TEXT NOT NULL,
    hist TEXT NOT NULL,
    PRIMARY KEY (hour, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local.stat (
    metric TEXT NOT NULL,
    key TEXT NOT NULL DEFAULT '',
    hour INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (metric, key, hour)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local.stat_minute (
    kind TEXT NOT NULL,
    minute INTEGER NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (kind, minute)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local.diag (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('crash','error')),
    signature TEXT NOT NULL UNIQUE,
    count INTEGER NOT NULL DEFAULT 1,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    app TEXT NOT NULL,
    os TEXT NOT NULL,
    model TEXT NOT NULL,
    payload TEXT NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    done_builds TEXT,
    done_at INTEGER
);
CREATE INDEX IF NOT EXISTS local.diag_recent ON diag(last_seen DESC);
CREATE TABLE IF NOT EXISTS local.diag_build (
    diagnostic_id INTEGER NOT NULL REFERENCES diag(id) ON DELETE CASCADE,
    app TEXT NOT NULL,
    count INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (diagnostic_id, app)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local.diag_seen (
    uuid TEXT PRIMARY KEY,
    diagnostic_id INTEGER NOT NULL REFERENCES diag(id) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local.diag_install (
    diagnostic_id INTEGER NOT NULL REFERENCES diag(id) ON DELETE CASCADE,
    install BLOB NOT NULL,
    day INTEGER NOT NULL,
    at INTEGER,
    PRIMARY KEY (diagnostic_id, install, day)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS local.diag_install_by_day ON diag_install(day);
CREATE TRIGGER IF NOT EXISTS local.diag_stat_deleted AFTER DELETE ON diag BEGIN
    DELETE FROM stat WHERE metric = 'diag' AND key = CAST(OLD.id AS TEXT);
END;

CREATE TABLE IF NOT EXISTS local.device_activity(id BLOB PRIMARY KEY,last_seen_at INTEGER,app TEXT,version TEXT,ohttp_at INTEGER) WITHOUT ROWID;
-- A photo whose delete this hub left for later (db/cleanup.rs, blobs::delete_blob).
CREATE TABLE IF NOT EXISTS local.blob_cleanup(id BLOB PRIMARY KEY,since INTEGER NOT NULL) WITHOUT ROWID;
-- Crash and error reports this hub took, waiting for the next flush into the mesh's groups (db/mesh_stat.rs).
CREATE TABLE IF NOT EXISTS local.diag_pending(seq INTEGER PRIMARY KEY,kind TEXT NOT NULL,signature TEXT NOT NULL,
    count INTEGER NOT NULL,at INTEGER NOT NULL,app TEXT NOT NULL,os TEXT NOT NULL,model TEXT NOT NULL,payload TEXT NOT NULL,
    uuid TEXT,install BLOB,expected INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS stray.message_deleted_device ON __murm_deleted_message(to_node,device);
CREATE INDEX IF NOT EXISTS stray.message_deleted_by_device ON __murm_deleted_message(device);
CREATE INDEX IF NOT EXISTS stray.report_deleted_target ON __murm_deleted_support_report(reported_id);
-- Registrations refused by a limit at this node (db/short_names.rs): the client's address, app and reason, for the
-- operator; deleted after 7 days.
CREATE TABLE IF NOT EXISTS local.registration_refused (
    at INTEGER NOT NULL,
    ip TEXT NOT NULL,
    app TEXT NOT NULL,
    node TEXT NOT NULL,
    reason TEXT NOT NULL
);
