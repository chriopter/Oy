-- `app`: the app the account belongs to ([apps.NAME] in oy.toml): its names, groups and limits are that app's.
CREATE TABLE IF NOT EXISTS account (
    id BLOB PRIMARY KEY,
    account_key BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    bot INTEGER NOT NULL DEFAULT 0,
    app TEXT NOT NULL DEFAULT 'yo'
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_by_app ON account(app);
CREATE TABLE IF NOT EXISTS account_key (
    key BLOB PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_key_by_user ON account_key(user_id);
CREATE TABLE IF NOT EXISTS account_name (
    app TEXT NOT NULL DEFAULT 'yo',
    kind INTEGER NOT NULL,
    value BLOB NOT NULL,
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    spelling TEXT,
    PRIMARY KEY (app, kind, value)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_name_by_user ON account_name(user_id, kind);
CREATE TABLE IF NOT EXISTS name_reserved (
    app TEXT NOT NULL DEFAULT 'yo',
    skeleton TEXT NOT NULL,
    spelling TEXT NOT NULL,
    note TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (app, skeleton)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_device (
    id BLOB PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    home_node TEXT NOT NULL,
    device_key BLOB NOT NULL UNIQUE,
    auth_key BLOB NOT NULL,
    push_platform INTEGER NOT NULL,
    push_token BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    app TEXT,
    registration_id INTEGER NOT NULL DEFAULT 0,
    number INTEGER NOT NULL DEFAULT 1,
    prekey_max INTEGER NOT NULL DEFAULT 0,
    version TEXT,
    ohttp_at INTEGER,
    UNIQUE(user_id, number)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_device_by_user ON account_device(user_id);
CREATE INDEX IF NOT EXISTS account_device_by_push ON account_device(push_platform,push_token);
CREATE TABLE IF NOT EXISTS account_device_gone (
    id BLOB PRIMARY KEY,
    gone_at INTEGER NOT NULL
) WITHOUT ROWID;
-- What a write owes the stray tables (db/cleanup.rs), written in the write's own batch: kind 'device' (its envelopes)
-- or 'account' (its photos and reports), until a hub has cleared them.
-- A device number that went and when: not given to a new device for a while, so that
-- the removal sent again after a "later" finds it gone instead of retiring the new device.
CREATE TABLE IF NOT EXISTS account_slot_gone (
    user_id BLOB NOT NULL,
    number INTEGER NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, number)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_cleanup (
    kind TEXT NOT NULL,
    id BLOB NOT NULL,
    since INTEGER NOT NULL,
    PRIMARY KEY (kind, id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_prekey (
    device_id BLOB NOT NULL REFERENCES account_device(id) ON DELETE CASCADE,
    kind INTEGER NOT NULL,
    id INTEGER NOT NULL,
    key BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (device_id, kind, id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_backup (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    locator BLOB UNIQUE,
    record BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    auth_passkey BLOB,
    auth_code BLOB
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_storage (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    data BLOB NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;
-- The storage's pages (db/storage_pages.rs, spec 4.3): friends and profile keys past what the record holds, sealed by
-- the devices; `change` the account's number of the write, so a device reads only what changed since.
CREATE TABLE IF NOT EXISTS account_storage_page (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    page INTEGER NOT NULL,
    version INTEGER NOT NULL,
    change INTEGER NOT NULL,
    data BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, page)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_storage_page_by_change ON account_storage_page(user_id, change);
CREATE TABLE IF NOT EXISTS grp (
    id BLOB PRIMARY KEY,
    params BLOB NOT NULL,
    revision INTEGER NOT NULL,
    state BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    created_at INTEGER,
    app TEXT NOT NULL DEFAULT 'yo'
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS grp_gone (
    id BLOB PRIMARY KEY,
    at INTEGER NOT NULL
) WITHOUT ROWID;
-- A group's last change: its revision and the digest of the request that made it, written with it. The same request
-- sent again (a "later" whose change was committed after all) is answered as done, not 409 (groups.rs).
CREATE TABLE IF NOT EXISTS grp_change (
    id BLOB PRIMARY KEY,
    revision INTEGER NOT NULL,
    digest BLOB NOT NULL
) WITHOUT ROWID;
-- New accounts per address and UTC day, mesh-wide (`Db::accounts_from`): never the address, only a bucket of it
-- (16 bits of a hash with the day and app: each bucket stands for some 65 000 IPv4 addresses, other ones each day).
-- One write per registration; the days before yesterday deleted with it, or by the hourly prune.
CREATE TABLE IF NOT EXISTS account_ip_day (
    app TEXT NOT NULL,
    day INTEGER NOT NULL,
    bucket INTEGER NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (app, day, bucket)
) WITHOUT ROWID;
-- Short names per attested device (or refused challenge) and UTC day (db/short_names.rs, spec 2.2): a hash salted with
-- the app and the day, never the key id; today's and yesterday's only.
CREATE TABLE IF NOT EXISTS name_short_day (
    app TEXT NOT NULL,
    day INTEGER NOT NULL,
    key BLOB NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (app, day, key)
) WITHOUT ROWID;
-- Push tokens the operator banned (db/short_names.rs): their SHA-256 only; a registration carrying one is refused.
CREATE TABLE IF NOT EXISTS push_banned (
    hash BLOB PRIMARY KEY,
    created_at INTEGER NOT NULL
) WITHOUT ROWID;
-- Each node's apps ([apps.*] of its oy.toml) and their digest, written at its start and at every reload: a node that
-- does not know an app another serves answers its requests "later", and `oy status` shows nodes that differ.
-- The operator's checks (db/ops.rs, `oy report`): each check's last result per node (a node's backup and its off-site
-- copy; the operator's local pull and restore test, as `operator`), and its last success.
CREATE TABLE IF NOT EXISTS ops_report (
    name TEXT NOT NULL,
    node TEXT NOT NULL,
    ok INTEGER NOT NULL,
    reason TEXT NOT NULL,
    at INTEGER NOT NULL,
    last_ok INTEGER,
    PRIMARY KEY (name, node)
) WITHOUT ROWID;
-- The admin page's own rows (db/admin_rows.rs), the same on every node: each node's figures (kind `node`, key
-- NODE/PART, written by that node), the incidents, the marks on them and on feedback, the hourly levels, the app
-- versions over time and the collector's slow figures. Counts, node names, units and reasons only.
CREATE TABLE IF NOT EXISTS ops_row (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    at INTEGER NOT NULL,
    weight INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL,
    PRIMARY KEY (kind, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS node_app (
    node TEXT PRIMARY KEY,
    names TEXT NOT NULL,
    digest TEXT NOT NULL,
    at INTEGER NOT NULL
) WITHOUT ROWID;
-- What a node's release does that the others may count on, each node its own row, written at its start and every hour
-- (`member` the Murmur member id it was written by, `at` when): fetch_all, its fetches ask every other node, so no
-- envelope needs a copy at the device's home (`Db::all_fetch_all`).
CREATE TABLE IF NOT EXISTS node_feature (
    node TEXT PRIMARY KEY,
    member TEXT NOT NULL,
    fetch_all INTEGER NOT NULL,
    at INTEGER NOT NULL
) WITHOUT ROWID;
-- Each node's number (db/inbox.rs `node_tag`): the lowest ten bits of every inbox id it gives, claimed by the node at
-- its start and every hour (`member` the Murmur member id that claimed it, `node` its name, `at` its first claim). A
-- row is never removed: no later node takes a number again, and an inbox id always names the node that gave it.
CREATE TABLE IF NOT EXISTS node_number (
    number INTEGER PRIMARY KEY,
    node TEXT NOT NULL,
    member TEXT NOT NULL,
    at INTEGER NOT NULL
);
-- Each node's relay host (spec 4.1 Relay), its own row: written once the host answered as this node and every hour,
-- removed once it stops answering so (`member` the Murmur member id it was written by, `colo` the data centre where
-- the node is, `at` when).
CREATE TABLE IF NOT EXISTS node_relay (
    node TEXT PRIMARY KEY,
    member TEXT NOT NULL,
    host TEXT NOT NULL,
    colo TEXT NOT NULL,
    at INTEGER NOT NULL
) WITHOUT ROWID;
-- Dormant devices (db/dormant.rs, spec 2.1): each node's release decides them, since when (`member` the Murmur
-- member id it was written by, `at` its last write: at its start and every hour; `since` kept while it stays so).
CREATE TABLE IF NOT EXISTS node_dormant (
    node TEXT PRIMARY KEY,
    member TEXT NOT NULL,
    since INTEGER NOT NULL,
    at INTEGER NOT NULL
) WITHOUT ROWID;
-- A device's first and last fetch (any fetch: the app, its notification extension, a background fetch), written by
-- the node it fetches through, the last one again at most twice a day: whether it is dormant (db/dormant.rs).
CREATE TABLE IF NOT EXISTS device_fetched (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE,
    first_at INTEGER NOT NULL,
    last_at INTEGER NOT NULL
) WITHOUT ROWID;
-- When a device's push service said its app was deleted (APNs 410 Unregistered, FCM UNREGISTERED, UnifiedPush 404
-- or 410): idle at once, removed a week after unless it fetches again (db/dormant.rs); gone with a new token.
CREATE TABLE IF NOT EXISTS device_push_gone (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE,
    at INTEGER NOT NULL
) WITHOUT ROWID;
-- A device that messages do not reach which others of its account may have (its inbox full, dormant, or not fetching
-- while they are kept): from when on, nothing of who sent or what. Told with its next fetch after that, gone once it
-- says it knows; a fetch before that finds all of it still waiting, and the row goes.
CREATE TABLE IF NOT EXISTS device_left_out (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE, at INTEGER NOT NULL
) WITHOUT ROWID;
-- Devices dormant now (the leader's hourly sweep, db/dormant.rs): since when without a break, and when it was found
-- due for removal (it then has some hours more to fetch). The row goes once the device is not dormant.
CREATE TABLE IF NOT EXISTS device_dormant (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE,
    since INTEGER NOT NULL,
    due_at INTEGER
) WITHOUT ROWID;
-- Why a device went, when not by its account's own removal or replacement: 'inactive' (dormant for 90 days,
-- db/dormant.rs). Its 410 says so (the body `inactive`).
CREATE TABLE IF NOT EXISTS device_gone_reason (
    id BLOB PRIMARY KEY,
    reason TEXT NOT NULL,
    at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_attestation (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK(state IN ('attested','failed')),
    platform TEXT NOT NULL CHECK(platform IN ('ios','android')),
    reason TEXT, level TEXT, at_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_profile (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    commitment BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_contact_key (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    current BLOB NOT NULL,
    requests_open INTEGER NOT NULL DEFAULT 1
) WITHOUT ROWID;
-- The checks of the access keys a user had before, never the keys (spec 3.3), `at` when each was replaced (ms): only a
-- friend's new key is taken so. `n` counts up per user; the latest `RETIRED_KEYS` stay, all go with the account.
CREATE TABLE IF NOT EXISTS account_retired_key (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    n INTEGER NOT NULL,
    key BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, n)
) WITHOUT ROWID;
-- The devices that said with their last fetch that they know what comes with a key of before (`HEADER_TAKES`): only
-- these ever get it, whichever node takes it.
CREATE TABLE IF NOT EXISTS device_takes_earlier (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE
) WITHOUT ROWID;
-- The first build of a platform that reads messages to several accounts, as each node's file last said it for an app
-- (`[apps.NAME.group_send]`): written only when that differs, and left when the section goes, for what was made an
-- ordinary envelope of them outlives it (`Db::note_first_builds`). Several nodes: the highest counts.
CREATE TABLE IF NOT EXISTS group_first_build (
    app TEXT NOT NULL,
    platform TEXT NOT NULL,
    node TEXT NOT NULL,
    build INTEGER NOT NULL,
    PRIMARY KEY (app, platform, node)
) WITHOUT ROWID;
-- The members that look for messages to several accounts (`Db::note_first_builds`): each writes its own once it heard that
-- they are configured anywhere, and is not asked before; none is taken until every member's is here. Empty in a mesh that
-- never had them, whose fetches do not look.
CREATE TABLE IF NOT EXISTS group_look (
    node TEXT PRIMARY KEY,
    member TEXT NOT NULL
) WITHOUT ROWID;
-- A build each device's app is known not to be below, by its last fetch: written once it reads messages to several
-- accounts (`[apps.NAME.group_send]`), then only when a fetch names an older one, or one that reads them again
-- (`Db::note_build`; not `device_seen`, which keeps the newer of a day). No row: not known. What `oy group-send-back`
-- may make an ordinary envelope goes by it.
CREATE TABLE IF NOT EXISTS device_build (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE,
    build INTEGER NOT NULL
) WITHOUT ROWID;
-- Help threads: synced, so an install and the operator see the whole thread through whichever node they reach.
CREATE TABLE IF NOT EXISTS support (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    install BLOB NOT NULL,
    from_team INTEGER NOT NULL CHECK(from_team IN (0,1)),
    text TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    read_at INTEGER,
    app_version TEXT NOT NULL DEFAULT '',
    done_at INTEGER,
    -- The app whose help thread it is ([apps.NAME]): an install id is an app's, threads never mix.
    app TEXT NOT NULL DEFAULT 'yo'
);
CREATE INDEX IF NOT EXISTS support_by_install ON support(install, created_at, id);
-- Attestation challenges (spec 4.2, db/challenge.rs), issued by one synced write so every node finds them: unsigned
-- (`device` NULL) before a registration, which consumes it with its account; signed, one per device, consumed by
-- POST /attest. Gone once used; the leader clears the expired. A table of its own, created by the first hub that
-- knows it through the leader; a hub from before neither reads nor writes it (its challenges stay in its memory).
CREATE TABLE IF NOT EXISTS attest_challenge (
    challenge BLOB PRIMARY KEY,
    app TEXT NOT NULL,
    device BLOB,
    expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS attest_challenge_by_device ON attest_challenge(device);
CREATE INDEX IF NOT EXISTS attest_challenge_by_expiry ON attest_challenge(expires);
-- The account's vault (spec 2.6, db/vault.rs), for apps with `vault` on: the sealed vault, its mailboxes, the signed
-- roster and the bound identity; mailbox keys waiting for a vault holder; admit tokens and hub passwords (hashes).
-- Tables of their own, created by the first hub that knows them through the leader; a hub from before never reads
-- them, and none is written while no app has the vault on.
CREATE TABLE IF NOT EXISTS account_vault (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    serial INTEGER NOT NULL,
    data BLOB NOT NULL,
    roster BLOB NOT NULL,
    identity BLOB NOT NULL,
    identity_key BLOB NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;
-- The last roster an account signed with a device in it that a later one leaves out, and when that one came
-- (`LOOKUP_LATE`, spec 3.2): written with the later one (`put_vault`), the first time counts. A hub from before writes
-- none: what the device sent is dropped then by who never saw it listed. 30 days, 16 an account, gone with it.
CREATE TABLE IF NOT EXISTS account_device_proof (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    device_key BLOB NOT NULL,
    roster BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, device_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_mailbox (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    app TEXT NOT NULL,
    kind INTEGER NOT NULL,
    id BLOB NOT NULL,
    public_key BLOB NOT NULL,
    sealed_key BLOB NOT NULL,
    verifier BLOB NOT NULL,
    PRIMARY KEY (user_id, kind, id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS account_mailbox_by_id ON account_mailbox(app, id);
CREATE TABLE IF NOT EXISTS account_mailbox_pending (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    device_key BLOB NOT NULL,
    public_key BLOB NOT NULL,
    PRIMARY KEY (user_id, device_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_admit (
    hash BLOB PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_password (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE,
    hash BLOB NOT NULL
) WITHOUT ROWID;
-- The mesh's statistics (db/mesh_stat.rs): each node's counters per hour, as its own local stat holds them (the
-- node's total for the hour, rewritten while the hour runs, then left as it is); by the UTC day after 30 days; the
-- live strip's minutes for two hours. Written by the node itself, at most once a minute, one batch; summed over the
-- nodes by whoever reads (the operator's page).
CREATE TABLE IF NOT EXISTS stat_mesh (
    node TEXT NOT NULL,
    hour INTEGER NOT NULL,
    metric TEXT NOT NULL,
    key TEXT NOT NULL DEFAULT '',
    value INTEGER NOT NULL,
    PRIMARY KEY (node, hour, metric, key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS stat_mesh_by_metric ON stat_mesh(metric, hour);
CREATE TABLE IF NOT EXISTS stat_mesh_day (
    node TEXT NOT NULL,
    day INTEGER NOT NULL,
    metric TEXT NOT NULL,
    key TEXT NOT NULL DEFAULT '',
    value INTEGER NOT NULL,
    PRIMARY KEY (node, day, metric, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stat_mesh_minute (
    node TEXT NOT NULL,
    minute INTEGER NOT NULL,
    kind TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (node, minute, kind)
) WITHOUT ROWID;
-- The apps' crash and error reports of the whole mesh, grouped by their signature (a problem: db.rs
-- diagnostic_signature), as each hub's local diag groups them: every node adds the reports it took (its queue,
-- local.diag_pending) at most once a minute; a report's uuid counts it once wherever it arrived. Marked done (and
-- open again by a newer build) here, for every node alike.
CREATE TABLE IF NOT EXISTS mesh_diag (
    signature TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('crash','error')),
    count INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    app TEXT NOT NULL,
    os TEXT NOT NULL,
    model TEXT NOT NULL,
    payload TEXT NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    done_builds TEXT,
    done_at INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS mesh_diag_recent ON mesh_diag(last_seen DESC);
CREATE TABLE IF NOT EXISTS mesh_diag_build (
    signature TEXT NOT NULL,
    app TEXT NOT NULL,
    count INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (signature, app)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mesh_diag_install (
    signature TEXT NOT NULL,
    install BLOB NOT NULL,
    day INTEGER NOT NULL,
    at INTEGER,
    PRIMARY KEY (signature, install, day)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS mesh_diag_install_by_day ON mesh_diag_install(day);
CREATE TABLE IF NOT EXISTS mesh_diag_seen (
    uuid TEXT PRIMARY KEY,
    signature TEXT NOT NULL
) WITHOUT ROWID;
-- Each device's last app build (and its version), the UTC day it was last seen and the last day it came inside OHTTP,
-- for every node alike (db/mesh_stat.rs): a node's own per-request activity stays local (local.device_activity);
-- once a minute each node writes a device's row here only when its day is newer than this one's, or its build newer on
-- the same day: at most one write per device per day, plus its updates. Coarse days, never times.
-- Each node's answer times per hour and kind of request (answer_time.rs, db/mesh_stat.rs): its histogram as text,
-- written once the hour is over, by the day after 30 days. Readers merge over nodes and hours.
CREATE TABLE IF NOT EXISTS stat_hist (
    node TEXT NOT NULL,
    hour INTEGER NOT NULL,
    kind TEXT NOT NULL,
    hist TEXT NOT NULL,
    PRIMARY KEY (node, hour, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stat_hist_day (
    node TEXT NOT NULL,
    day INTEGER NOT NULL,
    kind TEXT NOT NULL,
    hist TEXT NOT NULL,
    PRIMARY KEY (node, day, kind)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_seen (
    id BLOB PRIMARY KEY,
    app TEXT,
    version TEXT,
    seen_day INTEGER NOT NULL,
    ohttp_day INTEGER
) WITHOUT ROWID;
-- No longer written (the backfill of every node's diag of before is done). Kept while a node of v0.3.0 may run,
-- which still reads it; drop in the release after.
CREATE TABLE IF NOT EXISTS mesh_diag_backfill (
    node TEXT NOT NULL,
    signature TEXT NOT NULL,
    PRIMARY KEY (node, signature)
) WITHOUT ROWID;
-- Links between a new device and an old one (spec 2.5, db/link.rs): `id` a hash of the link id, `bundle` sealed under a
-- key made from the id; `key` a v2 link's ML-KEM-1024 public key (NULL for v1). Gone once taken; the leader clears the
-- expired. Created as attest_challenge is.
CREATE TABLE IF NOT EXISTS device_link (
    id BLOB PRIMARY KEY,
    app TEXT NOT NULL,
    expires INTEGER NOT NULL,
    bundle BLOB,
    key BLOB
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS device_link_by_expiry ON device_link(expires);
CREATE TRIGGER IF NOT EXISTS reserved_username BEFORE INSERT ON account_name
WHEN NEW.kind=2 AND EXISTS (SELECT 1 FROM name_reserved WHERE app=NEW.app AND skeleton=CAST(NEW.value AS TEXT))
BEGIN SELECT RAISE(ABORT,'reserved username'); END;
CREATE TRIGGER IF NOT EXISTS retired_device BEFORE INSERT ON account_device
WHEN EXISTS (SELECT 1 FROM account_device_gone WHERE id=NEW.id)
BEGIN SELECT RAISE(ABORT,'retired device'); END;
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
CREATE TRIGGER IF NOT EXISTS device_removed AFTER DELETE ON account_device
WHEN EXISTS (SELECT 1 FROM account WHERE id=OLD.user_id) AND EXISTS (SELECT 1 FROM account_device_gone WHERE id=OLD.id)
BEGIN
    INSERT OR IGNORE INTO account_device_removed(user_id, device_key, at)
        SELECT OLD.user_id, OLD.device_key, gone_at FROM account_device_gone WHERE id=OLD.id;
    DELETE FROM account_device_removed
        WHERE at < (SELECT gone_at FROM account_device_gone WHERE id=OLD.id) - 2592000000;
END;
-- 16 devices an account (`MAX_DEVICES`), said as every version reads it: one of before only looks for a free number up to
-- 16, and there may be one while a device has a number above.
CREATE TRIGGER IF NOT EXISTS device_limit BEFORE INSERT ON account_device
WHEN (SELECT count(*) FROM account_device WHERE user_id=NEW.user_id)>=16
BEGIN SELECT RAISE(ABORT,'account_device.number'); END;
CREATE TRIGGER IF NOT EXISTS account_numbers_gone AFTER DELETE ON account
BEGIN DELETE FROM account_slot_gone WHERE user_id=OLD.id; END;

-- Services on the mesh (spec 4.5). `service`: what runs (names and arguments, never a program); `service_instance`:
-- each node's instance (its device, a link code it offers, when it was last seen running); `service_claim`: which
-- instance handles a trigger (round and lease fence a takeover, done ends it); `service_state`: what a service
-- remembers (a removed key keeps its row and version, value NULL, for a day: `gone_at` and its triggers, by db.rs);
-- `service_state_floor`: the highest version of a service's removed rows that went, an absent key's version;
-- `service_timer`: its timers (generation: each setting a new occurrence); `service_secret`: its secrets, plain, handed
-- to its instances as environment variables; `service_guard`: never holds a row, a check that fails a whole write.
CREATE TABLE IF NOT EXISTS service (
    name TEXT PRIMARY KEY,
    app TEXT NOT NULL,
    args TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    changed_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS service_instance (
    service TEXT NOT NULL,
    node TEXT NOT NULL,
    device INTEGER,
    link TEXT,
    link_until INTEGER,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (service, node)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS service_claim (
    service TEXT NOT NULL,
    id TEXT NOT NULL,
    node TEXT NOT NULL,
    round INTEGER NOT NULL,
    lease INTEGER NOT NULL,
    until INTEGER NOT NULL,
    done INTEGER NOT NULL,
    PRIMARY KEY (service, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS service_claim_until ON service_claim(until);
-- A web call the node it came to could not hand to an instance of its own (none runs there): handed to the mesh, taken
-- by a node whose instance runs (its claim, as any web call's: one takes it), its answer written back; gone once the
-- node it came to has answered (seconds). The request as the instance gets it (method, path, query, headers, body).
CREATE TABLE IF NOT EXISTS service_hook (
    id TEXT PRIMARY KEY,
    service TEXT NOT NULL,
    origin TEXT NOT NULL,
    request TEXT NOT NULL,
    until INTEGER NOT NULL,
    answer TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS service_state (
    service TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT,
    version INTEGER NOT NULL,
    PRIMARY KEY (service, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS service_state_floor (
    service TEXT PRIMARY KEY,
    version INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS service_timer (
    service TEXT NOT NULL,
    id TEXT NOT NULL,
    due INTEGER NOT NULL,
    node TEXT NOT NULL,
    generation INTEGER NOT NULL,
    data TEXT,
    PRIMARY KEY (service, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS service_timer_due ON service_timer(service, due);
CREATE TABLE IF NOT EXISTS service_secret (
    service TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (service, name)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS service_guard (ok INTEGER NOT NULL CHECK (ok = 1));
