//! Dormant devices (Oy spec 2.1): a device left behind beside one in use gets no copies, and in the end it goes.
//! Someone who does not open Yo for a long time loses nothing: only a device **beside another one in use** is ever
//! dormant.
//!
//! A device is **idle** once the mesh has known of no fetch for 9 days (`IDLE_HOURS`: the 7 promised, and 2 it may
//! not have heard of; any fetch: the app, its notification extension on a push, a background fetch, the watch), or
//! once it is `NEVER_HOURS` (48 h) old without push and without a fetch (a registration left behind: a sign-up
//! tried again, a link given up). An idle device is **dormant** only while its account has another device that is
//! not idle; an account whose devices are all idle has none dormant (the one with the latest fetch is its last, and
//! its devices all keep their copies, 30 days and the cap), so senders always have devices to write to. Dormant, a
//! device is left out of its account's devices as senders see them (`roster`, a lookup's bundles): senders encrypt
//! nothing for it, the hub stores nothing for it, a photo's fetches do not count it, and no push goes to it (a push
//! announces a stored copy; one without would wake an app to nothing). A sender that still writes it a copy (an app
//! that read the devices before) is not refused: that copy is dropped. Its first fetch wakes it: it is in the
//! devices again and gets new copies; what came while it slept is not there for it (its account's other devices
//! have it, and the account's state is in its storage).
//! A device whose push service says its app was deleted (APNs 410 Unregistered, FCM UNREGISTERED, UnifiedPush 404
//! or 410: `device_push_gone`) is idle at once, and removed `PUSH_GONE_REMOVED_HOURS` (7 days) after, unless it
//! fetches again (it wakes as any, and sets a new token).
//! `REMOVED_HOURS` (90 days) dormant without a break that the leader's hourly sweep saw (`device_dormant`), and its
//! account still with a device in use then, it is removed as a device its
//! account removed (`account_device_gone`, its keys, prekeys and envelopes); it then hears 410 with the body
//! `inactive`. A bot's devices (`is_bot`: the operator's services) are never dormant.
//!
//! Mesh-wide by the synced tables alone, so every node decides the same: `device_fetched` (a device's first and last
//! fetch, written by the node it fetches through, at most every `NOTE_EVERY_HOURS`; a fetch is answered before the
//! mesh has it only if the mesh knows one of the last `KNOWN_HOURS`, `waking`) and `node_dormant` (each node's
//! release does this, since when). While a member does not say so (a release before, in a rolling update), nobody is
//! dormant; a device that registered before every member said so is never idle for "never fetched" (a node of a
//! release before may have served its fetches), only for an idle week counted from then.
use super::{array, is_bot};
use oyip::DeviceId;
use rusqlite::{params, Connection, OptionalExtension};

pub(crate) const NEVER_HOURS: u64 = 48;
/// A week, and the time by which a last fetch the mesh knows may be older than the last one answered (`KNOWN_HOURS`):
/// never a day too soon.
pub(crate) const IDLE_HOURS: u64 = 7 * 24 + KNOWN_HOURS;
/// Once the last fetch the mesh knows is this old, the next is answered only when the mesh has it (`waking`): a hub cut
/// off from the others answers nothing they never hear of for longer than this.
pub(crate) const KNOWN_HOURS: u64 = 48;
/// A device this young is answered though the mesh knows no fetch of it: one just signed in gets what waits for it while
/// there is no leader. Without push it would be dormant 48 hours old (`NEVER_HOURS`), should this hub lose the note.
pub(crate) const NEW_HOURS: u64 = 1;
pub(crate) const REMOVED_HOURS: u64 = 90 * 24;
/// Removed this long after its push service said the app was deleted.
pub(crate) const PUSH_GONE_REMOVED_HOURS: u64 = 7 * 24;
/// An envelope past its time is gone from every node after this (`Db::prune`, hourly).
pub(crate) const PRUNED_HOURS: u64 = 3;
/// Due for removal, a device still has this long to fetch (`device_dormant.due_at`): longer than `FRESH_MS`, so a mesh
/// gone back to a release before removes none whose fetches that release did not note.
pub(crate) const DUE_HOURS: u64 = 4;
/// A device's last fetch is written again once it is this old: twice a day at most per device.
pub(crate) const NOTE_EVERY_HOURS: u64 = 12;
/// A member's `node_dormant` row counts while it is this recent (written at the start and every hour).
pub(crate) const FRESH_MS: u64 = 3 * 3_600_000;
/// Why a device removed as dormant went (`device_gone_reason`): the body of its 410.
pub const GONE_INACTIVE: &str = "inactive";

/// Its tables on a standalone hub (a mesh's are in synced.sql, the same).
pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS node_dormant (
    node TEXT PRIMARY KEY, member TEXT NOT NULL, since INTEGER NOT NULL, at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_fetched (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE,
    first_at INTEGER NOT NULL, last_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_push_gone (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE, at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_left_out (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE, at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_dormant (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE, since INTEGER NOT NULL, due_at INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_seen (
    id BLOB PRIMARY KEY, app TEXT, version TEXT, seen_day INTEGER NOT NULL, ohttp_day INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_gone_reason (
    id BLOB PRIMARY KEY, reason TEXT NOT NULL, at INTEGER NOT NULL
) WITHOUT ROWID;
";

/// One hour, in ms: `YO_TEST_DORMANT_HOUR_MS` (tests only) makes it shorter.
pub(crate) fn hour_ms() -> u64 {
    std::env::var("YO_TEST_DORMANT_HOUR_MS").ok().and_then(|v| v.parse().ok()).filter(|v| *v > 0).unwrap_or(3_600_000)
}

/// What decides it at one moment: since when every member does it (`None`: not yet, nobody is dormant).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Dormancy {
    pub since: Option<u64>,
    pub now: u64,
    pub hour: u64,
}

/// A device as dormancy reads it.
#[derive(Clone, Debug)]
pub(crate) struct DeviceState {
    pub id: DeviceId,
    pub key: crate::db::Key,
    pub number: u8,
    pub push: bool,
    pub created_at: u64,
    pub bot: bool,
    pub first_fetch: Option<u64>,
    pub last_fetch: Option<u64>,
    /// When its push service said its app was deleted (`device_push_gone`).
    pub push_gone: Option<u64>,
    /// When it last made any signed request, to the day (its end): every release notes it (`device_seen`), so also the
    /// requests a node of a release before dormant devices served.
    pub seen: u64,
}

impl Dormancy {
    /// When the device became idle, if it is.
    pub fn idle(&self, d: &DeviceState) -> Option<u64> {
        let since = self.since?;
        if d.bot {
            return None;
        }
        // Its app deleted (the push service's word), and no fetch since: idle at once.
        if let Some(gone) = d.push_gone.filter(|gone| d.last_fetch.unwrap_or(0) < *gone && self.now >= *gone) {
            return Some(gone);
        }
        const DAY_MS: u64 = 24 * 3_600_000;
        let mut at: Option<u64> = None;
        // Never fetched, no push, not seen after the day it registered: a registration left behind (only one made
        // while every member noted fetches).
        if !d.push && d.first_fetch.is_none() && d.created_at >= since && d.seen / DAY_MS <= d.created_at / DAY_MS {
            let t = d.created_at.saturating_add(NEVER_HOURS * self.hour);
            if self.now >= t {
                at = Some(t);
            }
        }
        // An idle week, from its last fetch (or its registration, or when every member began to note fetches).
        let last = d.last_fetch.unwrap_or(0).max(d.created_at).max(since).max(d.seen);
        let t = last.saturating_add(IDLE_HOURS * self.hour);
        if self.now >= t {
            at = Some(at.map_or(t, |a| a.min(t)));
        }
        at
    }

    /// Whether it certainly has not fetched what comes now nor in the hours before (its last fetch may be noted
    /// `NOTE_EVERY_HOURS` too old). Known only once every member notes fetches.
    pub fn away(&self, d: &DeviceState) -> bool {
        let Some(since) = self.since.filter(|_| !d.bot) else { return false };
        let last = d.last_fetch.unwrap_or(0).max(d.created_at).max(since);
        self.now >= last.saturating_add((NOTE_EVERY_HOURS + 1) * self.hour)
    }

    /// How long dormant a device is removed: a week once its app was deleted.
    pub fn removed_after(&self, d: &DeviceState) -> u64 {
        match d.push_gone.is_some_and(|gone| d.last_fetch.unwrap_or(0) < gone) {
            true => PUSH_GONE_REMOVED_HOURS * self.hour,
            false => REMOVED_HOURS * self.hour,
        }
    }

    /// An account's devices as senders see them, and its dormant ones (each with when it became so). An account whose
    /// devices are all dormant keeps them all.
    pub fn split<'a>(&self, devices: &'a [DeviceState]) -> (Vec<&'a DeviceState>, Vec<(&'a DeviceState, u64)>) {
        let (mut active, mut dormant) = (Vec::new(), Vec::new());
        for d in devices {
            match self.idle(d) {
                Some(at) => dormant.push((d, at)),
                None => active.push(d),
            }
        }
        // None in use: none dormant, all keep their copies (whichever is picked up later has everything).
        if active.is_empty() {
            return (devices.iter().collect(), Vec::new());
        }
        (active, dormant)
    }
}

const DEVICES: &str = "SELECT d.id, d.device_key, d.number, d.push_platform, d.created_at, coalesce(a.bot, 0), d.app,
    f.first_at, f.last_at, g.at, d.last_seen_at, s.seen_day
    FROM account_device d LEFT JOIN account a ON a.id = d.user_id LEFT JOIN device_fetched f ON f.device_id = d.id
    LEFT JOIN device_push_gone g ON g.device_id = d.id
    LEFT JOIN device_seen s ON s.id = d.id";

fn state(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceState> {
    Ok(DeviceState {
        id: array(row.get(0)?)?,
        key: array(row.get(1)?)?,
        number: row.get(2)?,
        push: row.get::<_, i64>(3)? != 0,
        created_at: row.get::<_, i64>(4)?.max(0) as u64,
        bot: is_bot(row.get::<_, i64>(5)? != 0, row.get::<_, Option<String>>(6)?.as_deref()),
        first_fetch: row.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
        last_fetch: row.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u64),
        push_gone: row.get::<_, Option<i64>>(9)?.map(|v| v.max(0) as u64),
        // Days are real ones: left out where a test's hour is shorter.
        seen: match hour_ms() == 3_600_000 {
            true => {
                let day = row.get::<_, Option<i64>>(11)?.map_or(0, |day| (day.max(0) as u64 + 1) * 24 * 3_600_000 - 1);
                day.max(row.get::<_, i64>(10)?.max(0) as u64)
            }
            false => 0,
        },
    })
}

/// An account's devices, by device key.
pub(crate) fn devices(conn: &Connection, user: &oyip::UserId) -> rusqlite::Result<Vec<DeviceState>> {
    conn.prepare_cached(&format!("{DEVICES} WHERE d.user_id = ?1 ORDER BY d.device_key"))?
        .query_map([user], state)?
        .collect()
}

/// Every device with its account, an account's together (for the hourly removal).
pub(crate) fn all_devices(conn: &Connection) -> rusqlite::Result<Vec<(oyip::UserId, DeviceState)>> {
    let sql = DEVICES.replacen("s.seen_day\n    FROM", "s.seen_day, d.user_id\n    FROM", 1)
        + " ORDER BY d.user_id, d.number";
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| Ok((array(row.get(12)?)?, state(row)?)))?.collect();
    rows
}

/// Since when every member of the mesh does this (`node_dormant`, each member's own recent row: the latest since);
/// `None` while one does not say so. `members`: (name, member id) of the members not retired; a standalone hub is
/// its own one member.
pub(crate) fn since(conn: &Connection, members: &[(String, String)], now: u64) -> rusqlite::Result<Option<u64>> {
    if members.is_empty() {
        return Ok(None);
    }
    let fresh = now.saturating_sub(FRESH_MS) as i64;
    let mut stmt =
        conn.prepare_cached("SELECT since FROM node_dormant WHERE node = ?1 AND member = ?2 AND at >= ?3")?;
    let mut latest = 0u64;
    for (name, id) in members {
        match stmt.query_row(params![name, id, fresh], |r| r.get::<_, i64>(0)).optional()? {
            Some(since) => latest = latest.max(since.max(0) as u64),
            None => return Ok(None),
        }
    }
    Ok(Some(latest))
}

/// This member's `node_dormant` row: `since` kept while its row stays recent and its own, else now.
pub(crate) const NOTE: &str = "INSERT INTO node_dormant(node, member, since, at) VALUES (?1, ?2, ?3, ?3)
    ON CONFLICT(node) DO UPDATE SET
        since = CASE WHEN node_dormant.member = excluded.member AND node_dormant.at >= ?4 THEN node_dormant.since
                ELSE excluded.since END,
        member = excluded.member, at = excluded.at";

/// A fetch noted (`device_fetched`): its first and its last; nothing for a device that is gone.
pub(crate) const FETCHED: &str = "INSERT INTO device_fetched(device_id, first_at, last_at)
    SELECT id, ?2, ?2 FROM account_device WHERE id = ?1
    ON CONFLICT(device_id) DO UPDATE SET last_at = max(device_fetched.last_at, excluded.last_at)";

/// Whether a fetch of the device now is in the mesh before it is answered: the last one known here `KNOWN_HOURS` old
/// (the device may be dormant, or a hub cut off has noted none since), none known of a device `NEW_HOURS` old, or its
/// app said to be deleted since then.
pub(crate) fn waking(conn: &Connection, device: &DeviceId, now: u64) -> rusqlite::Result<bool> {
    let found: Option<(i64, Option<i64>, Option<i64>)> = conn
        .prepare_cached(
            "SELECT d.created_at, f.last_at, g.at FROM account_device d LEFT JOIN device_fetched f ON f.device_id = d.id
             LEFT JOIN device_push_gone g ON g.device_id = d.id WHERE d.id = ?1",
        )?
        .query_row([device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((created, last, gone)) = found else { return Ok(false) };
    let since = |at: i64| now.saturating_sub(at.max(0) as u64);
    Ok(match last {
        Some(last) => since(last) >= KNOWN_HOURS * hour_ms() || gone.is_some_and(|gone| gone >= last),
        None => since(created) >= NEW_HOURS * hour_ms() || gone.is_some(),
    })
}

/// Whether a device's fetch is to be noted now: none noted, its last one `NOTE_EVERY_HOURS` old, or its push service
/// said since then that its app was deleted (this fetch says it was not: it wakes now, not half a day later).
pub(crate) fn due(conn: &Connection, device: &DeviceId, now: u64) -> rusqlite::Result<bool> {
    let last: Option<i64> = conn
        .prepare_cached("SELECT last_at FROM device_fetched WHERE device_id = ?1")?
        .query_row([device], |r| r.get(0))
        .optional()?;
    let Some(last) = last else { return Ok(true) };
    if now.saturating_sub(last.max(0) as u64) >= NOTE_EVERY_HOURS * hour_ms() {
        return Ok(true);
    }
    conn.prepare_cached("SELECT 1 FROM device_push_gone WHERE device_id = ?1 AND at >= ?2")?
        .exists(params![device, last])
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 3_600_000;

    fn device(n: u8, push: bool, created_at: u64, fetches: Option<(u64, u64)>) -> DeviceState {
        DeviceState {
            id: [n; 16],
            key: [n; 32],
            number: n,
            push,
            created_at,
            bot: false,
            first_fetch: fetches.map(|f| f.0),
            last_fetch: fetches.map(|f| f.1),
            push_gone: None,
            seen: 0,
        }
    }

    fn at(now: u64) -> Dormancy {
        Dormancy { since: Some(0), now, hour: H }
    }

    #[test]
    fn never_fetched_without_push_is_dormant_after_48_hours_with_push_only_after_an_idle_week() {
        let left = device(1, false, 10 * H, None);
        assert_eq!(at(57 * H).idle(&left), None);
        assert_eq!(at(58 * H).idle(&left), Some(58 * H));
        let pushed = device(2, true, 10 * H, None);
        assert_eq!(at(58 * H).idle(&pushed), None, "a device with push is not dormant for never fetching");
        assert_eq!(at(10 * H + IDLE_HOURS * H).idle(&pushed), Some(10 * H + IDLE_HOURS * H));
    }

    /// What a hub answers without the mesh knowing of it may make the last fetch known too old, never by more than idle
    /// allows for: a device that fetched within 7 days is not dormant.
    #[test]
    fn a_fetch_waits_for_the_mesh_once_the_last_one_known_is_two_days_old() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE account_device (id BLOB PRIMARY KEY, created_at INTEGER NOT NULL);
             INSERT INTO account_device VALUES (x'01010101010101010101010101010101', 0);",
        )
        .unwrap();
        conn.execute_batch(TABLES).unwrap();
        let (device, now) = ([1; 16], 1000 * H);
        assert!(waking(&conn, &device, now).unwrap(), "no fetch known yet");
        assert!(waking(&conn, &device, H).unwrap(), "nor of one an hour old");
        assert!(!waking(&conn, &device, H - 1).unwrap(), "one that signed in just now");
        assert!(!waking(&conn, &[2; 16], now).unwrap(), "no such device");
        let fetched = |at: u64| conn.execute(FETCHED, params![device, at as i64]).unwrap();
        for (hours, waits) in [(200, true), (72, true), (48, true), (47, false), (24, false), (0, false)] {
            fetched(now - hours * H);
            assert_eq!(waking(&conn, &device, now).unwrap(), waits, "the last one known {hours} hours ago");
        }
        // The last answered unknown to the mesh, as late as it can be.
        let known = device_of_last(100 * H);
        let answered = 100 * H + KNOWN_HOURS * H - 1;
        assert_eq!(at(answered + 7 * 24 * H).idle(&known), None, "it fetched within 7 days");
        assert_eq!(conn.execute(FETCHED, params![[2u8; 16], 5]).unwrap(), 0, "a device that is gone");
    }

    fn device_of_last(last: u64) -> DeviceState {
        device(1, true, 0, Some((H, last)))
    }

    #[test]
    fn a_fetch_keeps_it_or_wakes_it_and_an_idle_week_counts_from_the_last() {
        let fetched = device(1, false, 0, Some((H, 100 * H)));
        assert_eq!(at(100 * H + IDLE_HOURS * H - 1).idle(&fetched), None);
        assert_eq!(at(100 * H + IDLE_HOURS * H).idle(&fetched), Some(100 * H + IDLE_HOURS * H));
    }

    #[test]
    fn nobody_is_dormant_until_every_member_does_it_and_never_fetched_counts_only_since_then() {
        let left = device(1, false, 10 * H, None);
        let off = Dormancy { since: None, now: 1000 * H, hour: H };
        assert_eq!(off.idle(&left), None);
        // Registered before every member noted fetches: an idle week from then, not "never fetched".
        let later = Dormancy { since: Some(20 * H), now: 100 * H, hour: H };
        assert_eq!(later.idle(&left), None);
        let week = Dormancy { since: Some(20 * H), now: 20 * H + IDLE_HOURS * H, hour: H };
        assert!(week.idle(&left).is_some());
    }

    #[test]
    fn a_bot_is_never_dormant_and_an_account_all_dormant_keeps_its_devices() {
        let mut bot = device(1, false, 0, None);
        bot.bot = true;
        assert_eq!(at(1000 * H).idle(&bot), None);
        let all = [device(1, false, 0, None), device(2, true, 0, Some((0, 0)))];
        let (active, dormant) = at(1000 * H).split(&all);
        assert_eq!((active.len(), dormant.len()), (2, 0), "senders would find nobody");
    }

    #[test]
    fn a_device_seen_by_a_release_before_is_not_idle() {
        let mut d = device(1, true, 0, None);
        d.seen = 30 * 24 * H;
        assert_eq!(at(31 * 24 * H).idle(&d), None, "any signed request counts, also one not noted as a fetch");
        let mut left = device(2, false, 0, None);
        left.seen = 25 * H;
        assert_eq!(at(60 * H).idle(&left), None, "back the day after it registered: not left behind");
    }
}
