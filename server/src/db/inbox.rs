use super::shared::{not_made, undeleted_in, Lacking, Reads, INBOX_TABLES};
use crate::{
    blobs::hex,
    murmur::{sql_err, Store},
};
use murmur::Row;
use oyip::{DeviceId, UserId};
use rusqlite::Connection;
use serde::Deserialize;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// The stray table `message`: an envelope for a device, on its home node and a copy (`crate::murmur::STRAY_SCHEMAS`).
pub(crate) const MESSAGE_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS message(id TEXT PRIMARY KEY, from_node TEXT, to_node TEXT, device TEXT, received_at INTEGER, envelope TEXT);
CREATE INDEX IF NOT EXISTS message_idx1 ON message(device,id);
CREATE INDEX IF NOT EXISTS message_idx2 ON message(received_at);
";

/// SQL: no delete holds for this row of `message` (never `stray.message`: where the envelopes lie in `yo.db`, that one
/// lacks them, `yo_store`). Murmur may take deleted envelopes out of the table together,
/// some seconds later (its `Config::collect_deletes`); until then they lie there. Its own reads leave them out, SQL on
/// the table has to say it.
macro_rules! undeleted {
    () => {
        "NOT EXISTS (SELECT 1 FROM stray.records r WHERE r.id='message'||char(0)||message.id AND r.deleted IS NOT NULL)"
    };
}
pub(crate) use undeleted;

impl Store {
    /// The node's number, the lowest ten bits of every inbox id it gives: `number` (its hub.toml's `node_number`,
    /// else `YO_NODE_NUMBER`), or N of a name `hub-N`. A name `hub-N` with another number is refused: the name says it.
    pub(crate) fn node_tag(name: &str, number: Option<u64>) -> rusqlite::Result<u64> {
        let number = match number {
            Some(n) => Some(n),
            None => match std::env::var("YO_NODE_NUMBER") {
                Ok(v) => Some(v.trim().parse::<u64>().map_err(|_| sql_err(format!("YO_NODE_NUMBER {v:?}: a number")))?),
                Err(_) => None,
            },
        };
        let named =
            name.strip_prefix("hub-").and_then(|n| n.parse::<u64>().ok()).filter(|n| name == format!("hub-{n}"));
        let n = match (named, number) {
            (Some(named), Some(n)) if named != n => {
                return Err(sql_err(format!("node {name}: node_number {n}, but its name says {named}")))
            }
            (_, Some(n)) | (Some(n), None) => n,
            (None, None) => {
                return Err(sql_err(format!(
                    "node {name}: a name other than hub-N needs its node_number (0 through 1023) in hub.toml"
                )))
            }
        };
        if n >= 1 << NODE_BITS {
            return Err(sql_err(format!("node_number {n}: 0 through 1023")));
        }
        Ok(n)
    }
}
/// How long a node waits before it tries again to note that a device fetches there (`Store::note_inbox`).
const INBOX_NOTE_EVERY: std::time::Duration = std::time::Duration::from_secs(300);
/// How often a device's fetch node changes at most, whichever nodes note it (`InboxNotes`). Only the note waits: the
/// device fetches at any node at any time.
const INBOX_MOVES_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// A device that fetched at one other node all this time is noted there without waiting for the hour, once in it
/// (`InboxNotes`): until then its Yos come to it by asking the others, up to 0.6 s later (`Hub::ask_for_waiting`).
const INBOX_STAYS: std::time::Duration = std::time::Duration::from_secs(120);
/// The longest it may be without a fetch meanwhile, from the end of one to the next: longer, it may have been elsewhere.
const INBOX_STAYS_GAP: std::time::Duration = std::time::Duration::from_secs(10);

/// `INBOX_STAYS`; `YO_TEST_INBOX_STAYS_MS` the tests' shorter, never set on a hub.
fn stays_for() -> std::time::Duration {
    static FOR: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *FOR.get_or_init(|| {
        let ms = std::env::var("YO_TEST_INBOX_STAYS_MS").ok().and_then(|ms| ms.parse().ok());
        ms.map_or(INBOX_STAYS, std::time::Duration::from_millis)
    })
}

/// `INBOX_MOVES_EVERY`; `YO_TEST_INBOX_MOVES_MS` the tests' shorter, never set on a hub.
fn moves_every() -> std::time::Duration {
    static EVERY: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *EVERY.get_or_init(|| {
        let ms = std::env::var("YO_TEST_INBOX_MOVES_MS").ok().and_then(|ms| ms.parse().ok());
        ms.map_or(INBOX_MOVES_EVERY, std::time::Duration::from_millis)
    })
}
/// How long a fetch waits for each other member's part (`Store::fetch_elsewhere`): one that does not answer by then is
/// left out, asked again with the next fetch.
const ELSEWHERE_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
/// How long a member has to say which waiting devices it holds envelopes for (`Store::held_at`): shorter than
/// `ELSEWHERE_WAIT`, asked again soon.
const HELD_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// The most envelopes in its answer, one a device: devices left out come with the next question.
const HELD_ROWS: usize = 128;
/// The most devices `Arrivals` has (some 150 bytes each, 10 MB in all): beyond, those past `INBOX_NOTE_EVERY` go, then
/// the older half.
const ARRIVALS: usize = 65_536;

/// A fetch here, as `Store::note_inbox` found it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Fetching {
    /// The device's Yos came here already (`Store::inbox_node`).
    pub here: bool,
    /// It came here lately, and what came before that may still be elsewhere (`Arrivals::caught_up`).
    pub moved: bool,
    /// The number of its coming here (`Arrivals`): what the others answered under another is not this fetch's.
    pub arrival: u64,
}

/// The devices that came to fetch at this node: each coming has a number of its own, never given twice, 0 for one that
/// has been here as long as this node knows. What the others answered (`mail::OthersCache`) counts only under the
/// number it was asked with: what a device did elsewhere before it came (back) is not undone by an older answer.
///
/// A device here is forgotten after `INBOX_NOTE_EVERY` at the earliest (but for a full table), long after the last ask
/// under 0 or its answer is gone (some 10 s).
#[derive(Default)]
pub(crate) struct Arrivals {
    devices: std::collections::HashMap<DeviceId, Arrival>,
    given: u64,
}

struct Arrival {
    number: u64,
    /// When this node last wrote that the device fetches here, or the device came while that had to wait.
    noted: Instant,
    /// Not written: its fetch node was noted lately, or the note failed. Written as soon as that is over.
    waits: bool,
    /// Its fetch node as last known here: at its last fetch, or this one once the note went through (`written`).
    /// Another one than that says that it was away.
    node: String,
    /// The others were asked since it came, and all answered.
    caught_up: bool,
    /// Since when it fetches here without a gap, and its last fetch's last sign (`stays`).
    since: Instant,
    seen: Instant,
}

impl Arrivals {
    /// `device` fetches at `me`, `node` its fetch node as the mesh has it; also whether that is to be written now. It
    /// just came if its fetch node is another than at its last fetch here, or it is to be written anew; not while the
    /// note is on its way, fails or waits its time (the same other node, fetch after fetch). `lately`: that node was
    /// noted lately and is there (`InboxNotes`), so it stays.
    pub(crate) fn fetched(
        &mut self,
        device: DeviceId,
        node: &str,
        me: &str,
        lately: bool,
        now: Instant,
    ) -> (Fetching, bool) {
        let here = node == me;
        let known = self.devices.get_mut(&device);
        let write = !here
            && !lately
            && known.as_ref().is_none_or(|a| a.waits || now.duration_since(a.noted) >= INBOX_NOTE_EVERY);
        match known {
            Some(arrival) if !write => {
                // Once that is over, or its node is gone, at once: not held up by a note of this node's own before it.
                arrival.waits |= !here && lately;
                if arrival.node != node {
                    node.clone_into(&mut arrival.node);
                    if !here {
                        self.given += 1;
                        (arrival.number, arrival.caught_up) = (self.given, false);
                    }
                }
            }
            None if here => {}
            _ => {
                self.make_room(now);
                self.given += 1;
                let arrival = Arrival {
                    number: self.given,
                    noted: now,
                    waits: !write,
                    node: node.to_owned(),
                    caught_up: false,
                    since: now,
                    seen: now,
                };
                self.devices.insert(device, arrival);
            }
        }
        let arrival = self.devices.get(&device);
        let moved =
            !here || arrival.is_some_and(|a| !a.caught_up && now.duration_since(a.noted) < crate::db::moved_window());
        (Fetching { here, moved, arrival: arrival.map_or(0, |a| a.number) }, write)
    }

    /// Whether the device, whose fetch here began at `began`, has fetched here without a gap for `INBOX_STAYS`. A long
    /// poll asks at its start and its end: the time between is no gap.
    fn stays(&mut self, device: &DeviceId, began: Instant, now: Instant) -> bool {
        let Some(arrival) = self.devices.get_mut(device) else { return false };
        if began.saturating_duration_since(arrival.seen) > INBOX_STAYS_GAP {
            arrival.since = began;
        }
        arrival.seen = now;
        now.saturating_duration_since(arrival.since) >= stays_for()
    }

    /// The note of `noted` is in this node's copy: the device's fetch node is `me`, though it did not fetch since.
    pub(crate) fn written(&mut self, device: &DeviceId, me: &str, noted: Instant) {
        if let Some(arrival) = self.devices.get_mut(device).filter(|a| a.noted == noted) {
            me.clone_into(&mut arrival.node);
        }
    }

    /// The note of `noted` failed: the next fetch tries again (one at a time).
    fn not_written(&mut self, device: &DeviceId, noted: Instant) {
        if let Some(arrival) = self.devices.get_mut(device).filter(|a| a.noted == noted) {
            arrival.waits = true;
        }
    }

    /// Whether the device came here lately and the others were not all asked since (`Fetching::moved`).
    fn just_came(&self, device: &DeviceId, now: Instant) -> bool {
        self.devices
            .get(device)
            .is_some_and(|a| !a.caught_up && now.duration_since(a.noted) < crate::db::moved_window())
    }

    fn make_room(&mut self, now: Instant) {
        if self.devices.len() < ARRIVALS {
            return;
        }
        self.devices.retain(|_, a| now.duration_since(a.noted) < INBOX_NOTE_EVERY);
        if self.devices.len() >= ARRIVALS {
            let mut noted: Vec<Instant> = self.devices.values().map(|a| a.noted).collect();
            let half = noted.len() / 2;
            let (_, middle, _) = noted.select_nth_unstable(half);
            let middle = *middle;
            self.devices.retain(|_, a| a.noted > middle);
        }
    }

    /// The number of the device's last coming here.
    pub(crate) fn number(&self, device: &DeviceId) -> u64 {
        self.devices.get(device).map_or(0, |a| a.number)
    }

    /// Every other node answered an ask of the fetch `came`: what came before it is in hand, and what comes now comes
    /// here. Not if its Yos still went elsewhere then: one may have come there since.
    pub(crate) fn caught_up(&mut self, device: &DeviceId, came: Fetching) {
        if let Some(arrival) = self.devices.get_mut(device).filter(|a| came.here && a.number == came.arrival) {
            arrival.caught_up = true;
        }
    }
}

/// When each device's fetch node was last noted, by whichever node, as this one saw it come into its copy
/// (`Store::watch_inbox_notes`): in memory, so a node that just started notes a device once without knowing. A device
/// whose requests reach one node after another (an app that knows no relay) would have each of them write to the whole
/// mesh every five minutes, and gain nothing: its next fetch is elsewhere. With the node noted: a row that comes with
/// the same one changed otherwise (a new push token) or came again.
#[derive(Default)]
pub(crate) struct InboxNotes(std::collections::HashMap<DeviceId, InboxNote>);

struct InboxNote {
    node: String,
    at: Instant,
    /// Noted within the hour of the one before: a device that stays elsewhere now waits for the hour too.
    early: bool,
}

impl InboxNotes {
    fn noted(&mut self, device: DeviceId, node: &str, now: Instant) {
        let known = self.0.get(&device);
        if known.is_some_and(|known| known.node == node) {
            return;
        }
        let early = known.is_some_and(|known| now.duration_since(known.at) < moves_every());
        if self.0.len() >= ARRIVALS && !self.0.contains_key(&device) {
            self.0.retain(|_, note| now.duration_since(note.at) < moves_every());
            if self.0.len() >= ARRIVALS {
                self.0.clear(); // too many to know: each may be noted once more
            }
        }
        self.0.insert(device, InboxNote { node: node.to_owned(), at: now, early });
    }

    /// Whether the device's fetch node was noted less than `INBOX_MOVES_EVERY` ago; for one that `stays` elsewhere
    /// (`Arrivals::stays`) only if that note came within the hour of another.
    fn lately(&self, device: &DeviceId, stays: bool, now: Instant) -> bool {
        self.0.get(device).is_some_and(|note| now.duration_since(note.at) < moves_every() && (note.early || !stays))
    }
}

/// The most devices `Rooms` has: beyond, all go and are asked about again.
const ROOMS: usize = 4096;
/// How long a node's word that a device has no room counts: for the delivery that asked, on its way to the writer.
const FULL_FOR: std::time::Duration = std::time::Duration::from_secs(2);

/// What the node a device fetches at said of its room (`Db::ask_room`): that node has a copy of all that waits, any
/// other only of what it took itself.
#[derive(Default)]
pub(crate) struct Rooms(std::collections::HashMap<DeviceId, Room>);

struct Room {
    /// The copies held here when it was asked.
    held: u32,
    /// Its word that there is none, and when.
    full: Option<Instant>,
}

/// The copies a node takes for a device before it asks (again): a fiftieth of the limit, so all nodes together go over
/// it by that much each at most.
pub(crate) fn room_step(most: u32) -> u32 {
    (most / 50).max(1)
}

/// A device whose room is asked about, and where (`Store::rooms_to_ask`).
pub(crate) struct RoomToAsk {
    pub(crate) device: DeviceId,
    pub(crate) number: u8,
    node: String,
    /// The copies held here.
    held: u32,
}

impl Rooms {
    /// Whether to ask before one more, `held` here now: not below a step, nor within a step of the last "room"; always
    /// after a "none", and once the device has fetched some.
    fn ask(&self, device: &DeviceId, held: u32, most: u32) -> bool {
        let step = room_step(most);
        held >= step
            && held < most
            && self.0.get(device).is_none_or(|r| r.full.is_some() || held < r.held || held - r.held >= step)
    }

    fn told(&mut self, device: DeviceId, held: u32, full: bool) {
        if self.0.len() >= ROOMS && !self.0.contains_key(&device) {
            self.0.clear();
        }
        self.0.insert(device, Room { held, full: full.then(Instant::now) });
    }

    /// Whether the device has no room, by a word of just now.
    pub(crate) fn full(&self, device: &DeviceId, held: u32, most: u32) -> bool {
        held >= room_step(most) && self.0.get(device).and_then(|r| r.full).is_some_and(|told| told.elapsed() < FULL_FOR)
    }
}

/// `Store::plain_here`: ?3 whether those made of messages to several accounts are among them.
pub(super) const PLAIN_HERE: &str = concat!(
    "SELECT id, envelope, received_at FROM message WHERE device=?1 AND (?3 OR ",
    not_made!("envelope"),
    ") AND ",
    undeleted!(),
    " ORDER BY CAST(id AS INTEGER) LIMIT ?2"
);

const EPOCH_50US: u64 = 1_767_225_600 * 20_000;
const SEQ_BITS: u32 = 4;
const NODE_BITS: u32 = 10;
impl Store {
    // Writers hold the shared connection while assigning IDs. Reserve a range across
    // restarts (including clock rollback), then issue its IDs entirely in memory.
    pub(crate) fn next_id(&self, ro: &Connection) -> rusqlite::Result<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(sql_err)?;
        let tick = (now.as_micros() as u64 / 50).saturating_sub(EPOCH_50US) << SEQ_BITS;
        let mut next = tick.max(self.clock.load(Relaxed) + 1);
        if next > self.clock_limit.load(Relaxed) {
            const RANGE: u64 = 1 << 24;
            let limit: u64 = ro.query_row(
                "UPDATE local.message_clock SET tick=max(tick+1,?1)+?2 WHERE id=1 RETURNING tick",
                [next, RANGE],
                |r| r.get(0),
            )?;
            next = limit - RANGE;
            self.clock_limit.store(limit, Relaxed);
        }
        self.clock.store(next, Relaxed);
        Ok((next << NODE_BITS) | self.node_tag)
    }

    pub(crate) fn home(&self, device: &DeviceId, ro: &Connection) -> rusqlite::Result<String> {
        ro.prepare_cached("SELECT home_node FROM account_device WHERE id=?")?.query_row([device], |r| r.get(0))
    }

    /// Where a device fetches, which gets the second copy of its envelopes (besides the hub that takes each): the
    /// node it last fetched at (`note_inbox`); its home (`home_node`, where it signed up) until it first fetched.
    pub(crate) fn inbox_node(&self, device: &DeviceId, ro: &Connection) -> rusqlite::Result<String> {
        ro.prepare_cached("SELECT coalesce(inbox_node, home_node) FROM account_device WHERE id=?")?
            .query_row([device], |r| r.get(0))
    }

    /// The device fetches here: its envelopes from now on get a copy here too (`inbox_node`), so the next fetch here
    /// finds them without asking the others. A synced write, only when it changes, at most once an hour per device from
    /// all nodes together (`InboxNotes`), once more for one that stays here (`INBOX_STAYS`), at once if the node noted is
    /// down or gone from the mesh, and never waited for: a fetch finds what is elsewhere by asking the others anyway. Its
    /// coming here is noted in the same step (`Arrivals`), so no fetch cut off or overtaken after it loses it. `began`: when the request came.
    pub(crate) fn note_inbox(&self, device: DeviceId, began: Instant, ro: &Connection) -> rusqlite::Result<Fetching> {
        let node = match self.inbox_node(&device, ro) {
            Ok(node) => Some(node),
            // A device this copy does not have yet (just signed up elsewhere): not here, the others asked.
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(error) => return Err(error),
        };
        let now = std::time::Instant::now();
        let stays = self.arrivals.lock().unwrap_or_else(std::sync::PoisonError::into_inner).stays(&device, began, now);
        let lately = node.as_deref().is_some_and(|node| {
            node != self.node_id()
                && self
                    .inbox_notes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .lately(&device, stays, now)
                && self.handle.members().iter().any(|m| m.name == node && m.live && !m.retired)
        });
        let (fetching, write) = self.arrivals.lock().unwrap_or_else(std::sync::PoisonError::into_inner).fetched(
            device,
            node.as_deref().unwrap_or_default(),
            self.node_id(),
            lately,
            now,
        );
        if write {
            let (node, here, arrivals) = (self.handle.clone(), self.node_id().to_owned(), self.arrivals.clone());
            self.spawn(async move {
                let sql =
                    "UPDATE account_device SET inbox_node=?2 WHERE id=?1 AND coalesce(inbox_node, home_node) IS NOT ?2";
                let args = [murmur::Value::Blob(device.to_vec()), murmur::Value::Text(here.clone())];
                if let Err(error) = node.execute_synced(sql, &args).await {
                    eprintln!("oy: noting where a device fetches: {error}");
                    // No leader, say, as when the node noted was it and went: with the next fetch again.
                    arrivals.lock().unwrap_or_else(std::sync::PoisonError::into_inner).not_written(&device, now);
                    return;
                }
                // Committed, and with a read point after it in this node's copy too: another node there now is newer.
                if node.read_barrier().await.is_ok() {
                    arrivals.lock().unwrap_or_else(std::sync::PoisonError::into_inner).written(&device, &here, now);
                }
            });
        }
        Ok(fetching)
    }

    /// Keeps `InboxNotes`: every note of any node, from when this one's copy has it. Of a device this node saw none of
    /// since its start any other change of its row counts as one (rare: a new push token); one never noted has none.
    pub(crate) fn watch_inbox_notes(&self) {
        let (mut rows, notes) = (self.handle.subscribe("account_device"), self.inbox_notes.clone());
        self.spawn(async move {
            loop {
                let event = match rows.recv().await {
                    Ok(event) => event,
                    // Some missed: those devices may be noted once more.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                let (mut device, mut noted) = (None, None);
                for (name, value) in event.columns {
                    match (name.as_str(), value) {
                        ("id", murmur::Value::Blob(id)) => device = DeviceId::try_from(&id[..]).ok(),
                        ("inbox_node", murmur::Value::Text(node)) => noted = Some(node),
                        _ => {}
                    }
                }
                if let (Some(device), Some(node)) = (device, noted) {
                    notes.lock().unwrap_or_else(std::sync::PoisonError::into_inner).noted(
                        device,
                        &node,
                        Instant::now(),
                    );
                }
            }
        });
    }

    /// Those of `devices` whose Yos go to another node as this copy has it, or did until a moment ago: one waiting here
    /// is not woken by them (`mail::Hub::ask_for_waiting`). One read for all of them, `ro` the asker's own connection.
    pub(crate) fn away(&self, devices: &[DeviceId], ro: &Connection) -> rusqlite::Result<Vec<DeviceId>> {
        let elsewhere = ro
            .prepare_cached(
                "SELECT d.id FROM json_each(?1) w CROSS JOIN account_device d ON d.id=unhex(w.value)
                 WHERE coalesce(d.inbox_node, d.home_node) IS NOT ?2",
            )?
            .query_map([hex_list(devices).as_str(), self.node_id()], |r| r.get(0))?
            .collect::<rusqlite::Result<std::collections::HashSet<DeviceId>>>()?;
        let (now, arrivals) = (Instant::now(), self.arrivals.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        Ok(devices.iter().filter(|d| elsewhere.contains(*d) || arrivals.just_came(d, now)).copied().collect())
    }

    /// The other members by name, but for this node.
    pub(crate) fn others(&self) -> Vec<String> {
        let me = self.node_id();
        self.handle.members().into_iter().filter(|m| !m.retired && m.name != me).map(|m| m.name).collect()
    }

    /// The oldest envelope `node` holds for each of `devices`, one question for all of them, and whether that is its
    /// whole answer. None if it did not answer within `HELD_WAIT`. A stray query as any other: every release answers it.
    /// With each device what it reads (`Reads`): of a message to several accounts only what its build knows.
    pub(crate) async fn held_at(
        &self,
        node: &str,
        devices: &[(DeviceId, Reads)],
    ) -> Option<(Vec<(DeviceId, Envelope)>, bool)> {
        note_asked(node, devices.len());
        let shared = tokio::time::timeout(HELD_WAIT, self.shared_held_at(node, devices, HELD_ROWS));
        let (plain, shared) = tokio::join!(self.plain_held_at(node, devices), shared);
        let ((mut held, whole), (shared, all)) = (plain?, shared.ok()??);
        // The older of the two, if a device has both.
        let mut oldest: std::collections::HashMap<DeviceId, u64> = held.iter().map(|(d, e)| (*d, e.0)).collect();
        for (device, envelope) in shared {
            if oldest.get(&device).is_none_or(|id| envelope.0 < *id) {
                oldest.insert(device, envelope.0);
                held.push((device, envelope));
            }
        }
        held.retain(|(device, envelope)| oldest[device] == envelope.0);
        Some((held, whole && all))
    }

    /// `held_at` of `message` alone.
    pub(super) async fn plain_held_at(
        &self,
        node: &str,
        devices: &[(DeviceId, Reads)],
    ) -> Option<(Vec<(DeviceId, Envelope)>, bool)> {
        // One seek in `message_idx1` a device, however many envelopes one has, past those deleted that still lie there
        // (`undeleted`) and those withheld from it (`plain_here`): the oldest of them would hide the one that waits.
        let oldest = concat!(
            "id IN (SELECT (SELECT min(m.id) FROM message m WHERE m.device=json_extract(w.value,'$[0]')
             AND (json_extract(w.value,'$[1]') OR ",
            not_made!("m.envelope"),
            ") AND NOT EXISTS
             (SELECT 1 FROM records r WHERE r.id='message'||char(0)||m.id AND r.deleted IS NOT NULL)) FROM json_each(?) w)"
        );
        let devices: Vec<(String, bool)> = devices.iter().map(|(device, reads)| (hex(device), reads.made)).collect();
        let params = [murmur::Value::Text(serde_json::json!(devices).to_string())];
        let hint = [node];
        let page = self.handle.query_stray("message", oldest, &params, "id", HELD_ROWS, &hint);
        let page = tokio::time::timeout(HELD_WAIT, page).await.ok()?.ok()?;
        let whole = page.complete && page.rows.len() < HELD_ROWS;
        // Nothing and not whole: the node was not reached (`query_stray` leaves such a one out).
        if page.rows.is_empty() && !page.complete {
            return None;
        }
        let read = |row: Row| {
            let held: Held = serde_json::from_str(&row.value).ok()?;
            let envelope = (row.id.parse().ok()?, oyip::unb64(&held.envelope).ok()?, held.received_at);
            Some((crate::blobs::unhex(&held.device)?, envelope))
        };
        Some((page.rows.into_iter().filter_map(read).collect(), whole))
    }

    /// Asks the nodes where `devices` fetch (each with the copies held here) whether they have room below `most`, all at
    /// once. One that does not answer within `HELD_WAIT` says nothing: room, as far as this node knows.
    pub(crate) async fn ask_rooms(&self, near: Vec<RoomToAsk>, most: u32) {
        let asks = near.into_iter().map(|RoomToAsk { device, node, held, .. }| async move {
            let full = tokio::time::timeout(HELD_WAIT, self.full_at(&device, &node, most)).await.unwrap_or(false);
            self.rooms.lock().unwrap_or_else(std::sync::PoisonError::into_inner).told(device, held, full);
        });
        futures_util::future::join_all(asks).await;
    }

    /// Whether `node` holds `most` envelopes of the device or more; false if it does not say. Stray queries as any
    /// other: every release answers them. Murmur runs a query's condition once more over the rows it got, so each has to
    /// hold among those alone: "the row in the last slot" never would.
    async fn full_at(&self, device: &DeviceId, node: &str, most: u32) -> bool {
        // The small rows of messages to several accounts count first: what they leave is the envelopes' room.
        let Some(shared) = self.shared_count_at(device, node, most).await else { return false };
        let most = most - shared.min(most);
        if most == 0 {
            return true;
        }
        let (device, hint) = (hex(device), [node]);
        // The oldest, if the last allowed slot is free: an index probe there.
        // Those deleted that still lie there (`undeleted`) are neither the oldest nor in a slot.
        let room = "id = (SELECT min(m.id) FROM message m WHERE m.device=? AND NOT EXISTS
             (SELECT 1 FROM records r WHERE r.id='message'||char(0)||m.id AND r.deleted IS NOT NULL))
             AND NOT EXISTS (SELECT 1 FROM message m WHERE m.device=? AND NOT EXISTS
             (SELECT 1 FROM records r WHERE r.id='message'||char(0)||m.id AND r.deleted IS NOT NULL) LIMIT 1 OFFSET ?)";
        let params = [
            murmur::Value::Text(device.clone()),
            murmur::Value::Text(device.clone()),
            murmur::Value::Integer(i64::from(most) - 1),
        ];
        match self.handle.query_stray("message", room, &params, "id", 1, &hint).await {
            Ok(page) if page.rows.is_empty() && page.complete => {}
            _ => return false,
        }
        // None: full, or empty. A few and not one, so an envelope that comes to an empty one just now is not "full".
        let few = most.min(8) as usize;
        let some =
            self.handle.query_stray("message", "device=?", &[murmur::Value::Text(device)], "id", few, &hint).await;
        some.is_ok_and(|page| page.rows.len() == few)
    }

    /// Which of `user`'s devices `numbers` to ask about before taking one more for each: those that fetch at another node
    /// (`inbox_node`) and of which this one holds enough (`Rooms::ask`).
    pub(crate) fn rooms_to_ask(
        &self,
        user: &UserId,
        numbers: &[u8],
        most: u32,
        ro: &Connection,
    ) -> rusqlite::Result<Vec<RoomToAsk>> {
        let mut devices = ro.prepare_cached(
            "SELECT id, number, coalesce(inbox_node, home_node) FROM account_device WHERE user_id = ?1",
        )?;
        let mut rows = devices.query([user])?;
        let mut near = Vec::new();
        while let Some(row) = rows.next()? {
            let (device, number, node) = (row.get::<_, DeviceId>(0)?, row.get(1)?, row.get::<_, String>(2)?);
            if node == self.node_id() || !numbers.contains(&number) {
                continue;
            }
            let held = self.held(&device, most, ro)?;
            if self.rooms.lock().unwrap_or_else(std::sync::PoisonError::into_inner).ask(&device, held, most) {
                near.push(RoomToAsk { device, number, node, held });
            }
        }
        Ok(near)
    }

    /// The device's envelopes this node holds, oldest first: no other node asked. Beside them the rows of messages to
    /// several accounts whose body is not here (`Store::with_bodies`).
    pub(crate) fn fetch_here(
        &self,
        device: &DeviceId,
        reads: Reads,
        most: usize,
        ro: &Connection,
    ) -> rusqlite::Result<(Vec<Envelope>, Vec<Lacking>)> {
        let mut items = self.plain_here(device, reads, most, ro)?;
        let (shared, mut lacking) = self.shared_here(device, reads, most, ro)?;
        if !shared.is_empty() || !lacking.is_empty() {
            // One id is one envelope, though it lies in both tables for a moment (`Store::unshare`).
            let known: std::collections::HashSet<u64> = items.iter().map(|(id, _, _)| *id).collect();
            items.extend(shared.into_iter().filter(|(id, _, _)| !known.contains(id)));
            items.sort_by_key(|(id, _, _)| *id);
            items.truncate(most);
            lacking.retain(|row| !known.contains(&row.id));
        }
        Ok((items, lacking))
    }

    /// `fetch_here` of `message` alone. One made of a message to several accounts (`Store::unshare`) only to a build that is
    /// known to read it (`Reads::of`): another would acknowledge it unread. In the query, so that those withheld take no
    /// place on the page.
    pub(crate) fn plain_here(
        &self,
        device: &DeviceId,
        reads: Reads,
        most: usize,
        ro: &Connection,
    ) -> rusqlite::Result<Vec<Envelope>> {
        let mut stmt = ro.prepare_cached(PLAIN_HERE)?;
        let rows = stmt
            .query_map(rusqlite::params![hex(device), most as i64, reads.made], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u64))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(id, envelope, at)| Ok((id.parse().map_err(sql_err)?, oyip::unb64(&envelope).map_err(sql_err)?, at)))
            .collect()
    }

    /// Asks every other member for nothing (a query no row matches), at once: the first query to a member sets up its
    /// way there (Murmur's bulk connection), a round trip or two more, which a fetch should not pay
    /// (`fetch_elsewhere`). Every minute, a member that joined since included.
    pub(crate) async fn warm_queries(&self) {
        let me = self.node_id().to_owned();
        let others: Vec<String> = self.handle.members().into_iter().map(|m| m.name).filter(|n| *n != me).collect();
        let asks = others.iter().map(|name| async move {
            let (hint, nobody) = ([name.as_str()], [murmur::Value::Text(String::new())]);
            let none = self.handle.query_stray("message", "device=?", &nobody, "id", 1, &hint);
            let _ = tokio::time::timeout(ELSEWHERE_WAIT, none).await;
        });
        futures_util::future::join_all(asks).await;
    }

    /// The device's envelopes the others hold and `here` does not have, oldest first: every other member asked at
    /// once, each answering within `ELSEWHERE_WAIT` or left out (what it holds comes with a later fetch). No member
    /// holds them all: each envelope is at the hub that took it and where the device fetched then (`store_envelope`).
    /// Also whether that is all of them: every member answered whole, and not a full page.
    pub(crate) async fn fetch_elsewhere(
        &self,
        device: &DeviceId,
        reads: Reads,
        most: usize,
        here: &std::collections::HashSet<u64>,
    ) -> rusqlite::Result<(Vec<Envelope>, bool)> {
        let shared = self.shared_elsewhere(device, reads, most, here, ELSEWHERE_WAIT);
        let (plain, shared) = tokio::join!(self.plain_elsewhere(device, reads, most, here), shared);
        let ((mut items, whole), (shared, all)) = (plain?, shared?);
        if !shared.is_empty() {
            let known: std::collections::HashSet<u64> = items.iter().map(|(id, _, _)| *id).collect();
            items.extend(shared.into_iter().filter(|(id, _, _)| !known.contains(id)));
            items.sort_by_key(|(id, _, _)| *id);
        }
        let full = items.len() >= most;
        items.truncate(most);
        Ok((items, whole && all && !full))
    }

    /// `fetch_elsewhere` of `message` alone.
    async fn plain_elsewhere(
        &self,
        device: &DeviceId,
        reads: Reads,
        most: usize,
        here: &std::collections::HashSet<u64>,
    ) -> rusqlite::Result<(Vec<Envelope>, bool)> {
        let params = [hex(device).into()];
        // As in `plain_here`.
        let theirs = if reads.made { "device=?" } else { concat!("device=? AND ", not_made!("envelope")) };
        let me = self.node_id().to_owned();
        let others: Vec<String> = self.handle.members().into_iter().map(|m| m.name).filter(|n| *n != me).collect();
        let asks = others.iter().map(|name| {
            let params = &params;
            async move {
                let hint = [name.as_str()];
                let page =
                    self.handle.query_stray("message", theirs, params, "CAST(id AS INTEGER)", most + here.len(), &hint);
                match tokio::time::timeout(ELSEWHERE_WAIT, page).await {
                    Ok(Ok(page)) => (page.rows, page.complete),
                    _ => (Vec::new(), false),
                }
            }
        });
        let mut found = std::collections::BTreeMap::new();
        let answers = futures_util::future::join_all(asks).await;
        let whole = answers.iter().all(|(_, complete)| *complete);
        for row in answers.into_iter().flat_map(|(rows, _)| rows) {
            let id: u64 = row.id.parse().map_err(sql_err)?;
            if here.contains(&id) || found.contains_key(&id) {
                continue;
            }
            let meta: Message = serde_json::from_str(&row.value).map_err(sql_err)?;
            found.insert(id, (oyip::unb64(&meta.envelope).map_err(sql_err)?, meta.received_at));
        }
        let full = found.len() >= most;
        Ok((found.into_iter().take(most).map(|(id, (envelope, at))| (id, envelope, at)).collect(), whole && !full))
    }

    /// Has another member's copies of envelopes deleted that this node knows to be deleted (`Db::deleted_here`): a
    /// member that was down then came back with them. Beside whoever found them; failed, the next to find them does it.
    pub(crate) fn delete_again(&self, table: &'static str, ids: Vec<u64>) {
        let (handle, others) = (self.handle.clone(), self.having(table));
        self.spawn(async move {
            let ids: Vec<String> = ids.iter().map(u64::to_string).collect();
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            let others: Vec<u64> = others.into_iter().map(|m| m.id).collect();
            handle.delete_stray_many(table, &ids, &others).await;
        });
    }

    /// The members that have `table`, one of `INBOX_TABLES`.
    fn having(&self, table: &str) -> Vec<murmur::Member> {
        let mut members = self.handle.members();
        if table != "message" {
            let nodes = self.group_nodes();
            members.retain(|m| nodes.contains(&m.name));
        }
        members
    }

    /// Those of the device's envelopes `ids` in `table` that a member, asked by itself, has a living copy of. Asked together, one
    /// member's delete hides another's copy, as it should but to delete that copy.
    async fn copies_left(&self, table: &str, device: &str, ids: &[u64]) -> std::collections::BTreeSet<u64> {
        let texts: Vec<String> = ids.iter().map(u64::to_string).collect();
        let params = [device.to_owned().into(), murmur::Value::Text(serde_json::json!(texts).to_string())];
        let params = &params;
        let others = self.having(table).into_iter().filter(|m| !m.retired && m.name != self.node_id());
        let asks = others.map(|member| async move {
            let hint = [member.name.as_str()];
            let wanted = "device=? AND id IN (SELECT value FROM json_each(?))";
            let page = self.handle.query_stray(table, wanted, params, "id", ids.len(), &hint);
            tokio::time::timeout(HELD_WAIT, page).await.ok().and_then(Result::ok).map_or(Vec::new(), |page| page.rows)
        });
        let rows = futures_util::future::join_all(asks).await.into_iter().flatten();
        rows.filter_map(|row| row.id.parse().ok()).collect()
    }

    /// Stores an envelope at `holders`: its first copy at the first, the hub that takes it (Murmur confirms once it
    /// has it), then where the device last fetched (`inbox_node`, the row's `to_node`), and, while a hub of a release
    /// before is in the mesh, its home (`Db::all_fetch_all`). A fetch elsewhere finds it by asking the others.
    pub(crate) async fn store_envelope(
        &self,
        id: u64,
        device: &DeviceId,
        holders: &[String],
        received_at: u64,
        envelope: &[u8],
    ) -> rusqlite::Result<()> {
        let (from, to) = (holders[0].as_str(), holders.get(1).unwrap_or(&holders[0]).as_str());
        let value = serde_json::json!({"from_node":from,"to_node":to,"device":hex(device),"received_at":received_at,"envelope":oyip::b64(envelope)});
        let holders: Vec<&str> = holders.iter().map(String::as_str).collect();
        self.handle
            .put_stray("message", Row { id: id.to_string(), value: value.to_string(), blob: None }, &holders)
            .await
            .map_err(sql_err)
    }

    /// SQL behind a SELECT of `message` for the device ?1: the rows of messages to several accounts too, where there can be
    /// any.
    fn or_shared(&self) -> String {
        if !self.looks() {
            return String::new();
        }
        format!("UNION ALL SELECT 1 FROM stray.group_message WHERE device=?1 AND {}", undeleted_in("group_message"))
    }

    pub(crate) fn message_count(&self, d: &DeviceId, most: u32, ro: &Connection) -> rusqlite::Result<u32> {
        // What this node holds: all of it where the device fetches, elsewhere what this node took (`Db::ask_room`).
        let mut count = ro.prepare_cached(&format!(
            "SELECT count(*) FROM (SELECT 1 FROM message WHERE device=?1 AND {} {} LIMIT ?2)",
            undeleted!(),
            self.or_shared()
        ))?;
        let held = count.query_row(rusqlite::params![hex(d), most], |r| r.get(0))?;
        #[cfg(test)]
        tests::count_steps(&count);
        Ok(held)
    }

    /// How many envelopes for the device this node holds, for a delivery: never fewer than wait. Below a step
    /// (`room_step`) and from half the limit on it is their exact number (`message_count`), so no device is taken for full
    /// but by that. Between, the index alone is counted, with the acknowledged ones that still lie in the table.
    pub(crate) fn held(&self, d: &DeviceId, most: u32, ro: &Connection) -> rusqlite::Result<u32> {
        let step = room_step(most);
        let few = self.message_count(d, step, ro)?;
        if few < step {
            return Ok(few);
        }
        let shared = match self.looks() {
            true => "UNION ALL SELECT 1 FROM stray.group_message WHERE device=?1",
            false => "",
        };
        let mut count = ro.prepare_cached(&format!(
            "SELECT count(*) FROM (SELECT 1 FROM message WHERE device=?1 {shared} LIMIT ?2)"
        ))?;
        let rows: u32 = count.query_row(rusqlite::params![hex(d), most], |r| r.get(0))?;
        #[cfg(test)]
        tests::count_steps(&count);
        match rows < most / 2 {
            true => Ok(rows),
            false => self.message_count(d, most, ro),
        }
    }

    /// Whether this node holds an envelope for the device that a push would be for: none with a key of before, nor one of
    /// a message to several accounts that is withheld from the device's app (`Store::reads_known`).
    pub(crate) fn waits(&self, d: &DeviceId, ro: &Connection) -> rusqlite::Result<bool> {
        let plain = concat!(
            "SELECT EXISTS(SELECT 1 FROM message WHERE device=?1 AND substr(envelope,1,2)<>?2 AND (?3 OR ",
            not_made!("envelope"),
            ") AND ",
            undeleted!(),
            ")"
        );
        let waits = |made: bool| -> rusqlite::Result<bool> {
            let params = rusqlite::params![hex(d), crate::db::EARLIER_STARTS, made];
            ro.prepare_cached(plain)?.query_row(params, |r| r.get(0))
        };
        if !self.looks() {
            return waits(true);
        }
        let reads = self.reads_known(d, ro)?;
        Ok(waits(reads.made)? || self.shared_waits(d, reads, ro)?)
    }

    /// Deletes this holder's envelopes that came before `cutoff`, and those of devices that are gone (retired,
    /// replaced, account deleted), so that a clear that could not reach a holder, or a delivery a lagging hub took
    /// after the device went, ends here on every holder. A row whose delete fails (a holder out of reach) stays
    /// for the next round and holds up no other. Returns how many were deleted.
    pub(crate) async fn prune_local_messages(&self, cutoffs: &[(&str, u64)], earliest: u64) -> rusqlite::Result<usize> {
        let mut deleted = 0;
        for (table, expired) in self.inbox_tables().iter().zip(&self.expired) {
            let past = self.prune_table(table, cutoffs, earliest).await?;
            expired.fetch_add(past as u64, std::sync::atomic::Ordering::Relaxed);
            deleted += past + self.prune_gone(table).await?;
        }
        Ok(deleted)
    }

    /// Deletes `ids` of `table`: how many went, how many stay for the next round, and why the first of those does.
    async fn sweep(&self, table: &str, ids: Vec<String>) -> (usize, usize, Option<std::io::Error>) {
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let (mut deleted, mut failed, mut why) = (0, 0, None);
        for result in self.handle.delete_stray_many(table, &ids, &[]).await {
            match result {
                Ok(()) => deleted += 1,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    failed += 1;
                    why.get_or_insert(error);
                }
            }
        }
        (deleted, failed, why)
    }

    /// The envelopes of `table` past their time.
    async fn prune_table(&self, table: &str, cutoffs: &[(&str, u64)], earliest: u64) -> rusqlite::Result<usize> {
        const BATCH: usize = 1024;
        let (mut deleted, mut failed, mut first_error) = (0, 0, None);
        // Each envelope by its device's app's time; one whose device or app is gone by the longest (`earliest`).
        let cutoff = cutoffs.iter().map(|(_, at)| *at).max().unwrap_or(earliest);
        let cutoff_of = |app: Option<&str>| {
            app.and_then(|app| cutoffs.iter().find(|(name, _)| *name == app)).map_or(earliest, |(_, at)| *at)
        };
        let mut after = (0u64, String::new());
        loop {
            let page = self
                .read()?
                .prepare(&format!(
                    "SELECT {table}.received_at,{table}.id,a.app FROM {table}
                     LEFT JOIN account_device d ON d.id = unhex({table}.device) LEFT JOIN account a ON a.id = d.user_id
                     WHERE {table}.received_at<?1 AND ({table}.received_at,{table}.id)>(?2,?3) AND {}
                     ORDER BY {table}.received_at,{table}.id LIMIT ?4",
                    undeleted_in(table)
                ))?
                .query_map(rusqlite::params![cutoff, after.0, after.1, BATCH], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?))
                })?
                .collect::<rusqlite::Result<Vec<(u64, String, Option<String>)>>>()?;
            let Some(last) = page.last().map(|(at, id, _)| (*at, id.clone())) else { break };
            let full = page.len() == BATCH;
            let expired = page.into_iter().filter(|(at, _, app)| *at < cutoff_of(app.as_deref()));
            let (gone, stay, why) = self.sweep(table, expired.map(|(_, id, _)| id).collect()).await;
            (deleted, failed, first_error) = (deleted + gone, failed + stay, first_error.or(why));
            if !full {
                break;
            }
            after = last;
        }
        if let Some(error) = first_error {
            eprintln!("oy: prune: {failed} envelopes stay for the next round: {error}");
        }
        Ok(deleted)
    }

    /// The envelopes of `table` for devices that are gone.
    async fn prune_gone(&self, table: &str) -> rusqlite::Result<usize> {
        let (mut deleted, mut failed, mut first_error) = (0, 0, None);
        for device in self.gone_devices_in(table)? {
            let ids = self
                .read()?
                .prepare(&format!("SELECT id FROM {table} WHERE device=? AND {} ORDER BY id", undeleted_in(table)))?
                .query_map([&device], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            for batch in ids.chunks(1024) {
                let (gone, stay, why) = self.sweep(table, batch.to_vec()).await;
                (deleted, failed, first_error) = (deleted + gone, failed + stay, first_error.or(why));
            }
        }
        if let Some(error) = first_error {
            eprintln!("oy: prune: {failed} envelopes of devices gone stay for the next round: {error}");
        }
        Ok(deleted)
    }

    /// The devices this holder has envelopes for that are retired, replaced or deleted (hex, as in the stray tables).
    fn gone_devices_in(&self, table: &str) -> rusqlite::Result<Vec<String>> {
        let conn = self.read()?;
        let devices = conn
            .prepare(&format!("SELECT DISTINCT device FROM {table}"))?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut gone = conn.prepare("SELECT 1 FROM account_device_gone WHERE id=?")?;
        let mut found = Vec::new();
        for device in devices {
            if let Some(id) = crate::blobs::unhex(&device) {
                if gone.exists([&id[..]])? {
                    found.push(device);
                }
            }
        }
        Ok(found)
    }
}

/// The end of a `clear_*` loop: an empty page is all cleared only if every holder answered. Murmur leaves out members
/// out of reach or suspected (and marks the page incomplete): their rows wait for the next try (`Db::settle_cleanups`).
pub(crate) fn cleared(complete: bool) -> rusqlite::Result<()> {
    if complete {
        Ok(())
    } else {
        Err(sql_err(std::io::Error::new(std::io::ErrorKind::NotConnected, "incomplete: a holder did not answer")))
    }
}

/// How many rows of a retired device `clear_device_rows` deletes at once.
const CLEARED: usize = 128;

/// Deletes all that `page` finds (the ids after one, in order, `CLEARED` at most, and whether every holder answered),
/// again from the first until a pass finds nothing: while another hub clears the same device, a page can end past rows
/// it does not show (one holder's part read before those deletes, another's after), so one pass alone is no proof. Ends
/// too after a pass that deleted nothing. Its failures, and the first.
async fn clear_pages<P, D>(
    page: impl Fn(String) -> P,
    delete: impl Fn(Vec<String>) -> D,
) -> (usize, Option<std::io::Error>)
where
    P: std::future::Future<Output = std::io::Result<(Vec<String>, bool)>>,
    D: std::future::Future<Output = Vec<std::io::Result<()>>>,
{
    loop {
        let (mut left, mut first_error) = (0, None);
        let (mut found, mut deleted) = (0, 0);
        let mut after = String::new();
        loop {
            let (ids, complete) = match page(after).await {
                Ok(page) => page,
                Err(error) => return (left + 1, first_error.or(Some(error))),
            };
            if !complete {
                left += 1;
                first_error.get_or_insert_with(not_connected);
            }
            let Some(last) = ids.last().cloned() else { break };
            found += ids.len();
            for result in delete(ids).await {
                match result {
                    Ok(()) => deleted += 1,
                    // Another hub was faster.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => deleted += 1,
                    Err(error) => {
                        left += 1;
                        first_error.get_or_insert(error);
                    }
                }
            }
            after = last;
        }
        if found == 0 || deleted == 0 {
            return (left, first_error);
        }
    }
}

/// An envelope: id, its bytes, when it came (ms).
pub(crate) type Envelope = (u64, Vec<u8>, u64);

/// Devices as the parameter of one query for all of them (`json_each`), as `message.device` has them.
fn hex_list(devices: &[DeviceId]) -> String {
    serde_json::json!(devices.iter().map(|device| hex(device)).collect::<Vec<_>>()).to_string()
}

/// `YO_TEST_ASK_LOG=PATH` (tests of hub processes only, never set on a hub): each question of `held_at` a line there,
/// the node asked and for how many devices. And `group_message` for each time others are asked for messages to several
/// accounts (`Store::group_nodes`), `push_token` for each look for one that came late (`Hub::push_late`).
pub(super) fn note_asked(node: &str, devices: usize) {
    static LOG: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    let Some(path) = LOG.get_or_init(|| std::env::var_os("YO_TEST_ASK_LOG").map(Into::into)) else { return };
    if let Ok(mut log) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = std::io::Write::write_all(&mut log, format!("{node} {devices}\n").as_bytes());
    }
}

/// A row of `Store::held_at`.
#[derive(Deserialize)]
struct Held {
    device: String,
    envelope: String,
    received_at: u64,
}

#[derive(Deserialize)]
struct Message {
    envelope: String,
    received_at: u64,
}

#[derive(Deserialize)]
struct AckRow {
    to_node: String,
    from_node: String,
    device: String,
    received_at: u64,
}

fn not_connected() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::NotConnected)
}

impl super::Db {
    /// Deletes the device's envelopes of `ids`; when each one deleted came (ms). An id counts as done only when
    /// Murmur can tell: found and deleted, or answered absent (a tombstone, or every member asked). An id that may
    /// still sit with a member out of reach (down, suspected, or newer than this hub's member list) gives
    /// `NotConnected` (503) after everything found is deleted, so the client sends the ACK again instead of getting
    /// the Yo a second time later. A repeated ACK of deleted envelopes finds their tombstones and is done.
    pub(super) async fn consume_messages(
        &self,
        store: &Store,
        device: &DeviceId,
        ids: &[u64],
    ) -> rusqlite::Result<Vec<u64>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        // Where its envelopes are: each at the hub that took it and where the device fetched then (its inbox node
        // now, an earlier one, or its home before release-4): found by device and id wherever they are.
        let (home, inbox) = {
            let conn = self.conn();
            (store.home(device, &conn)?, store.inbox_node(device, &conn)?)
        };
        let device_hex = hex(device);
        let (members, tables) = (store.handle.members(), store.inbox_tables());
        let mut times = Vec::with_capacity(ids.len());
        let mut failure: Option<rusqlite::Error> = None;
        // Deleted already, or nowhere.
        let mut done: Vec<u64> = Vec::new();
        let mut missing: std::collections::BTreeSet<u64> = ids.iter().copied().collect();
        let filter = |ids: &[u64]| {
            let markers = vec!["?"; ids.len()].join(",");
            let mut args = vec![device_hex.clone().into()];
            args.extend(ids.iter().map(|id| murmur::Value::Text(id.to_string())));
            (format!("device=? AND id IN ({markers})"), args)
        };
        // The usual ACK is where the device fetches, which holds the rows: read only the routing columns there in one
        // query a table so the whole ACK lands in a single delete_stray_many call for each.
        let mut rows: Vec<(&str, String, AckRow)> = Vec::new();
        {
            let (predicate, args) = filter(ids);
            let conn = self.conn();
            for table in tables {
                let sql = format!(
                    "SELECT id,to_node,from_node,device,received_at FROM {table} WHERE {predicate} AND {}",
                    undeleted_in(table)
                );
                let mut stmt = conn.prepare_cached(&sql)?;
                let found = stmt.query_map(rusqlite::params_from_iter(&args), |r| {
                    let row =
                        AckRow { to_node: r.get(1)?, from_node: r.get(2)?, device: r.get(3)?, received_at: r.get(4)? };
                    Ok((*table, r.get(0)?, row))
                })?;
                rows.extend(found.collect::<rusqlite::Result<Vec<_>>>()?);
            }
        }
        for (_, id, _) in &rows {
            missing.remove(&id.parse().map_err(sql_err)?);
        }
        if !missing.is_empty() {
            // Remote query results include envelopes. Bound their memory even on a maximum-size ACK.
            let missing_all: Vec<u64> = missing.into_iter().collect();
            for page in missing_all.chunks(32) {
                let mut still_missing: std::collections::BTreeSet<u64> = page.iter().copied().collect();
                let (predicate, args) = filter(page);
                let mut unsure = false;
                let nodes = if tables.len() > 1 { store.group_nodes() } else { Vec::new() };
                for table in tables {
                    // Of messages to several accounts only the members that have the table are asked: no other was
                    // ever given one.
                    let hints: Vec<&str> = match *table {
                        "message" => Vec::new(),
                        _ => nodes.iter().map(String::as_str).collect(),
                    };
                    match store.handle.query_stray(table, &predicate, &args, "id", page.len(), &hints).await {
                        Ok(found) => {
                            for row in found.rows {
                                still_missing.remove(&row.id.parse().map_err(sql_err)?);
                                rows.push((table, row.id, serde_json::from_str(&row.value).map_err(sql_err)?));
                            }
                            unsure |= !found.complete;
                        }
                        Err(error) => {
                            unsure = true;
                            failure.get_or_insert(sql_err(error));
                        }
                    }
                }
                done.extend(&still_missing);
                if unsure && !still_missing.is_empty() {
                    // A query that left out a member cannot tell absent from out of reach. A point read can: it
                    // finds the row or its tombstone wherever one is held, and says so when it cannot.
                    let hints = [inbox.as_str(), home.as_str()];
                    let hints = &hints;
                    let mut each: Vec<(&'static str, &u64)> = Vec::new();
                    for id in &still_missing {
                        each.extend(tables.iter().map(|table| (*table, id)));
                    }
                    let reads = each.into_iter().map(|(table, id)| async move {
                        (table, id, store.handle.get_stray_from(table, &id.to_string(), hints).await)
                    });
                    // An id is of one table only: a word on it from either is the word on it, though the other's
                    // lookup, which never held it, cannot say so while a member is out of reach.
                    let reads = futures_util::future::join_all(reads).await;
                    let said: std::collections::HashSet<u64> =
                        reads.iter().filter(|(_, _, read)| read.is_ok()).map(|(_, id, _)| **id).collect();
                    for (table, id, read) in reads {
                        match read {
                            Ok(Some(row)) => {
                                let meta: AckRow = serde_json::from_str(&row.value).map_err(sql_err)?;
                                // Another device's envelope is not this device's to delete: done here.
                                if meta.device == device_hex {
                                    rows.push((table, id.to_string(), meta));
                                }
                            }
                            Ok(None) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(_) if said.contains(id) => {}
                            Err(error) => {
                                failure.get_or_insert(sql_err(error));
                            }
                        }
                    }
                }
            }
        }
        // One that lies in both tables for a moment (`Store::unshare`) goes from both and counts once.
        let mut counted = std::collections::HashSet::new();
        for table in INBOX_TABLES {
            let rows: Vec<_> = rows.iter().filter(|(t, _, _)| *t == table).collect();
            if rows.is_empty() {
                continue;
            }
            let holders: Vec<_> = members
                .iter()
                .filter(|m| {
                    m.name == inbox
                        || rows.iter().any(|(_, _, meta)| m.name == meta.to_node || m.name == meta.from_node)
                })
                .map(|m| m.id)
                .collect();
            let ids: Vec<_> = rows.iter().map(|(_, id, _)| id.as_str()).collect();
            let deleted = store.handle.delete_stray_many(table, &ids, &holders).await;
            for ((_, id, meta), result) in rows.iter().zip(deleted) {
                match result {
                    Ok(()) if counted.insert(id) => times.push(meta.received_at),
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        failure.get_or_insert(sql_err(error));
                    }
                }
            }
        }
        // Handed out all the same: a member that was down when they were deleted has a copy still.
        done.retain(|id| !rows.iter().any(|(_, row, _)| *row == id.to_string()));
        for page in done.chunks(128) {
            for table in tables {
                let left = store.copies_left(table, &device_hex, page).await;
                let left: Vec<String> = left.iter().map(u64::to_string).collect();
                if !left.is_empty() {
                    let left: Vec<&str> = left.iter().map(String::as_str).collect();
                    let everyone: Vec<u64> = store.having(table).iter().map(|m| m.id).collect();
                    store.handle.delete_stray_many(table, &left, &everyone).await;
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(times),
        }
    }
}

impl Store {
    /// Deletes the envelopes of retired devices that every reachable holder has, one failed row holding up no
    /// other, and returns. What a member out of reach still holds goes in the hourly prune on that holder
    /// (`prune_local_messages` sweeps devices in `account_device_gone`), so the device's change, already
    /// committed, is not answered with a 503 its client would replay.
    pub(crate) async fn clear_device_rows(&self, devices: &[DeviceId]) -> rusqlite::Result<()> {
        let mut left = 0usize;
        let mut first_error = None;
        let tables = self.inbox_tables();
        let nodes = if tables.len() > 1 { self.group_nodes() } else { Vec::new() };
        let mut each: Vec<(&DeviceId, &'static str)> = Vec::new();
        for device in devices {
            each.extend(tables.iter().map(|table| (device, *table)));
        }
        for (device, table) in each {
            let hints: Vec<&str> = match table {
                "message" => Vec::new(),
                _ => nodes.iter().map(String::as_str).collect(),
            };
            let hints = &hints;
            let page = |after: String| async move {
                let of = [hex(device).into(), after.into()];
                let page = self.handle.query_stray(table, "device=? AND id>?", &of, "id", CLEARED, hints).await?;
                Ok((page.rows.into_iter().map(|row| row.id).collect(), page.complete))
            };
            let delete = |ids: Vec<String>| async move {
                let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
                self.handle.delete_stray_many(table, &ids, &[]).await
            };
            let (stay, why) = clear_pages(page, delete).await;
            left += stay;
            first_error = first_error.or(why);
        }
        if let Some(error) = first_error {
            eprintln!("oy: clearing retired devices' envelopes: {left} left for the hourly prune: {error}");
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Many devices moving at once: never more than `ARRIVALS`, the latest kept, and no number twice.
    #[test]
    fn arrivals_are_bounded_and_no_number_is_given_twice() {
        let mut arrivals = Arrivals::default();
        let start = Instant::now();
        let device = |n: u32| {
            let mut id = DeviceId::default();
            id[..4].copy_from_slice(&n.to_be_bytes());
            id
        };
        let mut last = 0;
        for n in 0..2 * ARRIVALS as u32 {
            let now = start + std::time::Duration::from_micros(u64::from(n));
            let (fetching, write) = arrivals.fetched(device(n), "hub-0", "hub-1", false, now);
            assert!(write && fetching.moved && fetching.arrival > last);
            last = fetching.arrival;
            assert!(arrivals.devices.len() <= ARRIVALS);
        }
        assert_eq!(arrivals.number(&device(2 * ARRIVALS as u32 - 1)), last);
        // Past their time all go at once, for the next one that comes.
        while arrivals.devices.len() < ARRIVALS {
            last += 1;
            arrivals.fetched(device(u32::MAX - last as u32), "hub-0", "hub-1", false, start);
        }
        arrivals.fetched(device(u32::MAX), "hub-0", "hub-1", false, start + 2 * INBOX_NOTE_EVERY);
        assert_eq!(arrivals.devices.len(), 1);
    }

    pub(crate) fn config(dir: &std::path::Path) -> murmur::Config {
        let mut cfg: toml::Table = toml::from_str(include_str!("../../tests/fixtures/node.toml")).unwrap();
        let node = cfg["node"].as_table_mut().unwrap();
        node.insert("id".into(), "hub-0".into());
        node.insert("listen".into(), "127.0.0.1:0".into());
        node.insert("data_dir".into(), dir.join("data").to_str().unwrap().into());
        murmur::Config::from_parts(crate::murmur::TABLES, &toml::to_string(&cfg).unwrap()).unwrap()
    }

    pub(crate) fn store(dir: &std::path::Path) -> Store {
        let store = Store::start(config(dir), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        store
    }

    /// A day of a device on long polls of 25 s: at a random one of three nodes, at most two notes an hour from all of them
    /// together; to and fro, one an hour; at one node, then for good at another, one note, at its first fetch there; and
    /// for a while at a third just before, one more, once it stayed two minutes.
    #[test]
    fn a_fetch_node_changes_once_an_hour() {
        let names = ["hub-0", "hub-1", "hub-2"];
        let day = |at: &dyn Fn(u64) -> usize| {
            let start = Instant::now();
            let (mut nodes, mut notes): ([Arrivals; 3], [InboxNotes; 3]) = Default::default();
            let (mut inbox, mut writes) = ("hub-0", Vec::new());
            for n in 0..3456 {
                let (me, now) = (at(n), start + std::time::Duration::from_secs(25 * n));
                for now in [now, now + std::time::Duration::from_millis(24_900)] {
                    let stays = nodes[me].stays(&[7; 16], start + std::time::Duration::from_secs(25 * n), now);
                    let lately = inbox != names[me] && notes[me].lately(&[7; 16], stays, now);
                    if nodes[me].fetched([7; 16], inbox, names[me], lately, now).1 {
                        (inbox, _) = (names[me], writes.push(n));
                        notes.iter_mut().for_each(|node| node.noted([7; 16], inbox, now));
                    }
                }
            }
            (inbox, writes)
        };
        // Runs at one node as chance has them: some stay there long enough by it.
        let chance = |n: u64| {
            let x = (n + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((x ^ (x >> 31)) % 3) as usize
        };
        let (_, writes) = day(&chance);
        assert!((25..=36).contains(&writes.len()), "{} notes: {writes:?}", writes.len());
        assert!(writes.windows(3).all(|three| three[2] - three[0] >= 144), "{writes:?}");
        let (_, writes) = day(&|n| n as usize % 2);
        assert!((20..=24).contains(&writes.len()), "{writes:?}");
        let (inbox, writes) = day(&|n| if n < 2000 { 0 } else { 1 + usize::from(n >= 2010) });
        assert_eq!((inbox, writes), ("hub-2", vec![2000, 2014]));
        assert_eq!(day(&|n| usize::from(n >= 2000)), ("hub-1", vec![2000]));
    }

    /// Noted here, then at another node, which goes down: here again at once, though this node noted it a moment ago.
    #[test]
    fn a_fetch_node_that_goes_down_is_replaced_at_once() {
        let (mut arrivals, start) = (Arrivals::default(), Instant::now());
        let at = |s| start + std::time::Duration::from_secs(s);
        assert!(arrivals.fetched([7; 16], "hub-0", "hub-1", false, at(0)).1);
        assert!(!arrivals.fetched([7; 16], "hub-2", "hub-1", true, at(1)).1, "noted there since");
        assert!(arrivals.fetched([7; 16], "hub-2", "hub-1", false, at(20)).1, "down");
        assert!(!arrivals.fetched([7; 16], "hub-2", "hub-1", false, at(21)).1, "on its way");
        arrivals.not_written(&[7; 16], at(20));
        assert!(arrivals.fetched([7; 16], "hub-2", "hub-1", false, at(22)).1, "it failed");
    }

    /// Another change of the device's row (a new push token) does not hold up its next move.
    #[test]
    fn only_another_fetch_node_counts_as_noted() {
        let (mut notes, start) = (InboxNotes::default(), Instant::now());
        let at = |m: u64| start + std::time::Duration::from_secs(60 * m);
        notes.noted([7; 16], "hub-0", at(0));
        notes.noted([7; 16], "hub-0", at(55));
        assert!(notes.lately(&[7; 16], false, at(59)) && !notes.lately(&[7; 16], false, at(61)));
        notes.noted([7; 16], "hub-1", at(61));
        assert!(notes.lately(&[7; 16], false, at(62)) && !notes.lately(&[7; 16], true, at(62)));
        notes.noted([7; 16], "hub-2", at(63));
        assert!(notes.lately(&[7; 16], true, at(64)), "once in the hour");
    }

    /// The others are asked only for a device whose Yos go to another node, or did until it came here a moment ago.
    #[test]
    fn only_devices_whose_yos_go_elsewhere_are_away() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE account_device(id BLOB, home_node TEXT, inbox_node TEXT)").unwrap();
        let devices = [[1u8; 16], [2; 16], [3; 16], [4; 16]];
        let [home, elsewhere, back, far] = devices;
        for (device, home, inbox) in [
            (home, "hub-0", None),
            (elsewhere, "hub-0", Some("hub-1")),
            (back, "hub-1", Some("hub-0")),
            (far, "hub-1", None),
        ] {
            conn.execute("INSERT INTO account_device VALUES(?1,?2,?3)", (&device[..], home, inbox)).unwrap();
        }
        assert_eq!(store.away(&devices, &conn).unwrap(), [elsewhere, far]);
        let (came, _) = store.arrivals.lock().unwrap().fetched(back, "hub-1", "hub-0", false, Instant::now());
        assert_eq!(store.away(&devices, &conn).unwrap(), [elsewhere, back, far], "it only just came");
        store.arrivals.lock().unwrap().caught_up(&back, Fetching { here: true, ..came });
        assert_eq!(store.away(&devices, &conn).unwrap(), [elsewhere, far], "all asked since");
    }

    thread_local!(static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });

    /// What a count of waiting envelopes cost, in SQLite's own steps: the same on any machine.
    pub(super) fn count_steps(count: &rusqlite::Statement<'_>) {
        let steps = count.reset_status(rusqlite::StatementStatus::VmStep);
        STEPS.set(STEPS.get() + steps as u64);
    }

    /// A device that never fetches again (a phone thrown away, a service's device of a node long gone) has thousands
    /// waiting. A send to its account looks at that before each delivery, and does not look each of them up.
    #[test]
    fn a_send_does_not_look_up_all_that_waits_for_a_device_that_never_fetches() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        crate::db::initialize(&store).unwrap();
        let (user, device, most) = ([9u8; 16], [7u8; 16], 5_000);
        for _ in 0..2_000 {
            let id = store.next_id(&store.read().unwrap()).unwrap();
            store.wait(store.store_envelope(id, &device, &["hub-0".to_owned()], 1_800_000_000_000, b"yo")).unwrap();
        }
        let conn = store.read().unwrap();
        conn.execute_batch(
            "CREATE TEMP TABLE account_device(id BLOB, user_id BLOB, number INTEGER, home_node TEXT, inbox_node TEXT)",
        )
        .unwrap();
        conn.execute("INSERT INTO temp.account_device VALUES(?1,?2,1,'hub-gone',NULL)", (&device[..], &user[..]))
            .unwrap();
        STEPS.set(0);
        let near = store.rooms_to_ask(&user, &[1], most, &conn).unwrap();
        assert_eq!(near.iter().map(|ask| ask.held).collect::<Vec<_>>(), [2_000]);
        // One count that looks up each of the 2,000 takes 24,000 steps; the first hundred looked up and all counted, 18,500.
        assert!(STEPS.get() < 21_000, "{} steps", STEPS.get());
    }

    fn devices_left(store: &Store) -> Vec<String> {
        let conn = store.read().unwrap();
        let mut stmt = conn.prepare("SELECT device FROM message ORDER BY device").unwrap();
        stmt.query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }

    /// Deleted envelopes that still lie in the table: nothing hands them out, they take no room in the inbox and are in
    /// no count; a start takes them out.
    #[test]
    fn collected_envelopes_are_gone_for_every_read() {
        let dir = tempfile::tempdir().unwrap();
        // The same address at both starts, as a member has.
        let listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = |wait: u64| {
            let mut config = config(dir.path());
            config.node.listen = listen;
            config.collect_deletes("message", std::time::Duration::from_secs(wait)).unwrap();
            config
        };
        let store = Store::start(config(60), None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let (device, now) = ([7u8; 16], 1_800_000_000_000u64);
        let put = |n: usize| -> Vec<u64> {
            let one = |_| {
                let id = store.next_id(&store.read().unwrap()).unwrap();
                store.wait(store.store_envelope(id, &device, &["hub-0".to_owned()], now, b"yo")).unwrap();
                id
            };
            (0..n).map(one).collect()
        };
        // The first few in a row leave at once.
        for id in put(4) {
            store.wait(store.delete_found("message", &id.to_string())).unwrap();
        }
        assert!(devices_left(&store).is_empty());
        let ids = put(5);
        for id in &ids[..3] {
            store.wait(store.delete_found("message", &id.to_string())).unwrap();
        }
        assert_eq!(devices_left(&store).len(), 5, "they still lie there");
        let conn = store.read().unwrap();
        let here: Vec<u64> = store
            .plain_here(&device, super::super::shared::ALL, 10, &conn)
            .unwrap()
            .iter()
            .map(|(id, ..)| *id)
            .collect();
        assert_eq!(here, ids[3..]);
        // The most asked for is of those that wait, not of those that lie there.
        assert_eq!(store.plain_here(&device, super::super::shared::ALL, 1, &conn).unwrap()[0].0, ids[3]);
        assert_eq!(store.message_count(&device, 10, &conn).unwrap(), 2);
        assert_eq!(store.message_count(&device, 1, &conn).unwrap(), 1);
        // For a delivery: exact near the limit and below a step; between, those that lie there too.
        assert_eq!([2, 3, 6, 10].map(|most| store.held(&device, most, &conn).unwrap()), [2, 2, 2, 2]);
        assert_eq!(store.held(&device, 11, &conn).unwrap(), 2);
        assert_eq!(store.held(&device, 12, &conn).unwrap(), 5);
        assert!(store.waits(&device, &conn).unwrap());
        // The prune does not count them either.
        assert_eq!(store.wait(store.prune_local_messages(&[], now + 1)).unwrap(), 2);
        assert_eq!(devices_left(&store).len(), 5);
        assert!(!store.waits(&device, &conn).unwrap(), "no push for those that only lie there");
        // Deleted again a second later (an ACK sent twice): done, and that row leaves with it.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        store.wait(store.delete_found("message", &ids[0].to_string())).unwrap();
        assert_eq!(devices_left(&store).len(), 4);
        drop(conn);
        drop(store);
        let store = Store::start(config(0), None, false).unwrap();
        assert!(devices_left(&store).is_empty());
    }

    /// Two hubs clear the same device (the one that took its removal, and the leader): one holder's part of a page was
    /// read before the other hub's deletes, another's after them. The page then ends past rows it does not show, for the
    /// first holder's part ended before them. They go all the same; a row whose delete fails holds up no other and is
    /// not asked for without end.
    #[tokio::test]
    async fn rows_a_page_passed_over_are_cleared_too() {
        use std::cell::{Cell, RefCell};
        for stuck in [None, Some("0150")] {
            let rows: RefCell<std::collections::BTreeSet<String>> =
                RefCell::new((0..600).map(|n| format!("{n:04}")).collect());
            let asked = Cell::new(0);
            let page = |after: String| {
                asked.set(asked.get() + 1);
                assert!(asked.get() < 40, "asked without end");
                // The first page: the late holder shows its own up to 0400, the early one's end at 0127.
                let shown = |id: &&String| asked.get() > 1 || id.as_str() < "0064" || id.as_str() >= "0336";
                let ids = rows.borrow().iter().filter(|id| **id > after).filter(shown).take(CLEARED).cloned().collect();
                std::future::ready(Ok((ids, true)))
            };
            let delete = |ids: Vec<String>| {
                let gone = ids.iter().map(|id| match Some(id.as_str()) == stuck {
                    true => Err(not_connected()),
                    false => {
                        rows.borrow_mut().remove(id);
                        Ok(())
                    }
                });
                std::future::ready(gone.collect())
            };
            let (left, why) = clear_pages(page, delete).await;
            let stay: Vec<String> = rows.borrow().iter().cloned().collect();
            assert_eq!(stay, Vec::from_iter(stuck.map(str::to_owned)));
            assert_eq!((left > 0, why.is_some()), (stuck.is_some(), stuck.is_some()));
        }
    }

    #[test]
    fn prune_sweeps_envelopes_of_devices_that_are_gone() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let (gone, kept) = ([7u8; 16], [8u8; 16]);
        let now = 1_800_000_000_000u64;
        // An envelope a lagging hub took after the device went, or one on a holder its clear did not reach.
        for device in [gone, gone, kept] {
            let id = store.next_id(&store.read().unwrap()).unwrap();
            store.wait(store.store_envelope(id, &device, &["hub-0".to_owned()], now, b"yo")).unwrap();
        }
        let retire = crate::murmur::statement("INSERT INTO account_device_gone VALUES(?1,?2)", &[&&gone[..], &now]);
        store.wait(store.execute(retire.unwrap())).unwrap();
        store.wait(store.fresh()).unwrap();
        assert_eq!(store.wait(store.prune_local_messages(&[], 0)).unwrap(), 2);
        assert_eq!(devices_left(&store), [hex(&kept)]);
        // Past the cutoff, every page goes, not only the first.
        for _ in 0..3 {
            let id = store.next_id(&store.read().unwrap()).unwrap();
            store.wait(store.store_envelope(id, &kept, &["hub-0".to_owned()], now, b"yo")).unwrap();
        }
        assert_eq!(store.wait(store.prune_local_messages(&[], now + 1)).unwrap(), 4);
        assert!(devices_left(&store).is_empty());
    }
}
