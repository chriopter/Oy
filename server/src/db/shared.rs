//! A message to several accounts, stored once (spec 3.4 "One message for several accounts"): its body in `group_body`,
//! and for each device a small row in `group_message` that names it. Only this module knows how the two lie there; the
//! rest of the hub hands in a body and rows, and gets back whole envelopes.
//!
//! What holds whatever ends in between:
//! - The body is there before its first row, and every node a row is put at was given the body (`Store::body_nodes`,
//!   `Store::row_nodes`). A row whose body is not here (it comes a moment later, Murmur put the row elsewhere, a node was
//!   lost) asks the other nodes; found nowhere, it stays, and nothing is counted as delivered.
//! - A body goes once no row names it (`Store::sweep_bodies`): never while its rows are still to come (`Placing`), and
//!   only on the word of every member.
//! - A row's id comes from the counter of `message`, so a device's envelopes of both kinds are in one order.

use super::inbox::Envelope;
use super::staged;
use crate::murmur::{sql_err, Store};
use murmur::{Row, Value};
use oyip::DeviceId;
use rusqlite::{params, Connection};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The stray table `group_body`: what a message to several accounts has once, whoever gets it.
pub(crate) const GROUP_BODY_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS group_body(id TEXT PRIMARY KEY, from_node TEXT, received_at INTEGER, body TEXT);
CREATE INDEX IF NOT EXISTS group_body_idx1 ON group_body(received_at);
";
/// The stray table `group_message`: that a device gets the message of `body`. `part` is what its account alone has of
/// it, `least` the first build of the device's platform that reads the form, as configured when it was taken.
pub(crate) const GROUP_MESSAGE_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS group_message(id TEXT PRIMARY KEY, from_node TEXT, to_node TEXT, device TEXT, received_at INTEGER, least INTEGER, body TEXT, part TEXT);
CREATE INDEX IF NOT EXISTS group_message_idx1 ON group_message(device,id);
CREATE INDEX IF NOT EXISTS group_message_idx2 ON group_message(received_at);
CREATE INDEX IF NOT EXISTS group_message_idx3 ON group_message(body);
";

/// What the other members are asked (`Node::query_stray`). Where one names its table a second time it leaves deleted rows
/// out itself: a member whose Murmur does not would answer with one.
const BY_ID: &str = "id IN (SELECT value FROM json_each(?))";
const OF_DEVICE: &str = "device=?";
const READ_BY_DEVICE: &str = "device=? AND least<=?";
/// The oldest of each device, with what it reads.
const OLDEST: &str = "id IN (SELECT (SELECT min(m.id) FROM group_message m WHERE m.device=json_extract(w.value,'$[0]')
     AND m.least<=json_extract(w.value,'$[1]') AND NOT EXISTS
     (SELECT 1 FROM records r WHERE r.id='group_message'||char(0)||m.id AND r.deleted IS NOT NULL))
     FROM json_each(?) w)";
/// One row of each body.
const NAMING: &str = "id IN (SELECT (SELECT m.id FROM group_message m WHERE m.body=w.value AND NOT EXISTS
     (SELECT 1 FROM records r WHERE r.id='group_message'||char(0)||m.id AND r.deleted IS NOT NULL)
     LIMIT 1) FROM json_each(?) w)";
const PAST: &str = "id>?";

/// The tables a device's envelopes are in: every place that counts, deletes or looks for them goes by this list.
pub(crate) const INBOX_TABLES: [&str; 2] = ["message", "group_message"];

/// What a device is handed of messages to several accounts, by the build its fetch names (`Reads::of`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Reads {
    /// The rows of `group_message` whose `least` is no higher.
    pub(crate) rows: i64,
    /// Those that were made ordinary envelopes (`Store::unshare`), which carry no `least`.
    pub(crate) made: bool,
}
pub(crate) const NONE: Reads = Reads { rows: 0, made: false };
pub(crate) const ALL: Reads = Reads { rows: i64::MAX, made: true };

impl Reads {
    /// `named`: the platform and build of the fetch. `section`: the app's (`[apps.NAME.group_send]`), if it has one here:
    /// it says which rows; without it the build is held against what was configured when each was taken. `known`: the
    /// highest first build of the platform any node was configured with (`Db::first_build`). It counts beside the
    /// section and without it; neither known, those made ordinary ones are withheld: late, not lost.
    pub(crate) fn of(section: Option<&[(String, u64)]>, named: Option<(&str, u64)>, known: Option<u64>) -> Reads {
        let Some((platform, build)) = named else { return NONE };
        let here = section.map(|first| first.iter().find(|(p, _)| p == platform).map(|(_, first)| *first));
        let rows = match here {
            Some(Some(first)) if build >= first => ALL.rows,
            Some(_) => NONE.rows,
            None => i64::try_from(build).unwrap_or(NEVER).min(NEVER - 1),
        };
        let first = match here {
            Some(None) => None,
            Some(Some(here)) => Some(known.map_or(here, |known| known.max(here))),
            None => known,
        };
        Reads { rows, made: first.is_some_and(|first| build >= first) }
    }

    /// Whether this reads all that `other` does.
    pub(crate) fn covers(&self, other: &Reads) -> bool {
        self.rows >= other.rows && (self.made || !other.made)
    }
}

/// SQL over `message`: no envelope made of a message to several accounts, by its first byte (0x22), which in base64 is
/// `I` and one of `g` to `v`.
macro_rules! not_made {
    ($envelope:literal) => {
        concat!("substr(", $envelope, ",1,2) NOT BETWEEN 'Ig' AND 'Iv'")
    };
}
pub(crate) use not_made;
/// `least` of a device no build of whose platform reads the form.
pub(crate) const NEVER: i64 = i64::MAX - 1;

/// How long another node has to answer with bodies, and how long one found nowhere is not asked for again.
const BODY_WAIT: Duration = Duration::from_secs(1);
const BODY_REST: Duration = Duration::from_secs(5);
/// The most rows without their body one fetch looks for: they never fill its page.
const LACKING: usize = 64;
/// How long the list of members that have these tables counts (`Store::group_nodes`).
const NODES_FOR: Duration = Duration::from_secs(2);
/// A body is any holder's to sweep once it is so old: nothing of it is under way at the node that took it, which may be
/// gone, or have lost its copy.
const ORPHANED_MS: u64 = 3_600_000;
/// A row is put this long after its message was taken at most: the way back waits longer before its first pass.
pub(crate) const TAKEN_FOR: Duration = Duration::from_secs(30);
/// How many members have a row of a stray table (two nodes in two zones). Murmur confirms a put with the first.
const COPIES: usize = 2;
/// How long the way back waits for the second copy of what it put, and of how many it asks at once: the answers bring
/// the whole envelopes.
const COPIED_WAIT: Duration = Duration::from_secs(5);
const COPIED_AT_ONCE: usize = 32;

/// SQL: no delete holds for this row of `table` (`inbox::undeleted!`, for a table named at run time).
pub(crate) fn undeleted_in(table: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM stray.records r WHERE r.id='{table}'||char(0)||{table}.id AND r.deleted IS NOT NULL)"
    )
}

/// What of these messages lies at this node (`Store::remains`): rows and bodies that wait, deleted ones, and the hours
/// until the last of those is a day old.
pub(crate) struct Remains {
    pub(crate) waiting: u64,
    pub(crate) deleted: u64,
    pub(crate) hours: u64,
}

/// What this module keeps in memory.
#[derive(Default)]
pub(crate) struct Sharing {
    /// Bodies whose rows are still being put.
    placing: Arc<Mutex<HashSet<u64>>>,
    /// Bodies asked for and found nowhere, and when.
    missed: Mutex<HashMap<u64, Instant>>,
    nodes: Mutex<Option<(Instant, Vec<String>)>>,
    /// By app and platform the first build that reads them (db/first_build.rs).
    pub(super) first: std::sync::RwLock<HashMap<(String, String), u64>>,
    /// Whether there can be any at all (db/first_build.rs).
    pub(crate) look: super::first_build::Look,
    /// This node is on its way back to a release before (`Hub::go_back`): until its next start it says so.
    back: std::sync::atomic::AtomicBool,
    /// Once it is: when each hub of an earlier build with them had said its level (`Store::unheard`).
    stopped: Mutex<Option<HashMap<String, i64>>>,
}

impl Sharing {
    pub(crate) fn go_back(&self) {
        self.back.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn going_back(&self) -> bool {
        self.back.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// While it lives, the rows of a body are being put: nobody sweeps it.
pub(crate) struct Placing(Arc<Mutex<HashSet<u64>>>, u64);

impl Drop for Placing {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.1);
    }
}

/// A body as stored (`Store::put_body`): what its rows are put with.
pub(crate) struct Body {
    id: u64,
    nodes: Vec<String>,
    taken: Instant,
    _placing: Placing,
}

/// A row whose body is not here.
#[derive(Clone, Debug)]
pub(crate) struct Lacking {
    pub id: u64,
    body: u64,
    part: String,
    at: u64,
}

#[derive(Deserialize)]
struct RowOf {
    from_node: String,
    to_node: String,
    device: String,
    received_at: u64,
    least: i64,
    body: String,
    part: String,
}

/// What waits, for `oy status`: by member the rows the way back would make ordinary envelopes (none: it does not say) and
/// those it keeps (`Store::unshare`); and the bodies here.
pub(crate) struct Left {
    pub rows: BTreeMap<String, Option<usize>>,
    pub kept: BTreeMap<String, usize>,
    pub bodies: Option<u64>,
}

/// One pass of the way back: rows made ordinary envelopes, kept for devices whose app does not read them, those that
/// could not be made one this time with the last reason, those that were gone before their turn (acknowledged, or
/// made one by another node), and copies a node still had of deleted ones (`Store::end_hidden`; looked for only once
/// there is nothing else).
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Pass {
    pub made: usize,
    pub kept: usize,
    pub stay: usize,
    pub gone: usize,
    pub hidden: usize,
    pub why: String,
}

impl Pass {
    fn stays(&mut self, rows: usize, why: impl Into<String>) {
        if rows > 0 {
            self.stay += rows;
            self.why = why.into();
        }
    }
}

#[derive(Deserialize)]
struct BodyOf {
    body: String,
}

/// The envelope a device gets: libsignal's received message (`KEPT_ONCE`, its account's part, the body all share).
fn envelope(part: &str, body: &[u8]) -> rusqlite::Result<Vec<u8>> {
    let part = oyip::unb64(part).map_err(sql_err)?;
    let mut whole = Vec::with_capacity(1 + part.len() + body.len());
    whole.push(oyip::seal::envelope::KEPT_ONCE);
    whole.extend_from_slice(&part);
    whole.extend_from_slice(body);
    Ok(whole)
}

fn number(id: &str) -> rusqlite::Result<u64> {
    id.parse().map_err(sql_err)
}

impl Store {
    // ---- taking one ----

    /// The nodes a body goes to: this one, where the devices fetch, and one in another zone if those are all in one
    /// (the redundancy of a stray table: two nodes in two zones). Named, so that its rows can be put at the same ones.
    fn body_nodes(&self, id: u64, inboxes: &BTreeSet<String>) -> Vec<String> {
        use sha2::{Digest, Sha256};
        let members: Vec<_> = self.handle.members().into_iter().filter(|m| !m.retired).collect();
        let me = self.node_id();
        let zone = |name: &str| members.iter().find(|m| m.name == name).map(|m| m.zone.clone());
        let mut nodes = vec![me.to_owned()];
        nodes.extend(inboxes.iter().filter(|n| *n != me && members.iter().any(|m| m.name == **n)).cloned());
        if nodes.iter().all(|n| zone(n) == zone(me)) {
            let rank = |name: &str| Sha256::new().chain_update(id.to_be_bytes()).chain_update(name).finalize();
            let spare = members
                .iter()
                .filter(|m| {
                    m.live && !nodes.contains(&m.name) && (Some(&m.zone) != zone(me).as_ref() || nodes.len() < 2)
                })
                .max_by_key(|m| (Some(&m.zone) != zone(me).as_ref(), rank(&m.name)));
            nodes.extend(spare.map(|m| m.name.clone()));
        }
        nodes
    }

    /// The nodes a row goes to, all among its body's: this one, where the device fetches (`inbox`; not one it only just
    /// moved to: a fetch there asks the others), and one in another zone if the two are in one.
    fn row_nodes(&self, body: &Body, inbox: &str) -> Vec<String> {
        let members = self.handle.members();
        let zone = |name: &str| members.iter().find(|m| m.name == name).map(|m| m.zone.clone());
        let me = self.node_id();
        let mut nodes = vec![me.to_owned()];
        nodes.extend(body.nodes.iter().find(|n| *n == inbox && *n != me).cloned());
        if nodes.iter().all(|n| zone(n) == zone(me)) {
            let far = body.nodes.iter().find(|n| zone(n) != zone(me));
            let spare = far.or_else(|| body.nodes.get(1).filter(|_| nodes.len() < 2));
            nodes.extend(spare.cloned());
        }
        nodes
    }

    /// Stores what a message has once, before any of its rows; `inboxes` are the nodes its devices fetch at. Once this
    /// returns it stands here, as an envelope of `message` does. `taken`: before it was asked whether any are taken.
    pub(crate) async fn put_body(
        &self,
        id: u64,
        inboxes: &BTreeSet<String>,
        received_at: u64,
        body: &[u8],
        taken: Instant,
    ) -> rusqlite::Result<Body> {
        staged::step(self.node_id(), "looked").await;
        self.sharing.placing.lock().unwrap_or_else(PoisonError::into_inner).insert(id);
        let placing = Placing(self.sharing.placing.clone(), id);
        let nodes = self.body_nodes(id, inboxes);
        let value = serde_json::json!({"from_node":nodes[0],"received_at":received_at,"body":oyip::b64(body)});
        let at: Vec<&str> = nodes.iter().map(String::as_str).collect();
        let row = Row { id: id.to_string(), value: value.to_string(), blob: None };
        self.handle.put_stray("group_body", row, &at).await.map_err(sql_err)?;
        Ok(Body { id, nodes, taken, _placing: placing })
    }

    /// Stores that `device`, which fetches at `inbox`, gets `body`, with what its account alone has of it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn put_shared(
        &self,
        id: u64,
        device: &DeviceId,
        inbox: &str,
        received_at: u64,
        least: i64,
        body: &Body,
        part: &[u8],
    ) -> rusqlite::Result<()> {
        // Told "later", its sender sends it again.
        let late = || match body.taken.elapsed() > TAKEN_FOR {
            true => Err(sql_err(std::io::Error::new(std::io::ErrorKind::TimedOut, "taken too long ago"))),
            false => Ok(()),
        };
        late()?;
        let nodes = self.row_nodes(body, inbox);
        let value = serde_json::json!({
            "from_node": nodes[0], "to_node": nodes.get(1).unwrap_or(&nodes[0]), "device": crate::blobs::hex(device),
            "received_at": received_at, "least": least, "body": body.id.to_string(), "part": oyip::b64(part),
        });
        let at: Vec<&str> = nodes.iter().map(String::as_str).collect();
        let row = Row { id: id.to_string(), value: value.to_string(), blob: None };
        staged::step(self.node_id(), "taken").await;
        self.handle.put_stray("group_message", row, &at).await.map_err(sql_err)?;
        // The hub may have stood still since the look above, and the way back be over: the row goes, or, if that fails,
        // is one its sender sends again all the same.
        let late = late();
        if late.is_err() {
            self.delete_found("group_message", &id.to_string()).await?;
        }
        late
    }

    // ---- handing it out ----

    /// The device's envelopes of this kind held here, oldest first, at most `most`; and the rows whose body is not here,
    /// for `with_bodies`.
    pub(crate) fn shared_here(
        &self,
        device: &DeviceId,
        reads: Reads,
        most: usize,
        ro: &Connection,
    ) -> rusqlite::Result<(Vec<Envelope>, Vec<Lacking>)> {
        let (mut whole, mut lacking) = (Vec::new(), Vec::new());
        if reads.rows == NONE.rows || !self.looks() {
            return Ok((whole, lacking));
        }
        let mut rows = ro.prepare_cached(&format!(
            "SELECT id,body,part,received_at FROM stray.group_message WHERE device=?1 AND least<=?2 AND {}
             ORDER BY CAST(id AS INTEGER)",
            undeleted_in("group_message")
        ))?;
        let mut rows = rows.query(params![crate::blobs::hex(device), reads.rows])?;
        while let Some(row) = rows.next()? {
            if whole.len() >= most {
                break;
            }
            let (id, body) = (number(&row.get::<_, String>(0)?)?, number(&row.get::<_, String>(1)?)?);
            let (part, at) = (row.get::<_, String>(2)?, row.get::<_, i64>(3)?.max(0) as u64);
            match body_here(body, ro)? {
                Some(body) => whole.push((id, envelope(&part, &body)?, at)),
                None if lacking.len() < LACKING => lacking.push(Lacking { id, body, part, at }),
                None => {}
            }
        }
        Ok((whole, lacking))
    }

    /// `rows` with their bodies, from whichever node has them; and whether that is all of them.
    pub(crate) async fn with_bodies(&self, rows: Vec<Lacking>) -> rusqlite::Result<(Vec<Envelope>, bool)> {
        if rows.is_empty() {
            return Ok((Vec::new(), true));
        }
        let bodies = self.bodies(rows.iter().map(|row| row.body).collect()).await;
        let (mut whole, all) = (Vec::with_capacity(rows.len()), rows.len());
        for row in rows {
            if let Some(body) = bodies.get(&row.body) {
                whole.push((row.id, envelope(&row.part, body)?, row.at));
            }
        }
        let complete = whole.len() == all;
        Ok((whole, complete))
    }

    /// Those of the bodies any node has: this one's, else the others', all asked at once. One found nowhere is not asked
    /// for again for a moment (`BODY_REST`): its row may be fetched many times until it comes.
    async fn bodies(&self, mut wanted: BTreeSet<u64>) -> HashMap<u64, Vec<u8>> {
        let mut found = HashMap::new();
        let me = [self.node_id().to_owned()];
        self.ask_bodies(&me, &mut wanted, &mut found).await;
        {
            let missed = self.sharing.missed.lock().unwrap_or_else(PoisonError::into_inner);
            wanted.retain(|id| missed.get(id).is_none_or(|at| at.elapsed() >= BODY_REST));
        }
        if !wanted.is_empty() {
            let others: Vec<String> = self.group_nodes().into_iter().filter(|n| *n != me[0]).collect();
            self.ask_bodies(&others, &mut wanted, &mut found).await;
            let mut missed = self.sharing.missed.lock().unwrap_or_else(PoisonError::into_inner);
            missed.retain(|_, at| at.elapsed() < BODY_REST);
            missed.extend(wanted.iter().map(|id| (*id, Instant::now())));
        }
        found
    }

    /// Asks `nodes` for the bodies of `wanted`: what one has moves to `found`.
    async fn ask_bodies(&self, nodes: &[String], wanted: &mut BTreeSet<u64>, found: &mut HashMap<u64, Vec<u8>>) {
        let ids = serde_json::json!(wanted.iter().map(u64::to_string).collect::<Vec<_>>()).to_string();
        let (params, most) = ([Value::Text(ids)], wanted.len());
        let asks = nodes.iter().map(|node| {
            let params = &params;
            async move {
                let hint = [node.as_str()];
                let page = self.handle.query_stray("group_body", BY_ID, params, "id", most, &hint);
                match tokio::time::timeout(BODY_WAIT, page).await {
                    Ok(Ok(page)) => page.rows,
                    _ => Vec::new(),
                }
            }
        });
        for row in futures_util::future::join_all(asks).await.into_iter().flatten() {
            let Ok(id) = row.id.parse::<u64>() else { continue };
            let body = serde_json::from_str::<BodyOf>(&row.value).ok().and_then(|b| oyip::unb64(&b.body).ok());
            if let Some(body) = body.filter(|_| wanted.remove(&id)) {
                found.insert(id, body);
            }
        }
    }

    /// The device's envelopes of this kind the other members hold and `here` does not have, oldest first; and whether
    /// that is all of them: every member answered, each row with its body.
    pub(crate) async fn shared_elsewhere(
        &self,
        device: &DeviceId,
        reads: Reads,
        most: usize,
        here: &HashSet<u64>,
        wait: Duration,
    ) -> rusqlite::Result<(Vec<Envelope>, bool)> {
        if reads.rows == NONE.rows || !self.looks() {
            return Ok((Vec::new(), true));
        }
        let params = [Value::Text(crate::blobs::hex(device)), Value::Integer(reads.rows)];
        let others: Vec<String> = self.group_nodes().into_iter().filter(|n| n != self.node_id()).collect();
        let asks = others.iter().map(|name| {
            let params = &params;
            async move {
                let hint = [name.as_str()];
                let (order, most) = ("CAST(id AS INTEGER)", most + here.len());
                let page = self.handle.query_stray("group_message", READ_BY_DEVICE, params, order, most, &hint);
                match tokio::time::timeout(wait, page).await {
                    Ok(Ok(page)) => (page.rows, page.complete),
                    _ => (Vec::new(), false),
                }
            }
        });
        let answers = futures_util::future::join_all(asks).await;
        let whole = answers.iter().all(|(_, complete)| *complete);
        let answered = answers.into_iter().flat_map(|(rows, _)| rows).map(|row| lacking(&row));
        let (living, all) = self.living(answered.collect::<rusqlite::Result<_>>()?)?;
        let whole = whole && all;
        let mut rows = BTreeMap::new();
        for (_, row) in living {
            if !here.contains(&row.id) {
                rows.insert(row.id, row);
            }
        }
        let full = rows.len() > most;
        let (found, complete) = self.with_bodies(rows.into_values().take(most).collect()).await?;
        Ok((found, whole && complete && !full))
    }

    /// The oldest envelope of this kind `node` holds for each of `devices`, with what each reads (`Store::held_at`).
    pub(crate) async fn shared_held_at(
        &self,
        node: &str,
        devices: &[(DeviceId, Reads)],
        most: usize,
    ) -> Option<(Vec<(DeviceId, Envelope)>, bool)> {
        let devices: Vec<_> = devices
            .iter()
            .filter(|(_, reads)| reads.rows != NONE.rows)
            .map(|(d, reads)| (crate::blobs::hex(d), reads.rows))
            .collect();
        if devices.is_empty() || !self.looks() || !self.group_nodes().iter().any(|n| n == node) {
            return Some((Vec::new(), true));
        }
        let (params, hint) = ([Value::Text(serde_json::json!(devices).to_string())], [node]);
        let page = self.handle.query_stray("group_message", OLDEST, &params, "id", most, &hint).await.ok()?;
        let whole = page.complete && page.rows.len() < most;
        if page.rows.is_empty() && !page.complete {
            return None;
        }
        let (rows, all) = self.living(page.rows.iter().filter_map(|row| lacking(row).ok()).collect()).ok()?;
        let whole = whole && all;
        let whose: HashMap<u64, DeviceId> = rows.iter().map(|(device, row)| (row.id, *device)).collect();
        let (found, complete) = self.with_bodies(rows.into_iter().map(|(_, row)| row).collect()).await.ok()?;
        Some((found.into_iter().map(|e| (whose[&e.0], e)).collect(), whole && complete))
    }

    /// Other members' `rows` but for those this node knows to be deleted, which it has deleted there: a member that was
    /// down then came back with them (`Db::deleted_here`, the same for `message`). And whether that is all of them: one
    /// left out may have taken the place of another. One made an ordinary envelope and acknowledged as that is deleted.
    fn living(&self, mut rows: Vec<(DeviceId, Lacking)>) -> rusqlite::Result<(Vec<(DeviceId, Lacking)>, bool)> {
        if rows.is_empty() {
            return Ok((rows, true));
        }
        let mut gone = Vec::new();
        {
            let ordinary = self.gone_here(rows.iter().map(|(_, row)| row.id))?;
            let conn = self.read()?;
            let mut deleted = conn
                .prepare("SELECT 1 FROM stray.records WHERE id='group_message'||char(0)||?1 AND deleted IS NOT NULL")?;
            for (_, row) in &rows {
                if ordinary.contains(&row.id) || deleted.exists([row.id.to_string()])? {
                    gone.push(row.id);
                }
            }
        }
        if gone.is_empty() {
            return Ok((rows, true));
        }
        rows.retain(|(_, row)| !gone.contains(&row.id));
        self.delete_again("group_message", gone);
        Ok((rows, false))
    }

    /// How many rows `node` holds for the device, up to `most`; none if it does not say.
    pub(crate) async fn shared_count_at(&self, device: &DeviceId, node: &str, most: u32) -> Option<u32> {
        if !self.looks() || !self.group_nodes().iter().any(|n| n == node) {
            return Some(0);
        }
        let (device, hint) = ([Value::Text(crate::blobs::hex(device))], [node]);
        let page = self.handle.query_stray("group_message", OF_DEVICE, &device, "id", most as usize, &hint);
        page.await.ok().filter(|page| page.complete || !page.rows.is_empty()).map(|page| page.rows.len() as u32)
    }

    /// The devices with a row here that names the body `id`, and what each has to read for it: it just came
    /// (`Hub::wake_inserted`).
    pub(crate) fn waiting_for_body(&self, id: &str, ro: &Connection) -> rusqlite::Result<Vec<(DeviceId, i64)>> {
        let mut stmt = ro.prepare_cached("SELECT device,least FROM stray.group_message WHERE body=?1")?;
        let rows = stmt.query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))?;
        let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().filter_map(|(device, least)| Some((crate::blobs::unhex(&device)?, least))).collect())
    }

    /// Whether there can be a message to several accounts anywhere, as far as this node knows (`Look`): else nothing looks
    /// for one, here or at another node.
    pub(crate) fn looks(&self) -> bool {
        self.sharing.look.looks()
    }

    /// Whether the mesh ever had these messages switched on: at a node of it, by what each wrote then
    /// (`note_first_builds`), which stays; or this node found some. Not known: yes.
    pub(crate) fn had_group_messages(&self) -> bool {
        let sql = "SELECT EXISTS(SELECT 1 FROM group_first_build) OR EXISTS(SELECT 1 FROM group_look)";
        let written = || self.read()?.query_row(sql, [], |r| r.get::<_, bool>(0));
        self.sharing.look.known() || written().unwrap_or(true)
    }

    /// `INBOX_TABLES`, but for that of these messages where there never were any.
    pub(crate) fn inbox_tables(&self) -> &'static [&'static str] {
        if self.looks() {
            &INBOX_TABLES
        } else {
            &INBOX_TABLES[..1]
        }
    }

    /// The members that have these tables: all but those that say a level of before (`node_feature`). A query to one of
    /// them would fail as a whole, or, where it had this release once, tell of what was deleted long ago. One of this
    /// release that goes back (`Hub::go_back`) says its own level until it does: it still has what it kept. Whoever asks
    /// others for these messages goes by it.
    pub(crate) fn group_nodes(&self) -> Vec<String> {
        super::inbox::note_asked("group_message", 1);
        let mut known = self.sharing.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, nodes)) = &*known {
            if at.elapsed() < NODES_FOR {
                return nodes.clone();
            }
        }
        let members = self.handle.members();
        let before = || -> rusqlite::Result<HashSet<(String, String)>> {
            let conn = self.read()?;
            let mut stmt =
                conn.prepare("SELECT node,member FROM node_feature WHERE fetch_all<?1 AND substr(node,1,1)<>'!'")?;
            let rows = stmt.query_map([super::LEVEL_GROUP_SEND], |r| Ok((r.get(0)?, r.get(1)?)))?.collect();
            rows
        };
        let before = before().unwrap_or_default();
        let has =
            |m: &murmur::Member| m.name == self.node_id() || !before.contains(&(m.name.clone(), m.id.to_string()));
        let nodes: Vec<String> = members.into_iter().filter(|m| !m.retired && has(m)).map(|m| m.name).collect();
        *known = Some((Instant::now(), nodes.clone()));
        nodes
    }

    // ---- taking it away ----

    /// Deletes the bodies no row names any more: those this node took and, with `every`, old ones of others that it
    /// holds. Not one whose rows are being put, and only if every member answers that it has no row of it: a member out
    /// of reach keeps them for the next round, which costs disk and no message. Returns how many went.
    pub(crate) async fn sweep_bodies(&self, now: u64, every: bool) -> rusqlite::Result<usize> {
        const BATCH: usize = 256;
        if !self.looks() {
            return Ok(0);
        }
        let nodes: Vec<String> = self.handle.members().into_iter().filter(|m| !m.retired).map(|m| m.name).collect();
        let mut swept = 0;
        let mut after = String::new();
        loop {
            let ids: Vec<String> = {
                let conn = self.read()?;
                let mut stmt = conn.prepare(&format!(
                    "SELECT id FROM stray.group_body WHERE id>?1 AND (from_node=?2 OR received_at<?3) AND {} AND NOT EXISTS
                     (SELECT 1 FROM stray.group_message WHERE body=group_body.id AND {}) ORDER BY id LIMIT ?4",
                    undeleted_in("group_body"),
                    undeleted_in("group_message")
                ))?;
                let old = if every { now.saturating_sub(ORPHANED_MS) as i64 } else { 0 };
                let args = params![after, self.node_id(), old, BATCH as i64];
                let ids = stmt.query_map(args, |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
                ids
            };
            let Some(last) = ids.last().cloned() else { break };
            let full = ids.len() == BATCH;
            // Read after the bodies are: one whose rows were all put since is not in it, but then the members see them.
            let placing: HashSet<u64> =
                self.sharing.placing.lock().unwrap_or_else(PoisonError::into_inner).iter().copied().collect();
            let mut free: Vec<String> =
                ids.into_iter().filter(|id| id.parse().is_ok_and(|id| !placing.contains(&id))).collect();
            if !free.is_empty() {
                let named = [Value::Text(serde_json::json!(free).to_string())];
                // Asked one by one: each member's own first row, whatever the others have. One of a release before may
                // hold rows from when it was newer, and cannot say: then none goes.
                let asks = nodes.iter().map(|node| {
                    let named = &named;
                    async move {
                        let hint = [node.as_str()];
                        self.handle.query_stray("group_message", NAMING, named, "id", BATCH + 1, &hint).await
                    }
                });
                let mut held = HashSet::new();
                for page in futures_util::future::join_all(asks).await {
                    let Ok(page) = page else { return Ok(swept) };
                    super::cleared(page.complete)?;
                    for row in page.rows {
                        held.insert(serde_json::from_str::<RowOf>(&row.value).map_err(sql_err)?.body);
                    }
                }
                free.retain(|id| !held.contains(id));
                let ids: Vec<&str> = free.iter().map(String::as_str).collect();
                for deleted in self.handle.delete_stray_many("group_body", &ids, &[]).await {
                    match deleted {
                        Ok(()) => swept += 1,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(sql_err(error)),
                    }
                }
            }
            if !full {
                break;
            }
            after = last;
        }
        Ok(swept)
    }

    /// Whether a message to several accounts waits here that a device reading `reads` is handed.
    pub(super) fn shared_waits(&self, device: &DeviceId, reads: Reads, ro: &Connection) -> rusqlite::Result<bool> {
        let sql = "SELECT EXISTS(SELECT 1 FROM stray.group_message WHERE device=?1 AND least<=?2 AND";
        ro.prepare_cached(&format!("{sql} {})", undeleted_in("group_message")))?
            .query_row(params![crate::blobs::hex(device), reads.rows], |r| r.get(0))
    }

    /// What the device's app reads where no request is there to name its build (a push): by what the mesh last heard of
    /// it. Not known: all, for a push too many loses nothing.
    pub(super) fn reads_known(&self, device: &DeviceId, conn: &Connection) -> rusqlite::Result<Reads> {
        use rusqlite::OptionalExtension;
        let sql = "SELECT s.app,a.app FROM account_device d JOIN account a ON a.id=d.user_id
                   LEFT JOIN device_seen s ON s.id=d.id WHERE d.id=?1";
        let Some(rows) = build_known(device, conn)? else { return Ok(ALL) };
        let told = conn.prepare_cached(sql)?.query_row([device], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let (seen, app): (Option<String>, String) = told.unwrap_or_default();
        let Some((platform, _)) = seen.as_deref().and_then(crate::config::app) else {
            return Ok(Reads { rows, made: true });
        };
        let first = self.sharing.first.read().unwrap_or_else(PoisonError::into_inner);
        let made =
            first.get(&(app, platform)).is_some_and(|first| i64::try_from(*first).is_ok_and(|first| rows >= first));
        Ok(Reads { rows, made })
    }

    /// Whether each of `rows` is one its device reads, by what the mesh last heard of its build; else it is kept on the
    /// way back (`build_known`). Not known: not read, for that loses nothing.
    fn read_by_device<'a>(&self, rows: impl Iterator<Item = &'a RowOf>) -> rusqlite::Result<Vec<bool>> {
        let conn = self.read()?;
        let mut known: HashMap<&str, i64> = HashMap::new();
        rows.map(|row| {
            if let Some(build) = known.get(row.device.as_str()) {
                return Ok(row.least <= *build);
            }
            let device = crate::blobs::unhex(&row.device).ok_or(rusqlite::Error::InvalidQuery)?;
            let build = build_known(&device, &conn)?.unwrap_or(NONE.rows);
            known.insert(&row.device, build);
            Ok(row.least <= build)
        })
        .collect()
    }

    /// How many rows each member that has these tables holds (at most `COUNTED`), and how many bodies lie here: for `oy
    /// status` and the way back.
    pub(crate) async fn shared_left(&self) -> Left {
        const COUNTED: usize = 10_000;
        let asks = self.group_nodes().into_iter().map(|node| async move {
            let hint = [node.as_str()];
            let page = self.handle.query_stray("group_message", "1", &[], "id", COUNTED, &hint);
            let page = tokio::time::timeout(Duration::from_secs(5), page).await;
            let page = page.ok().and_then(Result::ok).filter(|p| p.complete || !p.rows.is_empty());
            let read = page.and_then(|page| {
                let rows: Vec<RowOf> = page.rows.iter().filter_map(|r| serde_json::from_str(&r.value).ok()).collect();
                let read = self.read_by_device(rows.iter()).ok()?.into_iter().filter(|read| *read).count();
                Some((read, page.rows.len() - read))
            });
            (node, read)
        });
        let (mut rows, mut kept) = (BTreeMap::new(), BTreeMap::new());
        for (node, read) in futures_util::future::join_all(asks).await {
            if let Some((_, some @ 1..)) = read {
                kept.insert(node.clone(), some);
            }
            rows.insert(node, read.map(|(read, _)| read));
        }
        let sql = format!("SELECT count(*) FROM stray.group_body WHERE {}", undeleted_in("group_body"));
        let bodies = self.read().and_then(|conn| conn.query_row(&sql, [], |r| r.get::<_, i64>(0)));
        Left { rows, kept, bodies: bodies.ok().map(|n| n.max(0) as u64) }
    }

    /// What of these messages lies here, deleted ones too, which a release before could not hand over (`oy remove`).
    /// Murmur's own table is read, never written: it drops a deleted row a day after the delete, and none while a member
    /// is away, for that one may bring the row back. So none is dropped by hand either.
    pub(crate) fn remains(&self) -> rusqlite::Result<Remains> {
        const DELETED: &str = "SELECT count(*),max(deleted) FROM stray.records WHERE deleted IS NOT NULL AND
             ((id>'group_message'||char(0) AND id<'group_message'||char(1)) OR
              (id>'group_body'||char(0) AND id<'group_body'||char(1)))";
        let conn = self.read()?;
        let (deleted, last): (i64, Option<i64>) = conn.query_row(DELETED, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut waiting = 0;
        for table in ["group_message", "group_body"] {
            let sql = format!("SELECT count(*) FROM stray.{table} WHERE {}", undeleted_in(table));
            waiting += conn.query_row(&sql, [], |r| r.get::<_, i64>(0))?;
        }
        let left = last.map_or(0, |last| (last + 24 * 3600).saturating_sub(crate::now_ms() as i64 / 1000).max(0));
        let hours = (left as u64).div_ceil(3600);
        Ok(Remains { waiting: waiting as u64, deleted: deleted as u64, hours })
    }

    /// `remains` in words, for the end of `oy group-send-back`.
    pub(crate) fn remains_said(&self) -> rusqlite::Result<String> {
        let Remains { waiting, deleted, hours } = self.remains()?;
        if waiting + deleted == 0 {
            return Ok("clear: nothing of them lies here any more".into());
        }
        let mut said = "not clear yet:".to_owned();
        if deleted > 0 {
            said += &format!(" {deleted} deleted rows lie here for {hours} h more at least");
            let away = self.handle.members().into_iter().filter(|m| !m.live).map(|m| m.name).collect::<Vec<_>>();
            if !away.is_empty() {
                said += &format!(", and none goes while {} is away", away.join(", "));
            }
            said += ";";
        }
        if waiting > 0 {
            said += &format!(
                " {waiting} rows wait here for apps that cannot read them, until their users update the app (then run this \
                 again) or the messages expire; if you cannot wait, go back all the same: they come once this release is back;"
            );
        }
        Ok(said
            + " going back now loses nothing, but this hub cannot be removed on the release before until they are gone. Ask                again any time: oy group-send-back, or oy status --json (group_send.remains), at every hub")
    }

    /// One pass of the way back: every row the members hold becomes an ordinary one of `message` with the whole
    /// envelope, the same id and the same time, which a release before hands out. The envelope is at two members before
    /// its row goes: what ends in between leaves both, one to whoever fetches since their id is one
    /// (`Store::fetch_here`), and the next pass ends it. Nothing here deletes an ordinary envelope: of two nodes at it
    /// at once, one finds the row gone and cannot tell whether it was acknowledged. An error if not every member
    /// answered.
    ///
    /// One whose device is not known to read it stays as it is: a release before would hand the envelope to any build,
    /// and an app that cannot open one drops and acknowledges it. A release before leaves both tables alone; the next one
    /// that has them hands it out once the device's app reads it.
    pub(crate) async fn unshare(&self) -> rusqlite::Result<Pass> {
        const PAGE: usize = 128;
        let mut pass = Pass::default();
        let mut after = String::new();
        loop {
            let nodes = self.group_nodes();
            let hints: Vec<&str> = nodes.iter().map(String::as_str).collect();
            let from = [Value::Text(after.clone())];
            let page = self.handle.query_stray("group_message", PAST, &from, "id", PAGE, &hints).await;
            let page = page.map_err(sql_err)?;
            staged::note(self.node_id(), "-", || format!("page {} {}", page.rows.len(), page.complete));
            super::cleared(page.complete)?;
            let Some(last) = page.rows.last().map(|row| row.id.clone()) else {
                if pass.made + pass.stay + pass.gone == 0 {
                    pass.hidden = self.end_hidden().await?;
                }
                return Ok(pass);
            };
            let read = |row: &Row| serde_json::from_str::<RowOf>(&row.value).map_err(sql_err);
            let rows =
                page.rows.iter().map(|row| Ok((row.id.as_str(), read(row)?))).collect::<rusqlite::Result<Vec<_>>>()?;
            let all = rows.len();
            let readable = self.read_by_device(rows.iter().map(|(_, row)| row))?;
            let rows: Vec<_> = rows.into_iter().zip(readable).filter_map(|(row, read)| read.then_some(row)).collect();
            pass.kept += all - rows.len();
            self.kept_stays(&page.rows, &rows, &mut pass).await;
            let bodies =
                self.bodies(rows.iter().map(|(_, row)| number(&row.body)).collect::<rusqlite::Result<_>>()?).await;
            let mut put = Vec::new();
            for (id, row) in rows {
                // Without its body it stays, and with it the way back is not free: asked again with the next pass.
                let Some(body) = bodies.get(&number(&row.body)?) else {
                    pass.stays(1, "their body is at no node that answers");
                    continue;
                };
                match self.put_ordinary(id, &row, &envelope(&row.part, body)?).await {
                    Ok(true) => put.push(id),
                    Ok(false) => pass.gone += 1,
                    Err(error) => {
                        eprintln!("oy: a waiting message to several accounts stays for the next pass: {error}");
                        pass.stays(1, error.to_string());
                    }
                }
            }
            for ids in put.chunks(COPIED_AT_ONCE) {
                let (copied, short) = self.copied("message", ids).await;
                pass.stays(short, "their envelopes are not at two nodes yet");
                pass.gone += ids.len() - copied.len() - short;
                for id in copied {
                    staged::step(self.node_id(), "found").await;
                    staged::step(self.node_id(), "during").await;
                    match self.delete_found("group_message", &id).await {
                        Ok(()) => {
                            pass.made += 1;
                            staged::note(self.node_id(), &id, || "row deleted".to_owned());
                            staged::step(self.node_id(), "deleted").await;
                        }
                        Err(error) => pass.stays(1, error.to_string()),
                    }
                }
            }
            after = last;
        }
    }

    /// Deletes once more what a node still has although another knows that it is deleted, and says how many. A delete goes
    /// to the others first: a node that ends before its own is written has the row still, and no query to all of them
    /// tells of it. It would be handed out again once the word of the delete is gone, which Murmur drops after a day, and
    /// a release before in between does not mend it. Asked of each node by itself, a release before with these tables too.
    async fn end_hidden(&self) -> rusqlite::Result<usize> {
        const PAGE: usize = 128;
        let has = self.group_nodes();
        let members = self.handle.members().into_iter().filter(|m| !m.retired && (m.live || has.contains(&m.name)));
        let mut hidden = 0;
        for (node, id) in members.map(|m| (m.name, m.id)) {
            let silent =
                |why: String| sql_err(std::io::Error::other(format!("{node} does not say what it still has ({why})")));
            let alone = [node.as_str()];
            let mut all: Vec<&str> = has.iter().map(String::as_str).filter(|n| *n != node).collect();
            all.push(&node);
            let mut after = String::new();
            loop {
                let from = [Value::Text(after)];
                let page = match self.handle.query_stray("group_message", PAST, &from, "id", PAGE, &alone).await {
                    Err(error) if !has.contains(&node) && error.to_string().contains("no such table") => break,
                    page => page.map_err(|e| silent(e.to_string()))?,
                };
                super::cleared(page.complete).map_err(|e| silent(e.to_string()))?;
                let Some(last) = page.rows.last().map(|row| row.id.clone()) else { break };
                let ask = async |ids: BTreeSet<String>, of: &[&str]| -> rusqlite::Result<BTreeSet<String>> {
                    let wanted = [Value::Text(serde_json::json!(ids).to_string())];
                    let page = self.handle.query_stray("group_message", BY_ID, &wanted, "id", PAGE, of).await;
                    let page = page.map_err(|e| silent(e.to_string()))?;
                    super::cleared(page.complete).map_err(|e| silent(e.to_string()))?;
                    Ok(page.rows.into_iter().map(|row| row.id).collect())
                };
                let there: BTreeSet<String> = page.rows.into_iter().map(|row| row.id).collect();
                let known = ask(there.clone(), &all).await?;
                let missing: BTreeSet<String> = there.difference(&known).cloned().collect();
                if !missing.is_empty() {
                    // This node had it before and after it was asked with the others: so one of them knows of a delete.
                    // Else it may have gone from one node to another meanwhile.
                    for row in ask(missing, &alone).await? {
                        hidden += 1;
                        staged::note(self.node_id(), &row, || format!("hidden at {node}"));
                        self.handle.delete_stray_on("group_message", &row, &[id]).await.map_err(sql_err)?;
                    }
                }
                after = last;
            }
        }
        Ok(hidden)
    }

    /// Puts the ordinary envelope of a row that is still there: whether it lies now, by this put or one before. Not if
    /// its device had it, whose delete holds for the id: then the row goes as well.
    async fn put_ordinary(&self, id: &str, of: &RowOf, envelope: &[u8]) -> rusqlite::Result<bool> {
        // The same bytes and nodes from whichever node does it, whatever members it knows: two at once put one row, and
        // its one delete holds for both. A node that is retired or gone names its heir, or another takes its place.
        let value = serde_json::json!({
            "from_node": of.from_node, "to_node": of.to_node, "device": of.device, "received_at": of.received_at,
            "envelope": oyip::b64(envelope),
        });
        let mut at = vec![of.from_node.as_str(), of.to_node.as_str()];
        at.dedup();
        // None: one knows of its delete, or nobody had it when asked; also a row that went from one node to another
        // meanwhile. (One that does not answer is an error, and all are asked, not only those named.) So nothing is
        // deleted for it, and it counts as open: a delete known to those the query asks is left out of the next pass.
        if self.handle.get_stray_from("group_message", id, &at).await.map_err(sql_err)?.is_none() {
            return Ok(false);
        }
        let row = Row { id: id.to_owned(), value: value.to_string(), blob: None };
        staged::step(self.node_id(), "put").await;
        let mut put = self.handle.put_stray("message", row.clone(), &at).await;
        if put.as_ref().is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) {
            // A name the mesh does not know any more: by the id, which is the same everywhere too.
            put = self.handle.put_stray("message", row, &[]).await;
        }
        staged::note(self.node_id(), id, || {
            let how = put.as_ref().map_or_else(|error| error.to_string(), |()| "ok".to_owned());
            format!("put {} {how}", at.join(","))
        });
        staged::step(self.node_id(), "asked").await;
        let Err(error) = put else { return Ok(true) };
        if error.to_string().contains("row ID already deleted") {
            self.delete_found("group_message", id).await?;
            return Ok(false);
        }
        // Put before with other nodes named (a release before went by the members it knew): there all the same.
        match self.handle.get_stray_from("message", id, &at).await.map_err(sql_err)? {
            Some(_) => Ok(true),
            None => Err(sql_err(error)),
        }
    }

    /// How many members have each of `ids` in `table`, each asked by itself; whether all answered, and how many they
    /// are. One that leaves hands its copy over: not counted.
    async fn lies_at(&self, table: &str, ids: &[&str]) -> (HashMap<String, usize>, bool, usize) {
        let nodes: Vec<String> = self.handle.members().into_iter().filter(|m| !m.retired).map(|m| m.name).collect();
        let nodes: Vec<String> = match table {
            "message" => nodes,
            _ => self.group_nodes(),
        };
        let wanted = [Value::Text(serde_json::json!(ids).to_string())];
        let asks = nodes.iter().map(|node| {
            let wanted = &wanted;
            async move {
                let hint = [node.as_str()];
                let page = self.handle.query_stray(table, BY_ID, wanted, "id", ids.len(), &hint);
                let page = tokio::time::timeout(BODY_WAIT, page).await;
                page.ok().and_then(Result::ok).filter(|page| page.complete).map(|page| page.rows)
            }
        });
        let answers = futures_util::future::join_all(asks).await;
        let all = answers.iter().all(Option::is_some);
        let mut at: HashMap<String, usize> = HashMap::new();
        for row in answers.into_iter().flatten().flatten() {
            *at.entry(row.id).or_default() += 1;
        }
        (at, all, nodes.len())
    }

    /// Those of `ids`, all put, that `COPIES` members have in `table`, and how many have fewer after `COPIED_WAIT`. The
    /// rest lies nowhere any more: acknowledged since.
    async fn copied(&self, table: &str, ids: &[&str]) -> (BTreeSet<String>, usize) {
        let (until, mut pause) = (Instant::now() + COPIED_WAIT, Duration::from_millis(20));
        loop {
            let (at, all, members) = self.lies_at(table, ids).await;
            let gone = if all { ids.len() - at.len() } else { 0 };
            let copied: BTreeSet<String> =
                at.into_iter().filter(|(_, n)| *n >= COPIES.min(members)).map(|(id, _)| id).collect();
            let short = ids.len() - gone - copied.len();
            if short == 0 || Instant::now() >= until {
                return (copied, short);
            }
            tokio::time::sleep(pause).await;
            pause *= 2;
        }
    }

    /// Whether what is kept outlasts a release before, which leaves it where it lies and mends no copy: each row and
    /// its body at two nodes. Both tables lie in `stray.db` alone, never in `append.db` (`yo_stores`).
    async fn kept_stays(&self, all: &[Row], made: &[(&str, RowOf)], pass: &mut Pass) {
        let made: HashSet<&str> = made.iter().map(|(id, _)| *id).collect();
        let kept: Vec<&Row> = all.iter().filter(|row| !made.contains(row.id.as_str())).collect();
        let bodies: BTreeSet<String> =
            kept.iter().filter_map(|row| serde_json::from_str::<RowOf>(&row.value).ok()).map(|row| row.body).collect();
        let (rows, bodies): (Vec<&str>, Vec<&str>) =
            (kept.iter().map(|row| row.id.as_str()).collect(), bodies.iter().map(String::as_str).collect());
        for (table, ids) in [("group_message", rows), ("group_body", bodies)] {
            for ids in ids.chunks(COPIED_AT_ONCE) {
                let (_, short) = self.copied(table, ids).await;
                pass.stays(short, format!("they are kept, and {table} has them at one node only"));
            }
        }
    }

    /// Who keeps the way back from its end, by name and why.
    pub(crate) async fn in_the_way(&self) -> rusqlite::Result<Vec<String>> {
        let mut why = Vec::new();
        for m in self.handle.members().into_iter().filter(|m| m.id != self.handle.id()) {
            why.extend(holds_up(&m.name, m.retired, m.live));
        }
        why.extend(self.at_a_release_before().await?);
        why.extend(self.unheard()?);
        Ok(why)
    }

    /// Members that keep waiting envelopes in `append.db`, which a release before does not open, by name; also those
    /// that left or are away. Each writes `YO_STORE` and its name with its member id before its first envelope lies
    /// there, and takes it away once that file is empty and gone. By what this node knows: ask after a read point of
    /// now (`fresh`).
    pub(crate) fn yo_stores(&self, conn: &Connection) -> rusqlite::Result<Vec<String>> {
        let mut stmt = conn.prepare_cached("SELECT member FROM node_feature WHERE substr(node,1,length(?1))=?1")?;
        let has: HashSet<String> = stmt.query_map([super::YO_STORE], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let members = self.handle.members().into_iter().filter(|m| has.contains(&m.id.to_string()));
        Ok(members.map(|m| m.name).collect())
    }

    /// An error while any member has one: what is made an ordinary envelope, or was one already, may lie there.
    pub(crate) async fn no_yo_store(&self) -> std::io::Result<()> {
        self.fresh().await.map_err(std::io::Error::other)?;
        let conn = self.read().map_err(std::io::Error::other)?;
        let hubs = self.yo_stores(&conn).map_err(std::io::Error::other)?;
        if hubs.is_empty() {
            return Ok(());
        }
        Err(std::io::Error::other(format!(
            "{} may have waiting messages in append.db, which a release before does not read: run `oy yo-store off` there and wait \
             until `oy yo-store` says it is done, then repeat this",
            hubs.join(", ")
        )))
    }

    /// Whether a member does not answer now.
    pub(crate) fn anyone_away(&self) -> bool {
        self.handle.members().iter().any(|m| m.id != self.handle.id() && !m.live)
    }

    /// Hubs that were put back to a release before group messages while rows still lay there. It answers a query from
    /// its file, which keeps the table; where there never was one it says so. What a member knows to be deleted is left
    /// out.
    async fn at_a_release_before(&self) -> rusqlite::Result<Vec<String>> {
        const MOST: usize = 1000;
        let has = self.group_nodes();
        let old = self.handle.members().into_iter().filter(|m| !m.retired && m.live && !has.contains(&m.name));
        let mut why = Vec::new();
        for m in old {
            let mut hints: Vec<&str> = has.iter().map(String::as_str).collect();
            hints.push(&m.name);
            let name = &m.name;
            match self.handle.query_stray("group_message", "1", &[], "id", MOST, &hints).await {
                Ok(page) if page.complete => {
                    let rows: Vec<RowOf> =
                        page.rows.iter().filter_map(|r| serde_json::from_str(&r.value).ok()).collect();
                    // The others' are ordinary envelopes by now, or kept: those left are there.
                    let waits = self.read_by_device(rows.iter())?.into_iter().filter(|read| *read).count();
                    if waits > 0 || page.rows.len() == MOST {
                        why.push(format!(
                            "{name} runs a release before group messages and has {waits} of them that wait (put this release \
                             on it again, then repeat)"
                        ));
                    }
                }
                Err(error) if error.to_string().contains("no such table") => {}
                _ => why.push(format!(
                    "{name} runs a release before group messages and does not say whether some wait there"
                )),
            }
        }
        Ok(why)
    }

    /// Hubs that may still take one because they have not heard of the stop. One of this release takes none without a
    /// read point asked for after it (`group_send::post_group_send`), and is through with one it took before long
    /// before the first pass (`TAKEN_FOR`). An earlier build with them looks before it asks for that point: known only
    /// once it wrote its level again since the stop, which goes through the leader, every hour and at its start. Not
    /// one that never had the section.
    fn unheard(&self) -> rusqlite::Result<Vec<String>> {
        let now = self.levels_said()?;
        let mut first = self.sharing.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        let first = first.get_or_insert_with(|| now.clone());
        let members = self.handle.members().into_iter().filter(|m| !m.retired && m.id != self.handle.id());
        let same = members.filter(|m| now.get(&m.name).is_some_and(|at| first.get(&m.name) == Some(at)));
        Ok(same
            .map(|m| {
                format!(
                    "{} runs an earlier build with group messages and may not have heard yet that none are taken (start its \
                     hub again, then repeat here)",
                    m.name
                )
            })
            .collect())
    }

    /// Of the hubs of an earlier build with these messages that ever had them configured: when each last said its
    /// level.
    fn levels_said(&self) -> rusqlite::Result<HashMap<String, i64>> {
        let conn = self.read()?;
        let mut stmt = conn.prepare(
            "SELECT node,at FROM node_feature f WHERE fetch_all>=?1 AND fetch_all<?2 AND substr(node,1,1)<>'!'
             AND EXISTS(SELECT 1 FROM group_first_build b WHERE b.node=f.node)",
        )?;
        let rows = stmt.query_map([super::LEVEL_GROUP_SEND, super::LEVEL_WAY_BACK], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    /// From here on `unheard` counts what is said: the stop is in the mesh.
    pub(crate) fn note_stop(&self) -> rusqlite::Result<()> {
        self.unheard().map(drop)
    }
}

/// Why a member keeps the way back from its end. One that left stays a member, retired and away, until it is removed,
/// and nobody else knows whether it had handed over all: Murmur tells of no difference to one that crashed in the
/// middle.
fn holds_up(name: &str, retired: bool, live: bool) -> Option<String> {
    match (retired, live) {
        (true, true) => Some(format!("{name} is leaving and still hands over (wait for its `oy leave` or `oy remove`)")),
        (true, false) => Some(format!(
            "{name} is leaving or has left, and does not answer (start its hub again, then `oy remove {name}` on the hub that \
             leads: it hands over what it still has and is off the list. Only if it cannot be started any more, and its \
             `oy leave` had ended with ok: `oy remove {name} --accept-loss`)"
        )),
        (false, false) => Some(format!("{name} is away")),
        (false, true) => None,
    }
}

/// The body `id` if it is here and no delete holds for it.
fn body_here(id: u64, ro: &Connection) -> rusqlite::Result<Option<Vec<u8>>> {
    use rusqlite::OptionalExtension;
    let sql = format!("SELECT body FROM stray.group_body WHERE id=?1 AND {}", undeleted_in("group_body"));
    let body = ro.prepare_cached(&sql)?.query_row([id.to_string()], |r| r.get::<_, String>(0)).optional()?;
    body.map(|body| oyip::unb64(&body).map_err(sql_err)).transpose()
}

/// A build the device's app is not below: its last fetch left it (`device_build`), unless it was seen with one before
/// since, at a node of a release before (`device_seen`). None: not known.
fn build_known(device: &DeviceId, conn: &Connection) -> rusqlite::Result<Option<i64>> {
    use rusqlite::OptionalExtension;
    let sql =
        "SELECT b.build,s.app FROM device_build b LEFT JOIN device_seen s ON s.id=b.device_id WHERE b.device_id=?1";
    let told = conn.prepare_cached(sql)?.query_row([device], |r| Ok((r.get(0)?, r.get::<_, Option<String>>(1)?)));
    Ok(told.optional()?.map(|(build, seen): (i64, _)| {
        let seen = seen.as_deref().and_then(crate::config::app).and_then(|(_, seen)| i64::try_from(seen).ok());
        seen.map_or(build, |seen| seen.min(build))
    }))
}

/// Each row of a snapshot's `schema` (a node's `stray.db`), in order: its id, device, whole envelope (none if its body is
/// not in the snapshot) and time. Nothing from a node that had no such tables.
pub(crate) fn each_in(
    schema: &str,
    db: &Connection,
    mut each: impl FnMut(i64, DeviceId, Option<Vec<u8>>, i64) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    let has = format!("SELECT count(*) FROM {schema}.sqlite_schema WHERE name IN ('group_message','group_body')");
    if db.query_row(&has, [], |r| r.get::<_, i64>(0))? < 2 {
        return Ok(());
    }
    let kept = |table: &str, id: &str| {
        format!("EXISTS (SELECT 1 FROM {schema}.records r WHERE r.id='{table}'||char(0)||{id} AND r.deleted IS NULL)")
    };
    let mut rows = db.prepare(&format!(
        "SELECT m.id,m.device,m.part,b.body,m.received_at FROM {schema}.group_message m
         LEFT JOIN {schema}.group_body b ON b.id=m.body AND {} WHERE {} ORDER BY CAST(m.id AS INTEGER)",
        kept("group_body", "b.id"),
        kept("group_message", "m.id")
    ))?;
    let mut rows = rows.query([])?;
    while let Some(row) = rows.next()? {
        let device = crate::blobs::unhex(&row.get::<_, String>(1)?).ok_or(rusqlite::Error::InvalidQuery)?;
        let body = row.get::<_, Option<String>>(3)?.map(|body| oyip::unb64(&body).map_err(sql_err)).transpose()?;
        let whole = body.map(|body| envelope(&row.get::<_, String>(2)?, &body)).transpose()?;
        each(number(&row.get::<_, String>(0)?)? as i64, device, whole, row.get(4)?)?;
    }
    Ok(())
}

/// A row as another node hands it over, and whose it is.
fn lacking(row: &Row) -> rusqlite::Result<(DeviceId, Lacking)> {
    let of: RowOf = serde_json::from_str(&row.value).map_err(sql_err)?;
    let device = crate::blobs::unhex(&of.device).ok_or(rusqlite::Error::InvalidQuery)?;
    Ok((device, Lacking { id: number(&row.id)?, body: number(&of.body)?, part: of.part, at: of.received_at }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::inbox::tests::{config, store};

    const ANN: DeviceId = [7; 16];
    const BEN: DeviceId = [8; 16];
    const NOW: u64 = 1_800_000_000_000;
    const PART: [u8; 48] = [4; 48];

    fn next(store: &Store) -> u64 {
        store.next_id(&store.read().unwrap()).unwrap()
    }

    fn nodes() -> BTreeSet<String> {
        ["hub-0".to_owned()].into()
    }

    fn body(store: &Store, text: &[u8]) -> Body {
        store.wait(store.put_body(next(store), &nodes(), NOW, text, Instant::now())).unwrap()
    }

    fn row(store: &Store, device: &DeviceId, body: &Body, least: i64) -> u64 {
        let id = next(store);
        store.wait(store.put_shared(id, device, "hub-0", NOW, least, body, &PART)).unwrap();
        id
    }

    fn plain(store: &Store, device: &DeviceId) -> u64 {
        let id = next(store);
        store.wait(store.store_envelope(id, device, &["hub-0".to_owned()], NOW, b"yo")).unwrap();
        id
    }

    /// What a device of build `reads` is handed, by id, and how many rows wait for their body.
    fn handed(store: &Store, device: &DeviceId, reads: Reads) -> (Vec<u64>, usize) {
        let conn = store.read().unwrap();
        let (items, lacking) = store.fetch_here(device, reads, 100, &conn).unwrap();
        (items.iter().map(|(id, ..)| *id).collect(), lacking.len())
    }

    fn count(store: &Store, device: &DeviceId) -> u32 {
        store.message_count(device, 100, &store.read().unwrap()).unwrap()
    }

    /// The bodies here that no delete holds for.
    fn bodies(store: &Store) -> u64 {
        store.wait(store.shared_left()).bodies.unwrap()
    }

    fn sweep(store: &Store, now: u64) -> usize {
        store.wait(store.sweep_bodies(now, true)).unwrap()
    }

    fn delete(store: &Store, table: &str, id: u64) {
        store.wait(store.delete_found(table, &id.to_string())).unwrap();
    }

    /// The device, in the directory, with the build its last fetch named and the app it was last seen with.
    fn builds(store: &Store, device: &DeviceId, fetched: Option<i64>, seen: Option<&str>) {
        let run = |sql, args: &[&dyn crate::murmur::Arg]| {
            store.wait(store.execute(crate::murmur::statement(sql, args).unwrap())).unwrap();
        };
        run("INSERT OR IGNORE INTO account(id,account_key,created_at) VALUES(?1,?1,0)", &[device]);
        run(
            "INSERT OR IGNORE INTO account_device(id,user_id,home_node,device_key,auth_key,push_platform,push_token,
             created_at,last_seen_at) VALUES(?1,?1,'hub-0',?1,?1,0,x'',0,0)",
            &[device],
        );
        run("DELETE FROM device_build WHERE device_id=?1", &[device]);
        run("DELETE FROM device_seen WHERE id=?1", &[device]);
        if let Some(build) = fetched {
            run("INSERT INTO device_build VALUES(?1,?2)", &[device, &build]);
        }
        if let Some(app) = seen {
            run("INSERT INTO device_seen(id,app,seen_day) VALUES(?1,?2,1)", &[device, &app]);
        }
        store.wait(store.fresh()).unwrap();
    }

    /// The way back leaves a row whose device is not known to read it, with its body: a release before would hand it to an
    /// app that drops and acknowledges it. By the older of the builds known; none known: it stays.
    #[test]
    fn a_way_back_keeps_what_its_device_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let shared = body(&store, b"shared");
        let ids = [row(&store, &ANN, &shared, 7), row(&store, &ANN, &shared, 9)];
        row(&store, &BEN, &shared, NEVER);
        let pass = |made, kept| Pass { made, kept, ..Pass::default() };
        for (fetched, seen) in [(None, None), (None, Some("ios/9")), (Some(6), Some("ios/9")), (Some(9), Some("ios/6"))]
        {
            builds(&store, &ANN, fetched, seen);
            assert_eq!(store.wait(store.unshare()).unwrap(), pass(0, 3), "{fetched:?} {seen:?}");
        }
        drop(shared);
        assert_eq!((sweep(&store, NOW + ORPHANED_MS + 1), bodies(&store)), (0, 1), "with its body");
        builds(&store, &ANN, Some(7), Some("ios/9"));
        builds(&store, &BEN, Some(i64::MAX - 2), None);
        assert_eq!(store.wait(store.unshare()).unwrap(), pass(1, 2));
        let left = store.wait(store.shared_left());
        assert_eq!((left.rows["hub-0"], left.kept["hub-0"], left.bodies), (Some(0), 2, Some(1)));
        // What was made one is still not for a build known not to read it, though it lies among the ordinary ones.
        let other = plain(&store, &ANN);
        assert_eq!(handed(&store, &ANN, NONE), (vec![other], 0));
        assert_eq!(handed(&store, &ANN, ALL), (vec![ids[0], ids[1], other], 0), "once each");
    }

    /// A node that could not say at once that an app was put back says it with its next minute: the way back makes nothing
    /// an ordinary envelope before that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_way_back_waits_for_the_builds_other_nodes_have_to_tell() {
        let dir = tempfile::tempdir().unwrap();
        let hub = crate::groups::tests::murmur_hub(dir.path());
        let store = hub.db.murm.as_ref().unwrap();
        tokio::task::block_in_place(|| {
            row(store, &ANN, &body(store, b"shared"), 7);
            builds(store, &ANN, Some(9), None);
        });
        let lower = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let sql = "UPDATE device_build SET build=5";
            store.execute(crate::murmur::statement(sql, &[]).unwrap()).await.unwrap();
        };
        let (done, ()) = tokio::join!(hub.go_back_after(Duration::from_secs(2)), lower);
        let done = done.unwrap();
        assert!(done.starts_with("ok: 0 waiting") && done.contains(" 1 kept "), "{done}");
    }

    /// With an entry of `append.db` the command begins nothing; with one written while it runs it does its work and
    /// does not say `ok:`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_way_back_has_no_end_beside_a_yo_store() {
        let dir = tempfile::tempdir().unwrap();
        let hub = crate::groups::tests::murmur_hub(dir.path());
        let store = hub.db.murm.as_ref().unwrap();
        tokio::task::block_in_place(|| {
            row(store, &ANN, &body(store, b"shared"), 7);
            builds(store, &ANN, Some(9), None);
        });
        let run = async |sql: String| {
            store.execute(crate::murmur::statement(&sql, &[]).unwrap()).await.unwrap();
        };
        let (name, me) = (store.node_id().to_owned(), store.handle.id());
        let enter = format!("INSERT INTO node_feature VALUES('{}{name}','{me}',0,1)", super::super::YO_STORE);
        run(enter.clone()).await;
        let refused = hub.go_back_after(Duration::from_secs(1)).await.unwrap_err().to_string();
        assert!(refused.starts_with(&name) && refused.contains("oy yo-store off"), "{refused}");
        assert!(!store.sharing.going_back(), "it goes on taking them");
        assert_eq!(store.shared_left().await.rows[&name], Some(1), "and the row waits as before");
        run("DELETE FROM node_feature WHERE node LIKE '!yo-store:%'".into()).await;
        let late = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            run(enter).await;
        };
        let (done, ()) = tokio::join!(hub.go_back_after(Duration::from_secs(1)), late);
        assert!(done.unwrap_err().to_string().contains("oy yo-store off"));
        assert_eq!(store.shared_left().await.rows[&name], Some(0), "all else is done");
    }

    /// How many statements SQLite runs on `conn` during `f`.
    fn statements(conn: &Connection, f: impl FnOnce()) -> usize {
        use rusqlite::ffi;
        unsafe extern "C" fn one(
            _: std::ffi::c_uint,
            n: *mut std::ffi::c_void,
            _: *mut std::ffi::c_void,
            _: *mut std::ffi::c_void,
        ) -> std::ffi::c_int {
            // SAFETY: `n` is `ran` below, there until the trace ends.
            unsafe { &*n.cast::<std::sync::atomic::AtomicUsize>() }.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            0
        }
        let ran = std::sync::atomic::AtomicUsize::new(0);
        // SAFETY: the connection is open, and the trace ends before `ran` does.
        unsafe {
            let at = std::ptr::from_ref(&ran).cast_mut().cast();
            ffi::sqlite3_trace_v2(conn.handle(), ffi::SQLITE_TRACE_STMT as _, Some(one), at);
        }
        f();
        // SAFETY: as above.
        unsafe { ffi::sqlite3_trace_v2(conn.handle(), 0, None, std::ptr::null_mut()) };
        ran.into_inner()
    }

    /// What a fetch runs of an inbox with ordinary envelopes only, for an app that reads messages to several accounts and
    /// for one that does not: as many statements as before those made ordinary ones were withheld without a section.
    #[test]
    fn a_fetch_runs_no_statement_more() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::mesh_stat::tests::mesh(dir.path());
        let store = db.murm.as_ref().unwrap();
        for _ in 0..3 {
            plain(store, &ANN);
        }
        let mut ran = Vec::new();
        for reads in [ALL, NONE] {
            let conn = store.read().unwrap();
            ran.push(statements(&conn, || {
                assert_eq!(store.fetch_here(&ANN, reads, 100, &conn).unwrap().0.len(), 3);
            }));
        }
        assert_eq!(ran, [2, 1], "`message`, and `group_message` where it is read");
    }

    /// What a fetch is handed goes by the build it names, the section and what the mesh remembers of one.
    #[test]
    fn what_was_made_an_ordinary_envelope_is_withheld_with_a_section_and_without() {
        let ios = [("ios".to_owned(), 7)];
        let (here, none) = (Some(&ios[..]), None);
        let made = |section, named, known| Reads::of(section, named, known).made;
        for (section, named, known, reads) in [
            // Without the section: by what is remembered, and withheld where nothing is.
            (none, Some(("ios", 6)), Some(7), false),
            (none, Some(("ios", 7)), Some(7), true),
            (none, Some(("ios", 9)), None, false),
            (none, Some(("android", 9)), None, false),
            (none, None, Some(7), false),
            // With it: by the higher of the two.
            (here, Some(("ios", 6)), Some(5), false),
            (here, Some(("ios", 7)), Some(5), true),
            (here, Some(("ios", 7)), None, true),
            (here, Some(("ios", 8)), Some(9), false),
            (here, Some(("ios", 9)), Some(9), true),
            (here, None, Some(7), false),
            // A platform the section does not name reads none, whatever another node says.
            (here, Some(("android", 9)), Some(5), false),
        ] {
            assert_eq!(made(section, named, known), reads, "{section:?} {named:?} {known:?}");
        }
        // The rows go as before: by the section, else by the build against what each was taken with.
        assert_eq!(Reads::of(here, Some(("ios", 7)), Some(9)), Reads { rows: ALL.rows, made: false });
        assert_eq!(Reads::of(here, Some(("ios", 6)), None), NONE);
        assert_eq!(Reads::of(none, Some(("ios", 6)), None), Reads { rows: 6, made: false });
        assert_eq!(Reads::of(none, Some(("ios", u64::MAX)), None).rows, NEVER - 1);
    }

    /// Those withheld take no place on a page and hide nothing behind them, here and where another node is asked; the
    /// query goes by the same index with them and without.
    #[test]
    fn withheld_envelopes_are_in_nobodys_way() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let mut made = Vec::new();
        for _ in 0..5 {
            let id = next(&store);
            let envelope = envelope(&oyip::b64(&PART), b"made").unwrap();
            store.wait(store.store_envelope(id, &ANN, &["hub-0".to_owned()], NOW, &envelope)).unwrap();
            made.push(id);
        }
        let (old, new) = (Reads { rows: 6, made: false }, Reads { rows: 7, made: true });
        let held = |reads| {
            let (held, whole) = store.wait(store.plain_held_at("hub-0", &[(ANN, reads), (BEN, reads)])).unwrap();
            assert!(whole);
            held.iter().map(|(_, (id, ..))| *id).collect::<Vec<_>>()
        };
        assert_eq!((handed(&store, &ANN, old), held(old)), ((Vec::new(), 0), Vec::new()));
        let yos = [plain(&store, &ANN), plain(&store, &ANN)];
        let conn = store.read().unwrap();
        let page = |reads| -> Vec<u64> {
            store.fetch_here(&ANN, reads, 2, &conn).unwrap().0.iter().map(|(id, ..)| *id).collect()
        };
        assert_eq!((page(old), held(old)), (yos.to_vec(), vec![yos[0]]));
        assert_eq!((page(new), held(new)), (made[..2].to_vec(), vec![made[0]]));
        assert_eq!(handed(&store, &ANN, new).0, [&made[..], &yos[..]].concat());
        // Every first byte there is: only the one is withheld.
        for first in 0..=u8::MAX {
            let id = next(&store);
            store.wait(store.store_envelope(id, &BEN, &["hub-0".to_owned()], NOW, &[first, 0xff, 7])).unwrap();
        }
        let kinds = |reads| store.fetch_here(&BEN, reads, 300, &store.read().unwrap()).unwrap().0;
        assert_eq!((kinds(new).len(), kinds(old).len()), (256, 255));
        assert!(kinds(old).iter().all(|(_, e, _)| e[0] != oyip::seal::envelope::KEPT_ONCE));
        let plan = |sql: &str| -> Vec<String> {
            let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let n = plan.parameter_count();
            let args = vec![rusqlite::types::Value::Integer(1); n];
            plan.query_map(rusqlite::params_from_iter(args), |r| r.get(3)).unwrap().map(Result::unwrap).collect()
        };
        let sql = crate::db::inbox::PLAIN_HERE;
        let without = sql.replacen(concat!(" AND (?3 OR ", not_made!("envelope"), ")"), "", 1);
        assert_ne!(sql, without);
        assert_eq!(plan(sql), plan(&without));
        assert!(plan(sql)[0].contains("message_idx1"), "{:?}", plan(sql));
    }

    /// Both kinds come in the order of their ids; a build that does not read the one gets the other, and what it is not
    /// handed counts against its room.
    #[test]
    fn both_kinds_come_in_one_order_and_only_to_a_build_that_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let shared = body(&store, b"shared");
        let ids =
            [plain(&store, &ANN), row(&store, &ANN, &shared, 5), plain(&store, &ANN), row(&store, &ANN, &shared, 9)];
        assert_eq!(handed(&store, &ANN, ALL), (ids.to_vec(), 0));
        assert_eq!(handed(&store, &ANN, NONE), (vec![ids[0], ids[2]], 0));
        assert_eq!(handed(&store, &ANN, Reads { rows: 5, made: true }), (vec![ids[0], ids[1], ids[2]], 0));
        assert_eq!((count(&store, &ANN), count(&store, &BEN)), (4, 0));
        let conn = store.read().unwrap();
        let (items, _) = store.fetch_here(&ANN, ALL, 2, &conn).unwrap();
        assert_eq!(
            items[1],
            (ids[1], [&[0x22][..], &PART, b"shared"].concat(), NOW),
            "whole, and no more than asked for"
        );
        assert_eq!(items.len(), 2);
        let waits = |device| store.waits(device, &store.read().unwrap()).unwrap();
        assert!(waits(&ANN) && !waits(&BEN));
        // One never handed to any build, not even to one that reads everything a configuration could name.
        row(&store, &BEN, &shared, NEVER);
        assert_eq!(handed(&store, &BEN, Reads { rows: NEVER - 1, made: true }).0.len(), 0);
        assert!(waits(&BEN), "a push for it still says something");
    }

    /// A push is for what the device's app is handed: by the build the mesh last heard of it, for a row and for one made an
    /// ordinary envelope. Not known: for any.
    #[test]
    fn no_push_is_for_what_is_withheld() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        store.sharing.first.write().unwrap().insert(("yo".into(), "ios".into()), 7);
        let shared = body(&store, b"shared");
        row(&store, &ANN, &shared, 7);
        let made = envelope(&oyip::b64(&PART), b"made").unwrap();
        store.wait(store.store_envelope(next(&store), &BEN, &["hub-0".to_owned()], NOW, &made)).unwrap();
        let waits = |device| store.waits(device, &store.read().unwrap()).unwrap();
        for device in [&ANN, &BEN] {
            assert!(waits(device), "no build known");
            for (fetched, seen, want) in [
                (None, Some("ios/6"), true),
                (Some(6), Some("ios/9"), false),
                (Some(9), Some("ios/6"), false),
                (Some(7), Some("ios/7"), true),
            ] {
                builds(&store, device, fetched, seen);
                assert_eq!(waits(device), want, "{fetched:?} {seen:?}");
            }
            builds(&store, device, Some(6), Some("ios/9"));
            plain(&store, device);
            assert!(waits(device), "an ordinary one beside it");
        }
    }

    /// A row before its body: it waits, handed out by nobody and counted, and holds up none of the others; with its body
    /// it comes, though it was asked for in vain a moment ago.
    #[test]
    fn a_row_waits_for_its_body() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let id = next(&store);
        let placing = Placing(store.sharing.placing.clone(), id);
        let late = Body { id, nodes: vec!["hub-0".into()], taken: Instant::now(), _placing: placing };
        let waits = row(&store, &ANN, &late, 1);
        let other = plain(&store, &ANN);
        assert_eq!(handed(&store, &ANN, ALL), (vec![other], 1));
        assert_eq!(count(&store, &ANN), 2);
        let lacking = store.fetch_here(&ANN, ALL, 10, &store.read().unwrap()).unwrap().1;
        assert_eq!(store.wait(store.with_bodies(lacking.clone())).unwrap(), (vec![], false), "not all of it");
        store.wait(store.put_body(id, &nodes(), NOW, b"late", Instant::now())).unwrap();
        let (found, whole) = store.wait(store.with_bodies(lacking)).unwrap();
        assert!(whole && found.len() == 1 && found[0].0 == waits && found[0].1.ends_with(b"late"));
        assert_eq!(handed(&store, &ANN, ALL), (vec![waits, other], 0));
        assert_eq!(store.waiting_for_body(&id.to_string(), &store.read().unwrap()).unwrap(), [(ANN, 1)]);
    }

    /// A body goes with its last row, not before, and not while its rows are still to come.
    #[test]
    fn a_body_goes_after_its_last_row_and_never_before_its_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let shared = body(&store, b"shared");
        assert_eq!((sweep(&store, NOW), bodies(&store)), (0, 1), "its rows are still to come");
        let (ann, ben) = (row(&store, &ANN, &shared, 1), row(&store, &BEN, &shared, 1));
        assert_eq!(sweep(&store, NOW), 0);
        drop(shared);
        assert_eq!(sweep(&store, NOW), 0, "two name it");
        delete(&store, "group_message", ann);
        assert_eq!((sweep(&store, NOW), handed(&store, &BEN, ALL)), (0, (vec![ben], 0)), "one still does");
        delete(&store, "group_message", ben);
        assert_eq!((sweep(&store, NOW), bodies(&store)), (1, 0));
        // One whose rows never came: with the next round.
        drop(body(&store, b"alone"));
        assert_eq!((sweep(&store, NOW), bodies(&store)), (1, 0));
        // One another node took, gone or without its copy: after an hour, in which its rows may still be on their way.
        let value = serde_json::json!({"from_node":"hub-9","received_at":NOW,"body":oyip::b64(b"gone")}).to_string();
        let gone = Row { id: next(&store).to_string(), value, blob: None };
        store.wait(store.handle.put_stray("group_body", gone, &["hub-0"])).unwrap();
        assert_eq!(sweep(&store, NOW + ORPHANED_MS), 0);
        assert_eq!(store.wait(store.sweep_bodies(NOW + ORPHANED_MS + 1, false)).unwrap(), 0);
        assert_eq!(sweep(&store, NOW + ORPHANED_MS + 1), 1);
    }

    /// Past its time, or with its device gone, a row goes as an envelope does, counted by its own table; its body then.
    #[test]
    fn rows_expire_and_go_with_their_device() {
        use std::sync::atomic::Ordering::Relaxed;
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let shared = body(&store, b"shared");
        row(&store, &ANN, &shared, 1);
        row(&store, &BEN, &shared, 1);
        plain(&store, &BEN);
        drop(shared);
        let gone = crate::murmur::statement("INSERT INTO account_device_gone VALUES(?1,?2)", &[&&ANN[..], &NOW]);
        store.wait(store.execute(gone.unwrap())).unwrap();
        store.wait(store.fresh()).unwrap();
        assert_eq!(store.wait(store.prune_local_messages(&[], NOW)).unwrap(), 1, "of the device that is gone");
        assert_eq!((count(&store, &ANN), count(&store, &BEN), sweep(&store, NOW)), (0, 2, 0));
        assert_eq!(store.wait(store.prune_local_messages(&[], NOW + 1)).unwrap(), 2);
        assert_eq!(store.expired.each_ref().map(|n| n.load(Relaxed)), [1, 1], "past their time, by table");
        assert_eq!((count(&store, &BEN), sweep(&store, NOW), bodies(&store)), (0, 1, 0));
        // An account deleted: every row of its devices, of both kinds, at once.
        let shared = body(&store, b"shared");
        let kept = row(&store, &BEN, &shared, 1);
        row(&store, &ANN, &shared, 1);
        plain(&store, &ANN);
        store.wait(store.clear_device_rows(&[ANN])).unwrap();
        assert_eq!((count(&store, &ANN), handed(&store, &BEN, ALL)), (0, (vec![kept], 0)));
    }

    /// What the members are asked goes by the tables' indexes, also as Murmur asks it of a table whose deletes are
    /// collected: with a view of the table's name without deleted rows, which a second look at the table reads.
    #[test]
    fn what_the_members_are_asked_goes_by_an_index() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let shared = body(&store, b"shared");
        for _ in 0..3 {
            row(&store, &ANN, &shared, 1);
        }
        let conn = Connection::open(dir.path().join("data/stray.db")).unwrap();
        let device = crate::blobs::hex(&ANN);
        let each = serde_json::json!([[device, 1]]).to_string();
        let ids = serde_json::json!([shared.id.to_string()]).to_string();
        type Asked<'a> = (&'a str, &'a str, &'a str, Vec<Value>, &'a [&'a str]);
        let asked: [Asked; 6] = [
            ("group_body", BY_ID, "id", vec![Value::Text(ids.clone())], &["(id=?)"]),
            ("group_message", OF_DEVICE, "id", vec![Value::Text(device.clone())], &["group_message_idx1 (device=?)"]),
            (
                "group_message",
                READ_BY_DEVICE,
                "CAST(id AS INTEGER)",
                vec![Value::Text(device), Value::Integer(1)],
                &["group_message_idx1 (device=?)"],
            ),
            ("group_message", OLDEST, "id", vec![Value::Text(each)], &["(id=?)", "group_message_idx1 (device=?)"]),
            ("group_message", NAMING, "id", vec![Value::Text(ids)], &["(id=?)", "group_message_idx3 (body=?)"]),
            ("group_message", PAST, "id", vec![Value::Text("0".into())], &["(id>?)"]),
        ];
        for (table, which, order, args, by) in asked {
            let live = format!(
                "NOT EXISTS(SELECT 1 FROM records WHERE records.id='{table}'||char(0)||{table}.id AND records.deleted IS NOT NULL)"
            );
            let again = format!("WITH {table} AS NOT MATERIALIZED (SELECT * FROM main.{table} WHERE {live}) ");
            for (again, and) in [(again, format!(" AND {live}")), Default::default()] {
                let sql =
                    format!("{again}SELECT id FROM main.{table} WHERE ({which}){and} ORDER BY {order}, id LIMIT 9");
                let args = || {
                    rusqlite::params_from_iter(args.iter().map(|arg| match arg {
                        Value::Integer(n) => rusqlite::types::Value::Integer(*n),
                        Value::Text(text) => rusqlite::types::Value::Text(text.clone()),
                        _ => unreachable!(),
                    }))
                };
                let found = conn.prepare(&sql).unwrap().query(args()).unwrap().next().unwrap().is_some();
                assert!(found, "{sql}");
                let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let plan = plan.query_map(args(), |r| r.get::<_, String>(3)).unwrap();
                let plan: Vec<String> = plan.collect::<rusqlite::Result<_>>().unwrap();
                for by in by {
                    assert!(plan.iter().any(|step| step.contains(by)), "{which}: {by} is not in {plan:?}");
                }
                let whole = |step: &String| {
                    step.contains("MATERIALIZE")
                        || (step.starts_with("SCAN") && !step.starts_with("SCAN w") && !step.contains("json_each"))
                };
                assert!(!plan.iter().any(whole), "{which}: {plan:?}");
            }
        }
    }

    /// Deleted rows and bodies that still lie in their tables (`collect_deletes`) are gone for every read.
    #[test]
    fn collected_rows_and_bodies_are_gone_for_every_read() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        for table in ["message", "group_message", "group_body"] {
            config.collect_deletes(table, Duration::from_secs(60)).unwrap();
        }
        let store = Store::start(config, None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let lie = |table: &str| -> i64 {
            let conn = store.read().unwrap();
            conn.query_row(&format!("SELECT count(*) FROM stray.{table}"), [], |r| r.get(0)).unwrap()
        };
        let bodies_of: Vec<Body> = (0..8).map(|_| body(&store, b"shared")).collect();
        let ids: Vec<u64> = bodies_of.iter().map(|body| row(&store, &ANN, body, 1)).collect();
        for id in &ids[..7] {
            delete(&store, "group_message", *id);
        }
        assert!(lie("group_message") > 1, "the first few leave at once, the others lie there");
        assert_eq!(handed(&store, &ANN, ALL), (vec![ids[7]], 0));
        assert_eq!(count(&store, &ANN), 1);
        assert!(store.waits(&ANN, &store.read().unwrap()).unwrap());
        let left = store.wait(store.shared_left());
        assert_eq!((left.rows["hub-0"], left.kept["hub-0"]), (Some(0), 1), "no build of its device is known");
        builds(&store, &ANN, Some(1), None);
        let left = store.wait(store.shared_left());
        assert_eq!((left.rows["hub-0"], left.kept.len()), (Some(1), 0));
        let held = store.wait(store.shared_held_at("hub-0", &[(ANN, ALL)], 10)).unwrap();
        assert!(held.1 && held.0.len() == 1 && held.0[0].1 .0 == ids[7]);
        assert_eq!(store.wait(store.shared_count_at(&ANN, "hub-0", 100)), Some(1));
        drop(bodies_of);
        assert_eq!(sweep(&store, NOW), 7, "those no row names");
        assert!(lie("group_body") > 1);
        assert_eq!((bodies(&store), sweep(&store, NOW)), (1, 0));
        assert_eq!(store.wait(store.prune_local_messages(&[], NOW + 1)).unwrap(), 1, "only what waits expires");
        assert!(!store.waits(&ANN, &store.read().unwrap()).unwrap(), "no push for what only lies there");
    }

    /// A hub of an earlier build with them that had the section: the way back is not through before it said its level
    /// again. One that never had it, or is of this release, is not waited for.
    #[test]
    fn a_hub_that_may_not_have_heard_of_the_stop_is_known() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let set = |sql: &str| store.wait(store.execute(crate::murmur::statement(sql, &[]).unwrap())).unwrap();
        set("INSERT INTO node_feature VALUES('early','7',5,100),('bare','8',5,100),('late','9',6,100)");
        set("INSERT INTO group_first_build VALUES('yo','ios','early',7),('yo','ios','late',7)");
        assert_eq!(store.levels_said().unwrap(), HashMap::from([("early".to_owned(), 100)]));
        store.note_stop().unwrap();
        assert!(store.unheard().unwrap().is_empty(), "no member is one");
        assert_eq!(store.sharing.stopped.lock().unwrap().as_ref().unwrap()["early"], 100, "as it was at the stop");
        set("UPDATE node_feature SET at=200 WHERE node='early'");
        store.note_stop().unwrap();
        assert_eq!(store.sharing.stopped.lock().unwrap().as_ref().unwrap()["early"], 100, "a repeat goes by the first");
    }

    /// A member with waiting envelopes in `append.db` is known by its row, one that is no member any more is not asked;
    /// it is a node of no older release for it; and the way back begins with nothing while there is one.
    #[test]
    fn a_member_with_a_yo_store_is_known() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let names = || store.yo_stores(&store.read().unwrap()).unwrap();
        let set = |sql: &str| store.wait(store.execute(crate::murmur::statement(sql, &[]).unwrap())).unwrap();
        assert!(names().is_empty() && store.wait(store.no_yo_store()).is_ok());
        set("INSERT INTO node_feature VALUES('!yo-store:gone','7',0,100)");
        assert!(names().is_empty());
        let me = store.handle.id();
        set(&format!("INSERT INTO node_feature VALUES('!yo-store:hub-0','{me}',0,100)"));
        assert_eq!(names(), ["hub-0"]);
        assert_eq!(store.group_nodes(), ["hub-0"]);
        let refused = store.wait(store.no_yo_store()).unwrap_err().to_string();
        assert!(refused.starts_with("hub-0 may have") && refused.contains("oy yo-store off"), "{refused}");
    }

    /// Who holds the way back up, and what to do of one that left.
    #[test]
    fn one_that_left_is_told_from_one_that_leaves() {
        assert_eq!(holds_up("hub-2", false, true), None);
        assert!(holds_up("hub-2", false, false).unwrap().contains("is away"));
        assert!(holds_up("hub-2", true, true).unwrap().contains("still hands over"));
        let left = holds_up("hub-2", true, false).unwrap();
        let at = |what: &str| left.find(what).unwrap();
        assert!(at("start its hub again") < at("Only if it cannot be started"), "{left}");
        assert!(at("had ended with ok") < at("--accept-loss"), "{left}");
    }

    /// A row taken too long ago is not put: the way back may have looked already.
    #[test]
    fn a_row_long_after_its_message_is_not_put() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let mut shared = body(&store, b"shared");
        shared.taken = Instant::now().checked_sub(TAKEN_FOR + Duration::from_secs(1)).unwrap();
        let put = store.wait(store.put_shared(next(&store), &ANN, "hub-0", NOW, 1, &shared, &PART));
        assert!(put.unwrap_err().to_string().contains("too long ago"));
        assert_eq!(store.wait(store.unshare()).unwrap(), Pass::default());
    }

    /// A row gone since it was read, by another node on the way back or by its device: nothing is put, and the ordinary
    /// envelope the other node made is not touched.
    #[test]
    fn a_row_gone_meanwhile_costs_no_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let shared = body(&store, b"shared");
        let ids = [row(&store, &ANN, &shared, 1), row(&store, &ANN, &shared, 1)];
        builds(&store, &ANN, Some(1), None);
        let read = |id: u64| -> RowOf {
            let row = store.wait(store.handle.get_stray_from("group_message", &id.to_string(), &["hub-0"]));
            serde_json::from_str(&row.unwrap().unwrap().value).unwrap()
        };
        let whole = [&[0x22][..], &PART, b"shared"].concat();
        let (first, second) = (read(ids[0]), read(ids[1]));
        // Another node was through with the first; the second was acknowledged.
        assert_eq!(store.wait(store.unshare()).unwrap().made, 2);
        delete(&store, "message", ids[1]);
        for (id, of) in [(ids[0], &first), (ids[1], &second)] {
            assert!(!store.wait(store.put_ordinary(&id.to_string(), of, &whole)).unwrap());
        }
        assert_eq!(handed(&store, &ANN, ALL), (vec![ids[0]], 0), "the first is there, the second does not come back");
    }

    /// The way back, ended at any step and begun again: each row is one envelope with its id and time throughout; one
    /// its device has meanwhile does not come again; one without its body stays.
    #[test]
    fn a_way_back_makes_each_row_one_ordinary_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let shared = body(&store, b"shared");
        let ids: Vec<u64> = (0..4).map(|_| row(&store, &ANN, &shared, 1)).collect();
        let before = store.fetch_here(&ANN, ALL, 10, &store.read().unwrap()).unwrap().0;
        // As an export of the node's data has them, whole.
        let mut kept = Vec::new();
        let one = |id: i64, device: DeviceId, envelope: Option<Vec<u8>>, at: i64| {
            assert_eq!(device, ANN);
            kept.push((id as u64, envelope.unwrap(), at as u64));
            Ok(())
        };
        each_in("stray", &store.read().unwrap(), one).unwrap();
        assert_eq!(kept, before);
        // Ended between the two steps for the first: the envelope is there, its row too.
        let whole = [&[0x22][..], &PART, b"shared"].concat();
        let value = serde_json::json!({"from_node":"hub-0","to_node":"hub-0","device":crate::blobs::hex(&ANN),
            "received_at":NOW,"envelope":oyip::b64(&whole)});
        let twin = Row { id: ids[0].to_string(), value: value.to_string(), blob: None };
        store.wait(store.handle.put_stray("message", twin, &["hub-0"])).unwrap();
        assert_eq!(handed(&store, &ANN, ALL), (ids.clone(), 0), "one of the two");
        // The second had been made one and acknowledged as such, before its row went.
        let value = value.to_string();
        store
            .wait(store.handle.put_stray("message", Row { id: ids[1].to_string(), value, blob: None }, &["hub-0"]))
            .unwrap();
        delete(&store, "message", ids[1]);
        // And one whose body is nowhere.
        let id = next(&store);
        let placing = Placing(store.sharing.placing.clone(), id);
        let nowhere = Body { id, nodes: vec!["hub-0".into()], taken: Instant::now(), _placing: placing };
        let lost = row(&store, &BEN, &nowhere, 1);
        builds(&store, &ANN, Some(1), Some("ios/1"));
        builds(&store, &BEN, Some(1), None);
        let pass = |made, gone, stay| {
            let why = if stay > 0 { "their body is at no node that answers" } else { "" };
            Pass { made, kept: 0, stay, gone, hidden: 0, why: why.into() }
        };
        assert_eq!(store.wait(store.unshare()).unwrap(), pass(3, 1, 1), "the acknowledged one is not made one");
        assert_eq!(store.wait(store.unshare()).unwrap(), pass(0, 0, 1), "only the one without its body");
        delete(&store, "group_message", lost);
        assert_eq!(store.wait(store.unshare()).unwrap(), pass(0, 0, 0));
        // To a build that reads no rows of the other table: a release before hands out just these.
        let after = store.plain_here(&ANN, ALL, 10, &store.read().unwrap()).unwrap();
        assert_eq!(after, [before[0].clone(), before[2].clone(), before[3].clone()]);
        assert_eq!(handed(&store, &ANN, ALL), (vec![ids[0], ids[2], ids[3]], 0));
        drop((shared, nowhere));
        assert_eq!((sweep(&store, NOW), bodies(&store)), (1, 0));
    }
}
