//! `POST /v1/group-send` (spec 3.4): one message to several accounts in one request, stored once (db/shared.rs). What
//! holds for a delivery to one account (`mail::post_envelope`) holds for each of them, by the same code: the read point,
//! the devices' check, dormant devices, room, bytes, the writer, pushes and long polls.
//!
//! Who is in a message is neither stored nor logged; the accounts are gone through by their ids, so the order the sender
//! had them in shows nowhere either.

use crate::db::shared::{self, NEVER};
use crate::db::{self, Db, Delivered};
use crate::error::{failed, refuse, Res};
use crate::mail::{self, Delivery, READ_POINT_AGE};
use crate::request::{bad, header, Hubs, Peer};
use crate::{Event, Hub};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use bytes::Bytes;
use libsignal_protocol::{SealedSenderV2SentMessage, ServiceId};
use oyip::net::api::{self, GivenBack, GroupSent};
use oyip::net::limits;
use oyip::seal::envelope;
use oyip::{encode, UserId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

/// What a message names of an account: its devices with their registration ids, and the bytes only it has.
#[derive(Debug, PartialEq)]
struct Named {
    devices: BTreeMap<u8, u16>,
    part: Vec<u8>,
}

/// A message to several accounts, taken apart.
#[derive(Debug, PartialEq)]
struct Message {
    accounts: BTreeMap<UserId, Named>,
    /// What all of them have.
    body: Vec<u8>,
}

/// The number of accounts a message says it names: what it costs, before anything else of it is looked at.
fn said(message: &[u8]) -> Option<usize> {
    let (mut n, mut shift) = (0usize, 0);
    for byte in message.get(1..)?.iter().take(4) {
        n |= usize::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

/// Takes a message for at most `most` accounts apart: `413` for more or a larger envelope than there is, `400` for one
/// that names an account twice, or without a device, or a device twice, or whose envelope is no bucket's size.
fn parse(message: &[u8], most: usize) -> Res<Message> {
    if message.first() != Some(&envelope::SENT_ONCE) {
        return Err(bad());
    }
    let said = said(message).ok_or_else(bad)?;
    if said > most {
        return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let sent = SealedSenderV2SentMessage::parse(message).map_err(|_| bad())?;
    // libsignal takes an account named twice as one with the devices of both.
    if said == 0 || sent.recipients.len() != said {
        return Err(bad());
    }
    let mut accounts = BTreeMap::new();
    for (id, recipient) in &sent.recipients {
        let ServiceId::Aci(user) = id else { return Err(bad()) };
        let named = recipient.devices.len();
        let devices: BTreeMap<u8, u16> = recipient.devices.iter().map(|(n, id)| (u8::from(*n), *id)).collect();
        if named == 0 || named > limits::MAX_DEVICES || devices.len() != named {
            return Err(bad());
        }
        let part = message[sent.range_for_recipient_key_material(recipient)].to_vec();
        // Its wire form: which kind of id it is, and the id.
        let mut id = UserId::default();
        id.copy_from_slice(&user.service_id_fixed_width_binary()[1..]);
        accounts.insert(id, Named { devices, part });
    }
    let body = message[sent.offset_of_shared_bytes()..].to_vec();
    // What each device receives is an envelope as any other: a bucket's size.
    let part = accounts.values().next().map_or(0, |named| named.part.len());
    match 1 + part + body.len() {
        size if envelope::SMALL_BUCKETS.contains(&size) => Ok(Message { accounts, body }),
        size if envelope::SMALL_BUCKETS.iter().all(|bucket| size > *bucket) => {
            Err(refuse(StatusCode::PAYLOAD_TOO_LARGE))
        }
        _ => Err(bad()),
    }
}

/// An account the message goes to: what the writer needs of it.
struct Addressed {
    devices_hash: [u8; 32],
    /// The first build that reads the form, for each of its devices by number.
    least: Vec<(u8, i64)>,
    /// Where the devices that get it fetch.
    inboxes: Vec<String>,
}

fn given_back(user: UserId, reason: u8) -> GivenBack {
    GivenBack { user, reason, devices: Vec::new() }
}

impl Db {
    /// For each account of the message, by this node's copy of the directory: that it goes there, or why not.
    fn addressed(
        &self,
        app: &str,
        first: &[(String, u64)],
        accounts: &BTreeMap<UserId, Named>,
        now: u64,
    ) -> rusqlite::Result<Vec<(UserId, Result<Addressed, GivenBack>)>> {
        let Some(store) = &self.murm else { return Ok(Vec::new()) };
        let conn = self.conn();
        let dormancy = self.dormancy(&conn, now)?;
        let mut builds = conn.prepare_cached(&format!(
            "SELECT d.number, r.registration_id, d.app, b.build FROM {} d JOIN account_device r ON r.id = d.id
             LEFT JOIN device_build b ON b.device_id = d.id WHERE d.user_id = ?1",
            db::MESH_DEVICES.replacen("SELECT d.id,", "SELECT d.id, d.number,", 1)
        ))?;
        let mut all = Vec::with_capacity(accounts.len());
        for (user, named) in accounts {
            // An account's devices from one snapshot: not across a replacement that gives a number to the next one.
            let snapshot = conn.unchecked_transaction()?;
            // Another app's account is none to this one, as for a delivery of its own.
            let known = db::account(&snapshot, user)?.filter(|(_, of)| of == app);
            let devices = db::dormant::devices(&snapshot, user)?;
            let Some((account_key, _)) = known.filter(|_| !devices.is_empty()) else {
                all.push((*user, Err(given_back(*user, api::BACK_UNKNOWN))));
                continue;
            };
            let told: BTreeMap<u8, (u32, Option<String>, Option<i64>)> = builds
                .query_map([user], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))?
                .collect::<rusqlite::Result<_>>()?;
            let active = dormancy.split(&devices).0;
            // As a delivery's: the devices as senders see them, or with the dormant ones.
            let every: Vec<_> = devices.iter().collect();
            let same = |list: &[&db::dormant::DeviceState]| {
                list.len() == named.devices.len()
                    && list.iter().all(|d| {
                        let id = told.get(&d.number).map(|(id, _, _)| *id);
                        id.is_some() && named.devices.get(&d.number).map(|n| u32::from(*n)) == id
                    })
            };
            let Some(list) = [&active, &every].into_iter().find(|list| same(list)) else {
                let listed = active.iter().map(|d| api::Device { key: d.key, id: d.number }).collect();
                let now = api::Devices { account_key, devices: listed };
                let back = GivenBack { user: *user, reason: api::BACK_DEVICES, devices: vec![now] };
                all.push((*user, Err(back)));
                continue;
            };
            // Each device's build as the mesh last heard it, against the first of its platform that reads the form: the
            // older of what it was seen with and what its last fetch left (`device_build`: put back on the day it was newer).
            let least = |number: u8| -> (i64, bool) {
                let (app, fetched) = told.get(&number).map_or((None, None), |(_, app, build)| (app.as_deref(), *build));
                let of = app.and_then(crate::config::app).and_then(|(platform, build)| {
                    let (_, first) = first.iter().find(|(p, _)| *p == platform)?;
                    let first = *first as i64;
                    Some((first, build as i64 >= first && fetched.is_none_or(|build| build >= first)))
                });
                of.unwrap_or((NEVER, false))
            };
            if !active.iter().all(|d| least(d.number).1) {
                all.push((*user, Err(given_back(*user, api::BACK_OLD))));
                continue;
            }
            let keys: Vec<_> = list.iter().map(|d| d.key).collect();
            let inboxes = active.iter().map(|d| store.inbox_node(&d.id, &snapshot)).collect::<rusqlite::Result<_>>()?;
            let addressed = Addressed {
                devices_hash: oyip::net::devices::hash(&account_key, &keys),
                least: list.iter().map(|d| (d.number, least(d.number).0)).collect(),
                inboxes,
            };
            all.push((*user, Ok(addressed)));
        }
        Ok(all)
    }
}

/// The bytes of a body on their way in `Hub::queued_bytes`, given back when it is stored.
struct Queued<'a>(&'a Hub, usize);

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.0.queued_bytes.fetch_sub(self.1, Relaxed);
    }
}

impl Hub {
    /// The builds that read messages to several accounts, if this hub takes them for `app` now: configured, and every
    /// node of the mesh hands them out.
    pub(crate) fn group_send<'a>(&self, app: &'a crate::apps::App) -> rusqlite::Result<Option<&'a [(String, u64)]>> {
        match &app.config.group_send {
            Some(first) if self.db.group_send_on()? => Ok(Some(first)),
            _ => Ok(None),
        }
    }

    /// Counts what came back, by why.
    fn count_back(&self, back: &[GivenBack]) {
        for one in back {
            self.count(
                match one.reason {
                    api::BACK_DEVICES => Event::GroupBackDevices,
                    api::BACK_OLD => Event::GroupBackOld,
                    api::BACK_FULL => Event::GroupBackFull,
                    api::BACK_UNKNOWN => Event::GroupBackUnknown,
                    _ => Event::GroupBackLater,
                },
                1,
            );
        }
    }
}

/// `POST /v1/group-send`: the message for every device of the accounts it names, but for those the answer gives back.
pub(crate) async fn post_group_send(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Res<(StatusCode, Vec<u8>)> {
    // Counted at its address as the deliveries it stands for.
    let cost = said(&body).unwrap_or(1).clamp(1, oyip::seal::control::MAX_GROUP) as u32;
    let app = hub.limit_anonymous_n(peer, &headers, cost)?;
    let Some(first) = hub.group_send(&app)?.map(<[_]>::to_vec) else {
        return Err(refuse(StatusCode::NOT_FOUND));
    };
    let urgent = mail::urgent(&headers)?;
    let message = parse(&body, hub.group_size(&app)?)?;
    let size = body.len();
    drop(body);
    // One token for exactly these accounts, before anything of them is read.
    let users: Vec<UserId> = message.accounts.keys().copied().collect();
    let token = header(&headers, api::HEADER_GROUP_SEND);
    if !token.is_some_and(|token| hub.all_endorsed(&app, &users, token)) {
        return Err(refuse(StatusCode::FORBIDDEN));
    }
    let Message { accounts, body } = message;
    let accounts = Arc::new(accounts);
    // This hub's copy as of a read point, and no "no" from one that may be behind: `mail::post_envelope` says why.
    hub.db.fresh_within(READ_POINT_AGE).await?;
    let now = hub.clock_ms();
    let look = async || -> Res<Vec<(UserId, Result<Addressed, GivenBack>)>> {
        let (name, first, accounts) = (app.name().to_owned(), first.clone(), accounts.clone());
        Ok(hub.blocking(move |hub| hub.db.addressed(&name, &first, &accounts, now)).await??)
    };
    let mut looked = look().await?;
    if looked.iter().any(|(_, to)| to.is_err()) {
        hub.db.fresh().await?;
        looked = look().await?;
    }
    hub.db_room()?;
    let (named, all) = (headers.contains_key(api::HEADER_URGENT), looked.len());
    let from_bot = hub.own_service(peer, &headers);
    let (mut back, mut to, mut waits) = (Vec::new(), Vec::new(), None);
    for (user, looked) in looked {
        match looked {
            Err(given) => back.push(given),
            // Its bytes from the account's own bucket, as many as its devices store: one that got too much lately
            // holds up no other.
            Ok(addressed) => {
                let bytes = (1 + accounts[&user].part.len() + body.len()) * accounts[&user].devices.len();
                let taken = if from_bot { Ok(()) } else { hub.inbound(&app, &user, bytes) };
                match taken {
                    Ok(()) => to.push((user, addressed)),
                    Err(ms) => {
                        waits = waits.max(Some(ms));
                        back.push(given_back(user, api::BACK_FULL));
                    }
                }
            }
        }
    }
    if let (Some(ms), true) = (waits, to.is_empty() && back.iter().all(|given| given.reason == api::BACK_FULL)) {
        return Err(mail::limited(ms));
    }
    let mut stored = 0;
    let tried = to.len();
    if !to.is_empty() {
        let most = app.config.limits.max_pending_per_device;
        let ask = to
            .iter()
            .map(|(user, _)| hub.db.ask_room(*user, accounts[user].devices.keys().copied().collect(), most, now));
        futures_util::future::join_all(ask).await;
        // What takes long from here on is not stored (`Store::put_shared`).
        let taken = std::time::Instant::now();
        // Asked again by a read point of now: `oy group-send-back` elsewhere may have ended the taking, and then goes by
        // none being stored later. No round trip as a rule.
        hub.db.fresh_within(READ_POINT_AGE).await?;
        if hub.group_send(&app)?.is_none() {
            return Err(refuse(StatusCode::NOT_FOUND));
        }
        // The body first; its rows name it only once it stands here. Its bytes count as a delivery's do.
        if hub.queued_bytes.fetch_add(size, Relaxed) + size > mail::QUEUED_BYTES {
            hub.queued_bytes.fetch_sub(size, Relaxed);
            return Err(failed(StatusCode::SERVICE_UNAVAILABLE, "writer"));
        }
        let queued = Queued(&hub, size);
        let inboxes: BTreeSet<String> = to.iter().flat_map(|(_, to)| to.inboxes.iter().cloned()).collect();
        let body = hub.db.put_shared_body(&inboxes, now, &body, taken).await.map_err(|error| {
            eprintln!("oy: storing a message to several accounts: {error}");
            failed(StatusCode::SERVICE_UNAVAILABLE, "mesh")
        })?;
        drop(queued);
        let body = Arc::new(body);
        // Each account to its writer, all before the first is waited for.
        let shown = (urgent && named).then(|| app.config.limits.envelope_ttl_days * 24);
        let mut outcomes = Vec::with_capacity(to.len());
        for (user, addressed) in to {
            let Named { devices, part } = &accounts[&user];
            let copies: Vec<_> = devices.keys().map(|number| (*number, part.clone())).collect();
            let (done, outcome) = tokio::sync::oneshot::channel();
            let queued = hub.queue(Delivery {
                user,
                devices_hash: addressed.devices_hash,
                from: None,
                size: copies.iter().map(|(_, part)| part.len()).sum(),
                copies,
                most,
                urgent,
                shown,
                shared: Some((body.clone(), addressed.least)),
                quiet: false,
                from_bot,
                request: None,
                stored: done,
                runtime: tokio::runtime::Handle::current(),
            });
            outcomes.push((user, queued.is_ok().then_some(outcome)));
        }
        drop(body);
        for (user, outcome) in outcomes {
            let outcome = match outcome {
                Some(outcome) => mail::written(outcome).await.ok(),
                None => None,
            };
            back.push(match outcome {
                Some(Delivered::Stored(_)) => {
                    stored += 1;
                    continue;
                }
                Some(Delivered::Mismatch(now)) => GivenBack { user, reason: api::BACK_DEVICES, devices: vec![now] },
                Some(Delivered::Full) => given_back(user, api::BACK_FULL),
                Some(Delivered::Unknown) => given_back(user, api::BACK_UNKNOWN),
                Some(Delivered::Failed(error)) => {
                    eprintln!("oy: storing a message to several accounts: {error}");
                    given_back(user, api::BACK_LATER)
                }
                None => given_back(user, api::BACK_LATER),
            });
        }
    }
    // None of those it could go to has it, for no reason of theirs: "later", the whole of it.
    if tried > 0 && stored == 0 && back.iter().filter(|given| given.reason == api::BACK_LATER).count() == tried {
        return Err(failed(StatusCode::SERVICE_UNAVAILABLE, "mesh"));
    }
    hub.count(Event::GroupSend, 1);
    hub.count(Event::GroupSendAccounts, all as u64);
    hub.count_back(&back);
    back.sort_by_key(|given| given.user);
    Ok((StatusCode::ACCEPTED, encode(&GroupSent { back })))
}

impl Db {
    /// The body of a message to several accounts (`Store::put_body`), with the next id of the inboxes' counter.
    async fn put_shared_body(
        &self,
        inboxes: &BTreeSet<String>,
        now: u64,
        body: &[u8],
        taken: std::time::Instant,
    ) -> rusqlite::Result<shared::Body> {
        let store = self.murm.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
        let id = store.next_id(&self.conn())?;
        store.put_body(id, inboxes, now, body, taken).await
    }
}
