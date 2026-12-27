//! Steps on a client that others share behind a lock (the bindings' turn, the CLI's mutex): what travels to the hub goes
//! without holding it, so receiving goes on meanwhile. The same for every app and the CLI.

use crate::asking;
use crate::line::{Line, Turn};
use crate::media::Media;
use crate::shared_media::Share;
use crate::vault::Migrated;
use crate::{AppContent, Client, Deliveries, Error, Event, InboxWait, Response, Sent};
use oyip::net::api::status;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// What `group:` and a group's id name; anything else is a user id or a name.
pub const GROUP_PREFIX: &str = "group:";

/// Where a message goes: a user (by id, or a typed name) or a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    User(String),
    Group(String),
}

impl Target {
    /// A target as the apps and the CLI keep it: a user id, a name, or `group:` and the group's id.
    pub fn parse(text: &str) -> Target {
        match text.strip_prefix(GROUP_PREFIX) {
            Some(group) => Target::Group(group.to_owned()),
            None => Target::User(text.to_owned()),
        }
    }
}

/// A client behind a lock: `step` runs one step on it, the lock held for that step only.
pub trait Locked {
    type Error: From<Error>;
    type Content: AppContent;
    fn step<T>(&self, step: impl FnOnce(&mut Client<Self::Content>) -> T) -> Result<T, Self::Error>;

    /// Deliveries whose answers no step took (the lock refused): their users may go again, else nothing more to them
    /// would leave in this process. Without the lock: what is on its way is the process's own, not the state's.
    fn forget(&self, _deliveries: &crate::Deliveries) {}

    /// Changes only what the client holds in memory, whatever became of the lock: what the hub said (its pauses) holds
    /// though the step that asked got no turn any more. The lock may be what failed: a client shared with another process
    /// does it without.
    fn in_memory(&self, change: impl FnOnce(&mut Client<Self::Content>)) {
        _ = self.step(change);
    }

    /// Events a step handed out whose caller gets an error, or nothing: they are to come with a later call. The lock
    /// may be what failed: a caller that keeps them without it loses none (else they come after a restart only).
    fn keep(&self, events: Vec<Event<Self::Content>>) {
        _ = self.step(|c| c.hand_back(&events));
    }

    /// Whether the client's account is still the one on its state, without the lock: asked between what goes to the hub
    /// beside it, so nothing goes for an account another process signed out. Its error ends the step.
    fn current(&self) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Whether a step may wait for the hub while it holds the lock, where nothing else is left: an app in front. Never a
    /// process that may be suspended, an extension or an app on its way to the background.
    fn front(&self) -> bool {
        true
    }
}

/// Runs `step` until it has every answer it needs, each round under the lock, what it wants to know asked between them
/// without it (`line`): a hold makes no request but one that changes something at the hub. Another process may have
/// the state between two rounds, each begins from the state as it is then. Others who save faster than the hub answers:
/// what can wait is put off, the rest asked in the hold if the app is in front, one by one; else it ends as not now. Too
/// many rounds, or a step that cannot be taken back: once as without rounds, all of it under the lock. The step's own
/// end, and whether something it queued goes now.
fn rounds<L: Locked, T>(
    locked: &L,
    mut line: Line,
    step: impl FnMut(&mut Client<L::Content>) -> crate::Result<T>,
) -> Result<(crate::Result<T>, bool), L::Error> {
    let ended = rounds_of(locked, &mut line, step);
    // However it ended without a round that stands (no turn, not saved, others too fast): a pause the hub asked for holds.
    if !line.stood && line.paused() {
        locked.in_memory(|c| c.hold_for(&line));
    }
    ended
}

fn rounds_of<L: Locked, T>(
    locked: &L,
    line: &mut Line,
    mut step: impl FnMut(&mut Client<L::Content>) -> crate::Result<T>,
) -> Result<(crate::Result<T>, bool), L::Error> {
    let mut rounds = 0;
    // Taken and waited for between the rounds only, never in one: who has it takes the lock, not the other way round.
    let (mut turn, mut patience) = (None, asking::WAIT);
    loop {
        line.front = locked.front();
        let held = |c: &mut Client<L::Content>| loop {
            let ended = c.round(line, &mut step);
            if !matches!(ended, Ok(None)) || !line.asks_held(rounds) || !line.ask_here(|| locked.front()) {
                return ended;
            }
            rounds += 1;
        };
        match locked.step(held)? {
            Ok(Some(ended)) => {
                drop(turn);
                line.stood = true;
                if line.received {
                    // Not told now, the hub sends it again: it is known.
                    _ = tell(locked, line);
                }
                if matches!(ended, Err(Error::Save(_))) {
                    locked.current()?;
                }
                return Ok((ended, line.delivers));
            }
            Ok(None) => rounds += 1,
            // Not saved: taken back, as if nothing came. For an account that went away meanwhile that is the reason.
            Err(error) => {
                locked.current()?;
                return Ok((Err(error), false));
            }
        }
        // What it learned is saved: the next may see it, and need not wait until the hub is told.
        if !line.has_senders() {
            turn = None;
        }
        if line.paused() && line.gives_up(rounds) {
            locked.step(|c| c.hold_for(line))?;
        }
        if line.ends(rounds) {
            return Ok((Err(Error::Network("others save faster than the hub answers".into())), false));
        }
        if line.gives_up(rounds) {
            return Ok((locked.step(&mut step)?, line.delivers));
        }
        if std::mem::take(&mut line.tells) {
            locked.current()?;
            match tell(locked, line)? {
                true => rounds = 0,
                false => line.untold = true,
            }
        }
        if turn.is_none() {
            let before = patience;
            match line.asks_senders(&mut patience) {
                Turn::None => {}
                Turn::Mine(mine) => turn = Some(mine),
                Turn::Known(mine) => {
                    turn = Some(mine);
                    continue;
                }
            }
            if patience < before {
                locked.current()?;
            }
        }
        while line.ask() {
            locked.current()?;
        }
        line.asked();
    }
}

/// Tells the hub what was received and saved, without the lock; whether it took all of it.
fn tell<L: Locked>(locked: &L, line: &mut Line) -> Result<bool, L::Error> {
    let mut signed_again = false;
    while let Some(ack) = locked.step(|c| c.ack_begin())? {
        let answer = ack.send();
        // As the client's other signed requests: signed anew once.
        let refused = matches!(&answer, Ok(r) if r.status == crate::status::UNAUTHORIZED);
        if locked.step(|c| c.ack_end(&ack, answer))?? {
            line.told(ack.ids());
        } else if !refused || std::mem::replace(&mut signed_again, true) {
            return Ok(false);
        }
    }
    line.received = false;
    Ok(true)
}

/// `Client::sync_begin_shared_no_ack`, what it needs from the hub asked without the lock.
#[allow(clippy::type_complexity)]
pub fn sync_begin<L: Locked>(locked: &L, wait_s: u64) -> Result<(InboxWait, Option<Deliveries>), L::Error> {
    Ok(rounds(locked, Line::can_wait(), |c| c.sync_begin_shared_no_ack(wait_s))?.0?)
}

/// `Client::sync_end` (`unsaved`: `sync_end_unsaved`), what it needs from the hub asked without the lock: strangers who
/// wrote, new groups, the inbox's next page.
/// `parts`: one full answer of the inbox, the next with the next sync.
pub fn sync_end<L: Locked>(
    locked: &L,
    wait: &InboxWait,
    response: Result<Response, String>,
    unsaved: bool,
    parts: bool,
) -> Result<Vec<Event<L::Content>>, L::Error> {
    let (ended, delivers) = rounds(locked, Line::can_wait(), |c| {
        in_parts(c, parts, |c| match unsaved {
            true => c.sync_end_unsaved(wait, response.clone()),
            false => c.sync_end(wait, response.clone()),
        })
    })?;
    let mut events = ended?;
    events.extend(deliver_waiting(locked, delivers));
    Ok(events)
}

/// One round of a client that hands out a long inbox in parts for this caller (`Client::receive_in_parts`), if not for
/// all.
fn in_parts<C: AppContent, T>(client: &mut Client<C>, parts: bool, round: impl FnOnce(&mut Client<C>) -> T) -> T {
    let always = client.in_parts;
    client.in_parts |= parts;
    let done = round(client);
    client.in_parts = always;
    done
}

/// `Client::maintenance_shared`, what it needs from the hub asked without the lock.
/// `parts`: as `sync_end`.
pub fn maintenance<L: Locked>(locked: &L, parts: bool) -> Result<Vec<Event<L::Content>>, L::Error> {
    let (ended, delivers) = rounds(locked, Line::can_wait(), |c| in_parts(c, parts, |c| c.maintenance_shared()))?;
    let mut events = ended?;
    events.extend(deliver_waiting(locked, delivers));
    Ok(events)
}

/// What is due after a sync (`Client::after_sync`), without waiting for the next one.
pub fn after_sync<L: Locked>(locked: &L) -> Result<Vec<Event<L::Content>>, L::Error> {
    let (ended, delivers) = rounds(locked, Line::can_wait(), |c| c.after_sync_shared())?;
    ended?;
    Ok(deliver_waiting(locked, delivers))
}

/// `Client::write_storage`, without the lock while the hub is asked.
pub fn write_storage<L: Locked>(locked: &L) -> Result<Vec<Event<L::Content>>, L::Error> {
    let (ended, delivers) = rounds(locked, Line::can_wait(), |c| c.write_storage())?;
    ended?;
    Ok(deliver_waiting(locked, delivers))
}

/// `Client::migrate_to_vault`, without the lock while the hub is asked: about ten requests, once per account.
pub fn migrate_to_vault<L: Locked>(locked: &L, recovery_key: Option<&str>) -> Result<Migrated, L::Error> {
    let (made, _) = rounds(locked, Line::default(), |c| c.migration_step(recovery_key))?;
    // Not saved: it goes on at the next start, and is told then.
    if !matches!(made, Err(Error::Save(_))) && locked.step(|c| c.report_migration()).unwrap_or(false) {
        // Under the vault's key now, where the old path is off; else with the next sync.
        _ = rounds(locked, Line::default(), |c| c.sync_storage_quietly());
    }
    Ok(made?)
}

/// `Client::vault_sync`, without the lock while the hub is asked.
pub fn vault_sync<L: Locked>(locked: &L) -> Result<(), L::Error> {
    Ok(rounds(locked, Line::default(), |c| c.vault_sync())?.0?)
}

/// `Client::refresh_contact_identity`, without the lock while the hub is asked: a page with the safety code open asks
/// again and again, also with no network, and nothing sent meanwhile waits for that.
pub fn refresh_contact_identity<L: Locked>(locked: &L, who: &str) -> Result<(), L::Error> {
    Ok(rounds(locked, Line::default(), |c| c.refresh_contact_identity(who))?.0?)
}

/// `Client::keychain_door`, without the lock while the hub is asked. A new door's secret is saved before the write that
/// makes it, so one whose answer never came is the same door the next time.
pub fn keychain_door<L: Locked>(locked: &L, held: &[[u8; 32]]) -> Result<[u8; 32], L::Error> {
    Ok(rounds(locked, Line::default(), |c| c.keychain_door(held))?.0?)
}

/// This account's key out: to its storage, page by page to the contacts, then to the hub, as `Client::set_blocked` and
/// `create_group` need it. What does not go now goes with the next sync. The events in between.
fn keys_out<L: Locked>(locked: &L) -> Result<Vec<Event<L::Content>>, L::Error> {
    let mut events = Vec::new();
    let (mut last, mut walked) = (false, None);
    loop {
        let went = rounds(locked, Line::default(), |c| c.profile_keys_shared());
        if let Err(error) = went.and_then(|(ended, _)| Ok(ended?)) {
            return Err(handed_back(locked, events, error));
        }
        match locked.step(|c| c.keys_told().0) {
            Ok(false) => {}
            Ok(true) => return Ok(events),
            Err(error) => return Err(handed_back(locked, events, error)),
        }
        events.extend(deliver_waiting(locked, true));
        // In the order of `profile_keys`: some of it may have to go with a later step.
        let (_, walk, leaving) = match locked.step(|c| c.keys_told()) {
            Ok(told) => told,
            Err(error) => return Err(handed_back(locked, events, error)),
        };
        // Nor when a pass got no further (offline, the storage not to be had): "not now" is no error, and asked again at
        // once it would never end.
        if leaving || (walk.is_none() && last) || (walk.is_some() && walk == walked) {
            return Ok(events);
        }
        last = walk.is_none();
        walked = walk;
    }
}

/// Events of a step that failed after them: a later call hands them out.
fn handed_back<L: Locked>(locked: &L, events: Vec<Event<L::Content>>, error: L::Error) -> L::Error {
    if !events.is_empty() {
        locked.keep(events);
    }
    error
}

/// `Client::set_blocked`, without the lock while the hub is asked. The change is made in one step, and once.
pub fn set_blocked<L: Locked>(locked: &L, who: &str, blocked: bool) -> Result<(), L::Error> {
    rounds(locked, Line::waited(), |c| c.block(who, blocked))?.0?;
    let mut events = keys_out(locked)?;
    // What waits for them goes now, as `Client::set_blocked` has it.
    events.extend(deliver_waiting(locked, !blocked));
    if !events.is_empty() {
        locked.keep(events);
    }
    Ok(())
}

/// `Client::create_group`, without the lock while the hub is asked: who comes in first, then the group in one request,
/// then the word to its members.
#[allow(clippy::type_complexity)]
pub fn create_group<L: Locked>(
    locked: &L,
    name: &str,
    members: &[String],
) -> Result<(String, Vec<Event<L::Content>>), L::Error> {
    let mut events = keys_out(locked)?;
    let made = rounds(locked, Line::waited(), |c| c.create_group(name, members));
    let (id, received) = match made.and_then(|(ended, _)| Ok(ended?)) {
        Ok(made) => made,
        Err(error) => return Err(handed_back(locked, events, error)),
    };
    events.extend(received);
    // Made is made: who is not told now is told with a later sync.
    if let Ok((Ok(()), delivers)) = rounds(locked, Line::default(), |c| c.tell_new(&id)) {
        events.extend(deliver_waiting(locked, delivers));
    }
    Ok((id, events))
}

/// `Client::add_to_group`, without the lock while the hub is asked: who comes in first, then all of them in one change
/// (the one request made under the lock), then the word to its members. Whoever changes the group meanwhile, the change
/// is made on it as it is then; if this account left it, none is made. The core's own error is apart from the lock's,
/// for a caller that goes on by it.
#[allow(clippy::type_complexity)]
pub fn add_to_group<L: Locked>(
    locked: &L,
    id: &str,
    users: &[String],
) -> Result<crate::Result<Vec<Event<L::Content>>>, L::Error> {
    // Not `Line::waited`: where others save it would soon ask for each of them in the hold.
    let mut events = match rounds(locked, Line::default(), |c| c.add_to_group(id, users))?.0 {
        Ok(events) => events,
        Err(error) => return Ok(Err(error)),
    };
    // Made is made: who is not told now is told with a later sync.
    if let Ok((Ok(()), delivers)) = rounds(locked, Line::default(), |c| c.tell_new(id)) {
        events.extend(deliver_waiting(locked, delivers));
    }
    Ok(Ok(events))
}

/// `Client::fetch_stored_group`, without the lock while the hub is asked.
pub fn fetch_stored_group<L: Locked>(locked: &L, id: &str) -> Result<Vec<Event<L::Content>>, L::Error> {
    Ok(rounds(locked, Line::default(), |c| c.fetch_stored_group(id))?.0?)
}

/// `Client::deliver_begin`, whom it has to ask about asked without the lock.
pub fn deliver_begin<L: Locked>(locked: &L) -> Result<Deliveries, L::Error> {
    Ok(rounds(locked, Line::default(), |c| c.deliver_begin())?.0?)
}

/// Sends what a step left (`Client::leave_outbox`); what does not go waits. What came with it is in the state: the next
/// call hands it out.
pub fn deliver_left<L: Locked>(locked: &L) {
    let events = deliver_waiting(locked, true);
    if !events.is_empty() {
        locked.keep(events);
    }
}

/// What a step queued that would have gone at once (the word of a group's change): what does not go waits.
fn deliver_waiting<L: Locked>(locked: &L, due: bool) -> Vec<Event<L::Content>> {
    match due.then(|| deliver_begin(locked)) {
        Some(Ok(deliveries)) if !deliveries.is_empty() => deliver(locked, deliveries).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// The user a name is: a user id as it is, a pinned contact's name locally (spec 3.1), any other name asked without
/// the client (no prekey spent).
pub fn user_for<L: Locked>(locked: &L, to: &str) -> Result<String, L::Error> {
    if Client::<L::Content>::is_user_id(to) {
        return Ok(to.to_owned());
    }
    if let Some(user) = locked.step(|c| c.pinned_contact(to))? {
        return Ok(user);
    }
    let whois = locked.step(|c| c.lookups_held().and_then(|()| c.whois_begin(to)))??;
    let (user, username, bot) = match whois.send() {
        Ok(found) => found,
        Err(error) => {
            locked.step(|c| c.limited(&error))?;
            return Err(error.into());
        }
    };
    locked.step(|c| c.note_bot(&user, bot).and_then(|()| c.whois_end(to, &user, username)))??;
    Ok(user)
}

/// Posts deliveries, and what may go after them, without the client, until done.
pub fn deliver<L: Locked>(locked: &L, mut deliveries: crate::Deliveries) -> Result<Vec<Event<L::Content>>, L::Error> {
    loop {
        let answers = deliveries.send();
        // The answers are taken in once: whole.
        let ended = rounds(locked, Line::whole(), |c| Ok(c.send_end(&deliveries, answers.clone())));
        if !matches!(ended, Ok((Ok(_), _))) {
            locked.in_memory(|c| c.hold_for_answers(&answers));
        }
        match ended {
            Ok((Ok(Sent::More(more)), _)) => deliveries = more,
            Ok((Ok(Sent::Done(result)), _)) => return Ok(result?),
            Ok((Err(error), _)) => {
                locked.forget(&deliveries);
                // Queued and saved before it went (`finish_sent`): not told as unsent.
                return match error {
                    Error::Save(_) => Ok(Vec::new()),
                    error => Err(error.into()),
                };
            }
            Err(error) => {
                // They wait in the saved outbox and go again; a copy the hub took already is known by its plaintext.
                locked.forget(&deliveries);
                return Err(error);
            }
        }
    }
}

/// A Yo, with a photo or video or not. Where sessions are in place its way to the hub does not hold the client.
pub fn send<L: Locked>(locked: &L, target: &Target, content: L::Content) -> Result<Vec<Event<L::Content>>, L::Error> {
    match target {
        Target::User(to) => {
            let pinned = locked.step(|c| c.pinned_contact(to))?;
            let sent = send_to(locked, &user_for(locked, to)?, content.clone());
            // A pinned contact's name whose account is gone: the name may be someone else's now, asked once (3.1).
            if sent.is_err() && locked.step(|c| c.name_left(to, pinned.as_deref()))? {
                return send_to(locked, &user_for(locked, to)?, content);
            }
            sent
        }
        Target::Group(id) => match locked.step(|c| c.send_group_begin(id, content.clone()))? {
            Some(deliveries) => deliver(locked, deliveries),
            None => send_asking(locked, None, |c| c.send_group(id, content.clone())),
        },
    }
}

/// A Yo to a user id, its way to the hub without the client where sessions are in place.
fn send_to<L: Locked>(locked: &L, to: &str, content: L::Content) -> Result<Vec<Event<L::Content>>, L::Error> {
    match locked.step(|c| c.send_begin(to, content.clone()))? {
        Some(deliveries) => deliver(locked, deliveries),
        None => send_asking(locked, Some(to), |c| c.send(to, content.clone())),
    }
}

/// A send that has to ask the hub first (who they are, a group's endorsements): that without the lock, then its Yo
/// queued and saved in one step, then its way to the hub.
fn send_asking<L: Locked>(
    locked: &L,
    to: Option<&str>,
    send: impl FnMut(&mut Client<L::Content>) -> crate::Result<Vec<Event<L::Content>>>,
) -> Result<Vec<Event<L::Content>>, L::Error> {
    let (sent, delivers) = rounds(locked, Line::waited(), send)?;
    let mut events = sent?;
    if !delivers {
        return Ok(events);
    }
    let begin = |c: &mut Client<L::Content>| {
        let mut deliveries = c.deliver_begin()?;
        deliveries.to = to.map(str::to_owned);
        Ok(deliveries)
    };
    // It is saved: whatever becomes of its way, it waits and is not told as unsent.
    let went = match rounds(locked, Line::default(), begin) {
        Ok((Ok(deliveries), _)) => deliver(locked, deliveries),
        Ok((Err(error), _)) => crate::outbox::queued(Err(error)).map(|()| Vec::new()).map_err(Into::into),
        Err(_) => Ok(Vec::new()),
    };
    match went {
        Ok(more) => {
            events.extend(more);
            Ok(events)
        }
        // What came with it stays: it is saved as handed out.
        Err(error) => Err(handed_back(locked, events, error)),
    }
}

/// `Client::open_chat` or `open_group`, without the lock while the hub is asked: how many fetches a photo to them is
/// for, and what came meanwhile.
#[allow(clippy::type_complexity)]
pub fn open<L: Locked>(locked: &L, target: &Target) -> Result<(u32, Vec<Event<L::Content>>), L::Error> {
    let opening = |c: &mut Client<L::Content>| match target {
        Target::User(to) => match c.media_fetches(to) {
            Some(fetches) => Ok((fetches, Vec::new())),
            None => c.open_chat(to),
        },
        Target::Group(id) => c.open_group(id),
    };
    let (opened, delivers) = rounds(locked, Line::waited(), opening)?;
    let (fetches, mut received) = opened?;
    received.extend(deliver_waiting(locked, delivers));
    Ok((fetches, received))
}

/// Uploads a sealed photo or video for the target before its Yo: the chat (or the group's sessions) opened first if
/// needed, for as many fetches as it has, the upload itself without the client. What opening received.
pub fn upload<L: Locked>(
    locked: &L,
    target: &Target,
    media: &Media,
    ciphertext: &[u8],
) -> Result<Vec<Event<L::Content>>, L::Error> {
    let (fetches, received) = open(locked, target)?;
    match upload_alone(locked, media, fetches, ciphertext) {
        Ok(()) => Ok(received),
        Err(error) => Err(handed_back(locked, received, error)),
    }
}

/// The media a Yo is to name, and what opening its chat received.
pub type Uploaded<C> = (Media, Vec<Event<C>>);

/// `upload` for media sent to several chats (`shared_media`), `key` naming what was picked: the first uploads, the others
/// share that. The media the Yo is to name, this one's own or the shared, and what opening received. A Yo refused later
/// with `Error::MediaClosed` names it too late: `media::again`, then `upload`.
pub fn upload_shared<L: Locked>(
    locked: &L,
    turns: &Turns,
    target: &Target,
    key: &str,
    media: &Media,
    ciphertext: &[u8],
) -> Result<Uploaded<L::Content>, L::Error> {
    let (fetches, received) = open(locked, target)?;
    let uploaded = turns.with(key, || {
        let chat = match target {
            Target::User(to) => user_for(locked, to)?,
            Target::Group(id) => format!("{GROUP_PREFIX}{id}"),
        };
        match rounds(locked, Line::waited(), |c| c.share_media(key, &chat, media))?.0? {
            Share::Uploaded(shared) => return Ok(shared),
            // There from a try before: maybe for this chat's fetches only, so no other chat gets it.
            Share::Open(upload) => match upload.send_new(ciphertext) {
                Ok(true) => locked.step(|c| c.shared(key, &chat, media))??,
                Ok(false) => {}
                // A hub from before beside new ones, for an app of one device per account.
                Err(Error::Refused(status::BAD_REQUEST)) => upload_alone(locked, media, fetches, ciphertext)?,
                Err(error) => return Err(error.into()),
            },
            Share::Alone => upload_alone(locked, media, fetches, ciphertext)?,
        }
        Ok(media.clone())
    });
    match uploaded {
        Ok(media) => Ok((media, received)),
        // What opening received is not lost with the upload: a later call hands it out.
        Err(error) => Err(handed_back(locked, received, error)),
    }
}

fn upload_alone<L: Locked>(locked: &L, media: &Media, fetches: u32, ciphertext: &[u8]) -> Result<(), L::Error> {
    Ok(locked.step(|c| c.upload(media, fetches))??.send(ciphertext)?)
}

/// One at a time per key: of the chats one thing is sent to at once, the first uploads and the others wait for it.
#[derive(Default)]
pub struct Turns(Mutex<HashMap<String, Arc<Mutex<()>>>>);

impl Turns {
    fn with<T>(&self, key: &str, run: impl FnOnce() -> T) -> T {
        let turns = || self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let turn = turns().entry(key.to_owned()).or_default().clone();
        let done = {
            let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
            run()
        };
        drop(turn);
        // Nobody else has it or waits for it.
        turns().retain(|_, turn| Arc::strong_count(turn) > 1);
        done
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

    #[test]
    fn a_target_is_a_group_only_by_its_prefix() {
        assert_eq!(Target::parse("group:abc"), Target::Group("abc".into()));
        assert_eq!(Target::parse("YoGPT"), Target::User("YoGPT".into()));
        assert_eq!(Target::parse("groupie"), Target::User("groupie".into()));
    }

    #[test]
    fn the_same_key_takes_turns_and_another_does_not_wait() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (turns, inside, most) = (Turns::default(), AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    turns.with("a", || {
                        most.fetch_max(inside.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        inside.fetch_sub(1, Ordering::SeqCst);
                    })
                });
            }
        });
        assert_eq!(most.load(Ordering::SeqCst), 1);
        assert!(turns.with("a", || turns.with("b", || true)), "another key's turn within");
        assert!(turns.0.lock().unwrap().is_empty(), "none kept");
    }
}
