//! Steps on a client that others share behind a lock (the bindings' turn, the CLI's mutex): what travels to the hub goes
//! without holding it, so receiving goes on meanwhile. The same for every app and the CLI.

use crate::media::Media;
use crate::shared_media::Share;
use crate::{AppContent, Client, Error, Event, Sent};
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
        match locked.step(|c| c.send_end(&deliveries, answers)) {
            Ok(Sent::More(more)) => deliveries = more,
            Ok(Sent::Done(result)) => return Ok(result?),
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
            None => Ok(locked.step(|c| c.send_group(id, content))??),
        },
    }
}

/// A Yo to a user id, its way to the hub without the client where sessions are in place.
fn send_to<L: Locked>(locked: &L, to: &str, content: L::Content) -> Result<Vec<Event<L::Content>>, L::Error> {
    match locked.step(|c| c.send_begin(to, content.clone()))? {
        Some(deliveries) => deliver(locked, deliveries),
        None => Ok(locked.step(|c| c.send(to, content))??),
    }
}

/// Uploads a sealed photo or video for the target before its Yo: the chat (or the group's sessions) opened first if
/// needed, for as many fetches as it has, the upload itself without the client. What opening received.
pub fn upload<L: Locked>(
    locked: &L,
    target: &Target,
    media: &Media,
    ciphertext: &[u8],
) -> Result<Vec<Event<L::Content>>, L::Error> {
    let (fetches, received) = opened(locked, target)?;
    match upload_alone(locked, media, fetches, ciphertext) {
        Ok(()) => Ok(received),
        Err(error) => Err(handed_back(locked, &received, error)),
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
    let (fetches, received) = opened(locked, target)?;
    let uploaded = turns.with(key, || {
        let chat = match target {
            Target::User(to) => user_for(locked, to)?,
            Target::Group(id) => format!("{GROUP_PREFIX}{id}"),
        };
        match locked.step(|c| c.share_media(key, &chat, media))?? {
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
        Err(error) => Err(handed_back(locked, &received, error)),
    }
}

/// How many fetches media to the target is for, its chat or sessions opened first if needed, and what that received.
#[allow(clippy::type_complexity)]
fn opened<L: Locked>(locked: &L, target: &Target) -> Result<(u32, Vec<Event<L::Content>>), L::Error> {
    Ok(locked.step(|c| match target {
        Target::User(to) => match c.media_fetches(to) {
            Some(fetches) => Ok((fetches, Vec::new())),
            None => c.open_chat(to),
        },
        Target::Group(id) => c.open_group(id),
    })??)
}

fn upload_alone<L: Locked>(locked: &L, media: &Media, fetches: u32, ciphertext: &[u8]) -> Result<(), L::Error> {
    Ok(locked.step(|c| c.upload(media, fetches))??.send(ciphertext)?)
}

/// What opening received is not lost with the upload: the next call hands it out again.
fn handed_back<L: Locked>(locked: &L, received: &[Event<L::Content>], error: L::Error) -> L::Error {
    if !received.is_empty() {
        _ = locked.step(|c| c.hand_back(received));
    }
    error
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
