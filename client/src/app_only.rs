//! What an app keeps of its own, Oy not knowing it (spec 4.3): the storage's fields that are not Oy's, and content the
//! app takes itself as it comes instead of as a message (`AppContent::app_only`), sent with `send_app`. Yo's service
//! connections are both: its storage field and its content type, none of them Oy's.

use super::*;
use serde_json::Value;

/// How app content goes to a user (`Client::send_app`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppSend {
    /// To a contact kept from now on: a friend, its writing accepted, this account's profile key given.
    Keep,
    /// To a contact: its writing accepted, this account's profile key given.
    Plain,
    /// As an answer to what came from it: the same, without asking whether it can be sent to (it just wrote).
    Answer,
    /// Declined: who was no contact stays none, and gets no profile key or name of this account.
    Decline,
}

/// The app's fields of the storage (spec 4.3), read and set as JSON; merged as every field is (`[value, at]`, the
/// later wins, objects key by key).
pub struct AppStorage<'a> {
    extra: &'a mut BTreeMap<String, Value>,
    dirty: &'a mut bool,
}

impl AppStorage<'_> {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.extra.get(key)
    }

    /// Set (none: gone); saved and written up with the storage. Never one of Oy's own fields (spec 4.3): refused, false.
    pub fn set(&mut self, key: &str, value: Option<Value>) -> bool {
        if OY_FIELDS.contains(&key) {
            return false;
        }
        if self.extra.get(key) == value.as_ref() {
            return true;
        }
        match value {
            Some(value) => drop(self.extra.insert(key.to_owned(), value)),
            None => drop(self.extra.remove(key)),
        }
        *self.dirty = true;
        true
    }
}

/// What app content may do as it is taken (`AppContent::take`).
pub trait AppHost<C> {
    fn storage(&mut self) -> AppStorage<'_>;
    /// Tells the app that `key` (for `user`, if one) changed: `Event::AppChanged`.
    fn changed(&mut self, key: &str, user: &str);
    /// Kept for the app to take (`take_app_requests`): at most 256 waiting, none of a user this account blocked.
    fn request(&mut self, user: &str, content: C);
}

/// The storage's fields that are Oy's (`oyip::seal::storage::Storage`): no app field takes their name.
const OY_FIELDS: [&str; 9] = ["version", "friends", "icon", "left_handed", "ro", "pk", "pg", "k", "g"];

/// Most app requests waiting to be taken.
const MOST_REQUESTS: usize = 256;

struct Host<'a, C: AppContent>(&'a mut Client<C>);

impl<C: AppContent> AppHost<C> for Host<'_, C> {
    fn storage(&mut self) -> AppStorage<'_> {
        let state = &mut self.0.state;
        AppStorage { extra: &mut state.storage.extra, dirty: &mut state.storage_dirty }
    }

    fn changed(&mut self, key: &str, user: &str) {
        self.0.push_event(Event::AppChanged { key: key.to_owned(), user: user.to_owned() });
    }

    fn request(&mut self, user: &str, content: C) {
        if !self.0.blocked(user) && self.0.beside.app_requests.len() < MOST_REQUESTS {
            self.0.beside.app_requests.push((user.to_owned(), content));
        }
    }
}

impl<C: AppContent> Client<C> {
    /// The app's storage field `key`, as the storage has it now.
    pub fn app_storage(&self, key: &str) -> Option<&Value> {
        self.state.storage.extra.get(key)
    }

    /// Changes the app's storage fields and saves them (written up with the storage); the events waiting, as a send's.
    pub fn update_app_storage(&mut self, change: impl FnOnce(&mut AppStorage)) -> Result<Vec<Event<C>>> {
        change(&mut Host(self).storage());
        let saved = self.persist();
        self.finish_sent(saved)
    }

    /// What app content came for the app to take (`AppHost::request`), in order; never messages.
    pub fn take_app_requests(&mut self) -> Vec<(String, C)> {
        std::mem::take(&mut self.beside.app_requests)
    }

    /// An automated account (a bot), as the hub says now: its user id and name. Not one: `Protocol("not a service")`.
    pub fn bot(&mut self, handle: &str) -> Result<(String, String)> {
        if self.replaced.get() {
            return Err(Error::Replaced);
        }
        let handle = Handle::parse(handle)?;
        if self.is_me(&handle) {
            return Err(Error::Protocol("sending to oneself"));
        }
        let (found, username) = self.lookup(&handle, 0, Vec::new())?;
        let user = hex(&found.user_id);
        if user == self.state.user_id {
            return Err(Error::Protocol("sending to oneself"));
        }
        if !self.state.bots.contains(&user) {
            return Err(Error::Protocol("not a service"));
        }
        if self.state.contacts.contains_key(&user) && handle.kind != KIND_USER {
            self.take_handle(&user, username.clone().unwrap_or_else(|| handle.display()));
        }
        let name = username.unwrap_or_else(|| handle.display());
        Ok((user, name))
    }

    /// Sends app content (`AppContent::app_only`) to `user` as `how` says; `change` changes the app's storage fields in
    /// the same step, saved with what is queued. `NoSuchAccount`: nothing changed, nothing sent.
    pub fn send_app(
        &mut self,
        user: &str,
        content: C,
        how: AppSend,
        change: impl FnOnce(&mut AppStorage),
    ) -> Result<Vec<Event<C>>> {
        let result = self.send_app_inner(user, content, how, change);
        self.finish_sent(result)
    }

    fn send_app_inner(
        &mut self,
        user: &str,
        content: C,
        how: AppSend,
        change: impl FnOnce(&mut AppStorage),
    ) -> Result<()> {
        if self.replaced.get() {
            return Err(Error::Replaced);
        }
        let accepted = self.state.contacts.get(user).is_some_and(|c| c.accepted);
        if how != AppSend::Answer {
            self.check_sendable(Some(user))?;
            if !self.has_chat(user) {
                self.start_chat(&Handle::parse(user)?)?;
            }
        }
        self.atomic(|c| {
            if how == AppSend::Keep {
                c.keep_friend(user);
            }
            change(&mut Host(&mut *c).storage());
            match how {
                AppSend::Decline => {
                    if let Some(contact) = c.state.contacts.get_mut(user).filter(|_| !accepted) {
                        (contact.accepted, contact.key_due) = (false, false);
                    }
                    c.send_message(user, content)?;
                    c.encrypt_waiting(user);
                    c.persist()
                }
                _ => {
                    c.accept_writing(user);
                    c.queue_key(user)?;
                    c.send_message(user, content)?;
                    c.encrypt_waiting(user);
                    c.persist()
                }
            }
        })?;
        self.deliver_now()
    }

    /// App content as it came (`AppContent::app_only`), once: the app takes it.
    pub(crate) fn app_received(&mut self, user: &str, content: &C) {
        content.take(user, &mut Host(self));
    }
}
