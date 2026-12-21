//! The most members of a group (spec 3.4): what the hub names, so an operator raises it without a new app.

pub use oyip::net::limits::NEW_RECIPIENTS;

use crate::{AppContent, Client, Error, Result};
use oyip::net::api::{self, status};
use oyip::seal::control::{GROUP_SIZE, MAX_GROUP};

impl<C: AppContent> Client<C> {
    /// The most members the hub's groups may have (`group_size` in `/.well-known/yo-hub`; the direct transport, sent
    /// with the app's `Yo-App`), for `set_group_size`. A hub that names none: `GROUP_SIZE`.
    pub fn hub_group_size(transport: &dyn crate::Transport) -> Result<usize> {
        let response = transport.request("GET", api::FEATURES_PATH, &[], &[]).map_err(Error::Network)?;
        if response.status != status::OK {
            return Ok(GROUP_SIZE);
        }
        let features: serde_json::Value = serde_json::from_slice(&response.body).unwrap_or_default();
        let size = features["group_size"].as_u64().and_then(|n| usize::try_from(n).ok()).unwrap_or(GROUP_SIZE);
        Ok(size.min(MAX_GROUP))
    }

    /// The most members a group may be made with or grow to here, as the app read it (`hub_group_size`); `GROUP_SIZE`
    /// until then. A group larger already stays whole: used, renamed, left and made smaller as any other.
    pub fn set_group_size(&mut self, size: usize) {
        self.group_size = size.min(MAX_GROUP);
    }

    pub fn group_size(&self) -> usize {
        self.group_size
    }

    /// How many of `users` a group's messages reach as requests only (spec 3.3): neither their profile key is here nor
    /// a group's endorsement of them. The hub takes such to `NEW_RECIPIENTS` new people at once, then to one more about
    /// every hour (4.1): what an app says before a group of more of them is made. Members who joined count no more.
    pub fn strangers(&self, users: &[String]) -> usize {
        let known = |user: &String| {
            self.state.contacts.get(user).is_some_and(|c| c.profile_key.is_some())
                || self.group_send_token(user).is_some()
        };
        users.iter().filter(|user| **user != self.state.user_id && !known(user)).count()
    }
}
