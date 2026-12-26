//! The most members of a group (spec 3.4): what the hub names, so an operator raises it without a new app.

pub use oyip::net::limits::NEW_RECIPIENTS;

use crate::{expect, AppContent, Client, Error, Result};
use oyip::net::api::{self, status};
use oyip::seal::control::{GROUP_SIZE, MAX_GROUP};
use std::collections::BTreeSet;

impl<C: AppContent> Client<C> {
    /// The most members the hub's groups may have (`group_size` in `/.well-known/yo-hub`; the direct transport, sent
    /// with the app's `Yo-App`), for `set_group_size`. A hub that names none, one from before (`404`), or a size no
    /// group can have: `GROUP_SIZE`. Any other answer is none: an error, the client keeps what it has.
    pub fn hub_group_size(transport: &dyn crate::Transport) -> Result<usize> {
        let response = transport.request("GET", api::FEATURES_PATH, &[], &[]).map_err(Error::Network)?;
        if response.status == status::NOT_FOUND {
            return Ok(GROUP_SIZE);
        }
        let response = expect(response, status::OK)?;
        let features: serde_json::Value =
            serde_json::from_slice(&response.body).map_err(|_| Error::Protocol("a hub answer"))?;
        // Cut to the most before it is a `usize`: the same on every platform.
        Ok(size_or_usual(features["group_size"].as_u64().map_or(0, |n| n.min(MAX_GROUP as u64) as usize)))
    }

    /// The most members a group may be made with or grow to here, as the app read it (`hub_group_size`); `GROUP_SIZE`
    /// until then. A group larger already stays whole: used, renamed, left and made smaller as any other.
    pub fn set_group_size(&mut self, size: usize) {
        self.group_size = size_or_usual(size);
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
        // As `create_group` takes them: in capitals too, and once each.
        let users: BTreeSet<String> = users.iter().map(|user| user.to_ascii_lowercase()).collect();
        users.iter().filter(|user| **user != self.state.user_id && !known(user)).count()
    }
}

/// The size a group can have: `MAX_GROUP` at most, `GROUP_SIZE` for less than two members.
fn size_or_usual(size: usize) -> usize {
    match size {
        0 | 1 => GROUP_SIZE,
        _ => size.min(MAX_GROUP),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::Demo;
    use crate::Response;

    struct Says(u16, &'static str);

    impl crate::Transport for Says {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            Ok(Response { status: self.0, body: self.1.as_bytes().to_vec() })
        }
    }

    /// What a hub names, as large a number as it is, on every platform the same; none that makes no group: 20.
    #[test]
    fn the_hubs_group_size_is_one_a_group_can_have() {
        let asked = |status, body| Client::<Demo>::hub_group_size(&Says(status, body)).unwrap();
        assert_eq!(asked(200, r#"{"group_size":32}"#), 32);
        assert_eq!(asked(200, r#"{"group_size":2}"#), 2);
        assert_eq!(asked(200, r#"{"group_size":51}"#), 51);
        assert_eq!(asked(200, r#"{"group_size":100}"#), MAX_GROUP);
        assert_eq!(asked(200, r#"{"group_size":101}"#), MAX_GROUP);
        assert_eq!(asked(200, r#"{"group_size":4294967296}"#), MAX_GROUP, "past 32 bits");
        for none in [r#"{"group_size":0}"#, r#"{"group_size":1}"#, r#"{"group_size":true}"#, "{}"] {
            assert_eq!(asked(200, none), GROUP_SIZE, "{none}");
        }
        assert_eq!(asked(404, ""), GROUP_SIZE, "a hub from before");
        for (status, body) in [(503, ""), (200, "<html>")] {
            assert!(Client::<Demo>::hub_group_size(&Says(status, body)).is_err(), "{status}: no answer");
        }
    }
}
