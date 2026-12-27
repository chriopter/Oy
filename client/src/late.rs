//! What a contact's device sent before its account removed it, where this device never saw it listed (spec 3.2): it was
//! linked and removed while this one was away. Shown only on the account's own word: the last roster it signed with the
//! device in it, which the hub keeps, and only what the hub took before that roster ended. Then it is one of those gone
//! (`gone`). Anything missing or not agreeing, and it is dropped. An account without a vault signs no roster: there the
//! hub says which devices are the account's, here as in every list, and its two times decide.

use crate::gone::MARGIN_MS;
use crate::state::{GoneDevice, Slot};
use crate::{hex, user_bytes, AppContent, Client, Key, Result};
use oyip::net::api;
use oyip::net::handle::Handle;
use oyip::seal::vault as seal;

/// How many are kept, of all contacts.
const KEPT: usize = 64;

/// What the hub said of a device asked after.
#[derive(Clone)]
pub(crate) struct Told {
    user: String,
    key: Key,
    /// Until when it was the account's; else why it is not taken.
    until: std::result::Result<Until, &'static str>,
}

/// Until when a device was its account's (the hub's clock, ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Until {
    /// As the account's signed roster proves, with the number it lists.
    Signed(u8, u64),
    /// As the hub says, of an account without a vault.
    Said(u64),
}

#[cfg(test)]
impl Told {
    pub(crate) fn for_tests() -> Told {
        Told { user: String::new(), key: [0; 32], until: Err("for tests") }
    }
}

impl<C: AppContent> Client<C> {
    /// The answer to a lookup that asked after `key` (`LOOKUP_LATE`).
    pub(crate) fn told_late(
        &mut self,
        found: &api::LookupResult,
        key: Key,
        removed: &[api::RemovedDevice],
        vault: bool,
        proof: Option<&api::LateProof>,
    ) {
        let user = hex(&found.user_id);
        self.late_told.retain(|t| !(t.user == user && t.key == key));
        if found.devices.iter().any(|d| d.key == key) {
            return;
        }
        let until = self.late_until(found, &key, removed, vault, proof);
        self.late_told.push(Told { user, key, until });
        let over = self.late_told.len().saturating_sub(KEPT);
        self.late_told.drain(..over);
    }

    /// `vault`: the hub named an identity of the account.
    fn late_until(
        &self,
        found: &api::LookupResult,
        key: &Key,
        removed: &[api::RemovedDevice],
        vault: bool,
        proof: Option<&api::LateProof>,
    ) -> std::result::Result<Until, &'static str> {
        let removed = removed.iter().find(|r| r.key == *key).ok_or("the hub says no time")?;
        // Where this device holds an identity of theirs: that one, and no roster from after the one it saw.
        let pin = self.state.identities.get(&hex(&found.user_id));
        let Some(proof) = proof else {
            return match vault || pin.is_some() {
                true => Err("no roster to prove it"),
                false => Ok(Until::Said(removed.at_ms)),
            };
        };
        let late = proof.rosters.iter().find(|r| r.key == *key).ok_or("no roster to prove it")?;
        let binding =
            self.scope().and_then(|scope| scope.binding(&proof.identity)).map_err(|_| "an identity not bound")?;
        if binding.user_id != found.user_id || binding.account_key != found.account_key {
            return Err("an identity of another account");
        }
        let identity = binding.identity_key.as_slice();
        let roster = seal::verify_roster(identity, &late.roster).map_err(|_| "a roster not signed")?;
        if roster.user_id != found.user_id {
            return Err("a roster of another account");
        }
        if pin.is_some_and(|pin| pin.key != identity || roster.serial > pin.serial) {
            return Err("a roster that is not theirs");
        }
        let listed = roster.devices.iter().find(|d| d.device_key == *key).ok_or("not in their roster")?;
        Ok(Until::Signed(listed.slot, late.until_ms.min(removed.at_ms)))
    }

    /// What `from`, a device of `user` neither listed nor known here, sent and is read now: taken as of one that is gone
    /// (`receive_gone`), or why not. Nothing is kept of a device whose message is not in time.
    pub(crate) fn late_device(
        &mut self,
        user: &str,
        from: Slot,
        account_key: Key,
    ) -> Result<std::result::Result<(), &'static str>> {
        let told = |c: &Self| c.late_told.iter().find(|t| t.user == user && t.key == from.key).map(|t| t.until);
        if told(self).is_none() {
            // The lookup of this inbox answer asked after another device of theirs. Counted by number, which is what a
            // certificate names, not by key.
            let handle = Handle::user(&user_bytes(user)?);
            let may = |c: &mut Self| c.may_ask_roster(&format!("{user}/{}", from.slot), &[0; 32], true);
            let late = |c: &mut Self| c.lookup(&handle, api::LOOKUP_LATE, vec![from.key]);
            let Some((found, username)) = self.ask_roster(user, may, late)? else {
                return Ok(Err("not asked after"));
            };
            if found.account_key != account_key {
                return Ok(Err("another account key"));
            }
            self.take_devices(user, found.account_key, &found.devices, username)?;
            if self.devices_of(user).contains(&from) {
                // Listed only now: read again as any other.
                return Err(crate::Error::Refused(api::status::RATE_LIMITED));
            }
        }
        let until = match told(self) {
            Some(Ok(Until::Signed(number, _))) if number != from.slot => return Ok(Err("another number than its own")),
            Some(Ok(Until::Signed(_, until))) => until,
            // Its number is the certificate's, which is the hub's word too.
            Some(Ok(Until::Said(until))) => until,
            Some(Err(why)) => return Ok(Err(why)),
            None => return Ok(Err("not asked after")),
        };
        if !self.received_ms.is_some_and(|at| at < until.saturating_sub(MARGIN_MS)) {
            return Ok(Err("not from before its removal"));
        }
        let learned = (self.clock)();
        self.keep_gone(GoneDevice { user: user.to_owned(), device: from, learned, removed: Some(until) });
        Ok(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_tests::phone;

    /// Proven for one number only, and only for what the hub took well before; nothing is kept of any other.
    #[test]
    fn a_late_device_is_taken_with_its_own_number_and_in_time() {
        let (mut c, user, key) = (phone(1, 1), hex(&[2; 16]), [7; 32]);
        c.late_told.push(Told { user: user.clone(), key, until: Ok(Until::Signed(3, 10_000)) });
        for (number, taken, why) in [
            (4, Some(1_000), Err("another number than its own")),
            (3, Some(5_000), Err("not from before its removal")),
            (3, Some(20_000), Err("not from before its removal")),
            (3, None, Err("not from before its removal")),
            (3, Some(4_999), Ok(())),
        ] {
            c.received_ms = taken;
            let from = Slot { key, slot: number };
            assert_eq!(c.late_device(&user, from, [2; 32]).unwrap(), why, "{number} {taken:?}");
            assert_eq!(c.is_gone(&user, &from), why.is_ok());
        }
    }
}
