//! Settings › Encryption's live checks: facts from the state about keys at the hub, sessions and contacts.

use crate::AppContent;
use crate::Client;

/// A device's security as it stands now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityStatus {
    /// Public account and device identity keys (hex); never secret material.
    pub account_key: String,
    pub device_key: String,
    /// One-time prekeys (of the scarcer kind, classic or Kyber) the hub still has to hand out for this device.
    pub prekeys_at_hub: u32,
    /// A refill made and not yet taken by the hub (sent again with the next sync).
    pub refill_pending: bool,
    /// Days since the signed prekey and the Kyber last resort were last replaced (weekly, spec 3.1).
    pub signed_prekey_days: u64,
    /// Devices of contacts (not blocked, not gone) this device writes to.
    pub devices: u32,
    /// Of them, those with a session good to send on that was made with PQXDH (Kyber): libsignal's own check.
    pub pq_sessions: u32,
    /// Contacts (not blocked, not gone).
    pub contacts: u32,
    /// Of them, those whose safety number was compared (verified).
    pub verified: u32,
    /// Answers handing out keys are checked against the hub key the app ships (spec 4.1).
    pub hub_signed: bool,
}

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

impl SecurityStatus {
    /// Whole days from `then` to `now` (ms); 0 for a time not set or in the future.
    pub fn days(then: u64, now: u64) -> u64 {
        if then == 0 {
            return 0;
        }
        now.saturating_sub(then) / DAY_MS
    }
}

impl<C: AppContent> Client<C> {
    pub fn security_status(&self) -> SecurityStatus {
        let mut status = SecurityStatus {
            account_key: crate::hex(&self.my_account_key()),
            device_key: crate::hex(&self.state.device_key),
            prekeys_at_hub: self.state.prekeys.left,
            refill_pending: self.state.prekeys.upload.is_some(),
            signed_prekey_days: SecurityStatus::days(self.state.prekeys.signed_at, (self.clock)()),
            hub_signed: self.hub_key_pinned(),
            ..SecurityStatus::default()
        };
        // Settings › Encryption, asked for: every contact read, a page at a time.
        self.state.contacts.each(|user, contact| {
            if contact.blocked || contact.gone || !contact.chat {
                return true;
            }
            status.contacts += 1;
            status.verified += contact.verified as u32;
            for device in &contact.devices {
                status.devices += 1;
                let usable = self.address(user, device.slot).is_ok_and(|a| self.records.usable(&a));
                status.pq_sessions += usable as u32;
            }
            true
        });
        status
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
    fn days_since_a_replacement() {
        assert_eq!(SecurityStatus::days(0, 10 * DAY_MS), 0, "never: nothing to count");
        assert_eq!(SecurityStatus::days(DAY_MS, DAY_MS + DAY_MS - 1), 0);
        assert_eq!(SecurityStatus::days(DAY_MS, 8 * DAY_MS), 7);
        assert_eq!(SecurityStatus::days(5 * DAY_MS, DAY_MS), 0, "a clock gone back: none");
    }
}
