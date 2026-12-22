//! Receipts (spec 3.2): the silent answer that moves a session on. What for is the app's choice, `Client::set_receipts`.

use crate::state::Turn;
use crate::{identity, Client, Error, Key, Result, HOUR_MS};
use std::time::Duration;

/// When this device answers a message with a receipt. An app's fixed choice, never the hub's: receipts are what this
/// device tells, and what its sessions heal by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Receipts {
    /// For what each sync brings: one to each contact it brought something from.
    #[default]
    Every,
    /// Only where a session needs one: it is new or was started again, or this device sent nothing on it for `after`
    /// (`AFTER_MIN` to `AFTER_MAX`), less a random part of its last third. It goes with the first work after a sync
    /// from a random moment within `SPREAD_MS` on, never by a wake-up of its own: a group's devices do not answer one
    /// message all at once.
    Rare { after: Duration },
}

/// Receipts of one message are spread over this long, where the devices are awake for it.
const SPREAD_MS: u64 = 10 * 60 * 1000;

impl Receipts {
    /// The least `after`: below it `Every` costs no more.
    pub const AFTER_MIN: Duration = Duration::from_secs(3600);
    /// The most `after`: a session's healing never waits longer for this device.
    pub const AFTER_MAX: Duration = Duration::from_secs(7 * 24 * 3600);

    fn valid(self) -> bool {
        match self {
            Receipts::Every => true,
            Receipts::Rare { after } => (Self::AFTER_MIN..=Self::AFTER_MAX).contains(&after),
        }
    }
}

impl Turn {
    /// Whether a message on its session is answered at `now`: nothing was sent on it for `after`, less up to a third.
    /// A time ahead of the clock (it was set back) counts as long ago.
    fn over(&self, now: u64, after: u64) -> bool {
        crate::passed(now, self.sent, after - after / 3 * u64::from(self.early) / 255)
    }
}

impl<C: crate::AppContent> Client<C> {
    /// When messages between two people, and those of groups (a group's change too), are answered with a receipt.
    /// `Every` until set. For every client of the account's state on this device, a guest too: whichever receives a
    /// message notes what is owed. Refused, nothing changed: an `after` out of range.
    pub fn set_receipts(&mut self, people: Receipts, groups: Receipts) -> Result<()> {
        if !people.valid() || !groups.valid() {
            return Err(Error::Protocol("receipts: `after` out of range"));
        }
        self.receipts = (people, groups);
        Ok(())
    }

    /// Something from `user`'s `device` opened that a receipt answers: noted as owed, if the setting says so. Saved
    /// with the message, so it is not lost with the process; it goes with the work after a sync (`answer_due`).
    /// `new`: it began a session, or came on one not answered yet.
    pub(crate) fn owe_receipt(&mut self, user: &str, device: &Key, new: bool, of_group: bool) {
        let after = match if of_group { self.receipts.1 } else { self.receipts.0 } {
            Receipts::Every => {
                if let Some(contact) = self.state.contacts.get_mut(user) {
                    contact.receipt_due = true;
                }
                return;
            }
            Receipts::Rare { after } => after.as_millis() as u64,
        };
        let now = (self.clock)();
        let Some(contact) = self.state.contacts.get(user) else { return };
        let turn = contact.turns.iter().find(|t| t.device == *device).copied();
        let [early, long_ago, a, b] = identity::random::<4>();
        let due = now + SPREAD_MS * u64::from(u16::from_le_bytes([a, b])) / 65_535;
        let next = match turn {
            Some(turn) if turn.due > 0 || !(new || turn.over(now, after)) => return,
            Some(turn) => Turn { due, ..turn },
            // A session from before turns were kept: taken as sent on at some time within `after`, or every device
            // would answer the first message after an update.
            None => {
                let sent = now.saturating_sub(after / 256 * u64::from(long_ago));
                Turn { device: *device, sent, early, due: if new { due } else { 0 } }
            }
        };
        self.put_turn(user, next);
    }

    /// Something for `devices` of `user` was encrypted: what was owed on their sessions is answered by it.
    pub(crate) fn turned(&mut self, user: &str, devices: &[Key]) {
        if self.receipts == (Receipts::Every, Receipts::Every) {
            return;
        }
        let now = (self.clock)();
        for device in devices {
            let Some(contact) = self.state.contacts.get(user) else { return };
            // Within the hour it stays as noted: a contact changed is a contact written.
            let noted = contact.turns.iter().find(|t| t.device == *device);
            if noted.is_some_and(|t| t.due == 0 && !crate::passed(now, t.sent, HOUR_MS)) {
                continue;
            }
            let [early] = identity::random();
            self.put_turn(user, Turn { device: *device, sent: now, early, due: 0 });
        }
    }

    fn put_turn(&mut self, user: &str, turn: Turn) {
        let Some(contact) = self.state.contacts.get_mut(user) else { return };
        contact.turns.retain(|t| t.device != turn.device);
        contact.turns.push(turn);
    }

    /// The devices of `user` a receipt goes to now, for their sessions alone. None while something else for them waits
    /// to be encrypted: that answers too, and it stays owed until then.
    pub(crate) fn receipts_owed(&self, user: &str) -> Vec<Key> {
        let Some(contact) = self.state.contacts.get(user) else { return Vec::new() };
        let now = (self.clock)();
        // A clock set back does not hold it.
        let ready = |t: &&Turn| t.due <= now || t.due > now + SPREAD_MS;
        if !contact.owed().any(|t| ready(&t)) {
            return Vec::new();
        }
        // One delivery for all of theirs that wait.
        let mut owed: Vec<Key> = contact.owed().map(|t| t.device).collect();
        for item in self.state.outbox.iter().filter(|o| o.user == user && o.device.is_none() && o.payloads.is_empty()) {
            owed.retain(|key| !item.audience.is_empty() && !item.audience.contains(key));
        }
        owed
    }
}
