//! A group's messages encrypted once for all of its members (spec 3.4), with Signal's Sender Keys: who reads them. Each
//! device says it of itself, over the sessions, so the hub neither sees nor forges it.

use crate::state::Reads;
use crate::{decode, encode, AppContent, Client, Key, Message};
use oyip::seal::control::{self, Control, Epoch};
use oyip::seal::envelope::Plain;

impl<C: AppContent> Client<C> {
    /// This device's epoch, made when first asked for: saved with what names it.
    fn epoch(&mut self) -> Epoch {
        *self.state.epoch.get_or_insert_with(crate::identity::random)
    }

    /// A message to a group, saying that this device reads the ones encrypted once. An app's whose body carries no
    /// attachments goes as it is.
    pub(crate) fn saying_reads(&mut self, message: Vec<u8>) -> Vec<u8> {
        let epoch = self.epoch();
        control::with_reads(&message, &epoch).unwrap_or(message)
    }

    /// A receipt (`Plain`) as it goes to the devices that read them (`reads`), saying the same: a device that only
    /// reads says it so. None for anything else.
    pub(crate) fn reads_told(&mut self, plain: &[u8]) -> Option<Vec<u8>> {
        let plain = decode::<Plain>(plain).ok()?;
        let message = Message::<C>::decode(plain.content.as_slice()).ok()?;
        if !matches!(message.content.control(), Some(Control::Receipt)) {
            return None;
        }
        let content = control::with_reads(plain.content.as_slice(), &self.epoch())?;
        Some(encode(&Plain { content: content.into(), ..plain }))
    }

    /// The epoch of a device of `user` that reads a group's messages encrypted once.
    pub(crate) fn reads(&self, user: &str, device: &Key) -> Option<Epoch> {
        self.state.contacts.get(user)?.reads.iter().find(|r| r.device == *device)?.epoch
    }

    /// Notes what a message of `user`'s `device` says of it. One to a group that names no epoch is from a build that
    /// does not read them (any more).
    pub(crate) fn note_reads(&mut self, user: &str, device: &Key, plaintext: &[u8], message: &Message<C>) {
        let said = control::reads_in(plaintext);
        if said.is_none() && message.group.is_none() {
            return;
        }
        let Some(contact) = self.state.contacts.get(user) else { return };
        let noted = contact.reads.iter().find(|r| r.device == *device);
        // The same epoch again is not written: a build of before between the two would have lost it.
        if noted.is_some_and(|r| message.sent_at_ms <= r.at || (said.is_some() && said == r.epoch))
            || !contact.devices.iter().any(|d| d.key == *device)
        {
            return;
        }
        let at = message.sent_at_ms.min((self.clock)());
        let Some(contact) = self.state.contacts.get_mut(user) else { return };
        contact.reads.retain(|r| r.device != *device);
        contact.reads.push(Reads { device: *device, epoch: said, at });
    }
}
