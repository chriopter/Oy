//! An app's messages as the client core sees them. OyIP's control messages (`oyip::seal::control`: a name, a receipt,
//! a group's change, a profile key, a probe and its reply, a sync) are the core's: it sends and handles them alike for
//! every app. Every other type is the app's (SPEC §3.5): the core keeps, delivers and hands it out as the app's own
//! content, and asks the app only what it must know to deliver it (whether a person sent it, the media it names).

use oyip::seal::control::{Control, GroupTag, KeyedBy};
use oyip::seal::media::Media;

/// The plaintext of one message between an app's devices: the app's own content type, with OyIP's control messages
/// among its values (`from_control` / `control`). Its serde form is what the core saves (events not yet handed out):
/// an app keeps it stable.
pub trait AppContent:
    Clone
    + Default
    + std::fmt::Debug
    + PartialEq
    + Eq
    + serde::Serialize
    + serde::de::DeserializeOwned
    + Send
    + Sync
    + 'static
{
    /// The control message it is, if it is one.
    fn control(&self) -> Option<Control>;
    /// A control message as this app's content.
    fn from_control(control: Control) -> Self;
    /// A type this version of the app does not know (a newer app may send it): its number.
    fn unknown(&self) -> Option<u16>;
    /// What a person sent: kept to send again, counted as unread, answered with a receipt, and the only content that
    /// may go to a group. Never a control message.
    fn shown(&self) -> bool;
    /// The media (a blob at the hub, spec 4.3) it names, if any: uploaded before it goes, its key forgotten by a
    /// client that never opens media.
    fn media(&self) -> Option<&Media>;
    /// The same content with its media's key dropped.
    fn without_media_key(self) -> Self;
    /// Content the app takes itself as it comes (one-to-one only, once), not a message: never shown, kept or answered
    /// by Oy (spec 4.3). Yo's service connections.
    fn app_only(&self) -> bool {
        false
    }
    /// Takes app content (`app_only`) from `user`, with the app's storage fields and requests (`app_only::AppHost`).
    fn take(&self, _user: &str, _host: &mut dyn crate::app_only::AppHost<Self>)
    where
        Self: Sized,
    {
    }
    /// The plaintext: the frame (sent at, type, body), with the group and the sender's profile key as attachments
    /// where the app's type carries them.
    fn encode(&self, sent_at_ms: u64, group: Option<GroupTag>, key: Option<KeyedBy>) -> Result<Vec<u8>, oyip::Error>;
    /// A plaintext read: sent at, the group it goes to (if any), the content.
    fn decode(bytes: &[u8]) -> Result<(u64, Option<GroupTag>, Self), oyip::Error>;
    /// The sender's profile key a plaintext carries, with its generation.
    fn profile_key_of(bytes: &[u8]) -> Option<KeyedBy>;
}

/// A message: when it was sent, the group it goes to (a shown content only), what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<C> {
    pub sent_at_ms: u64,
    pub group: Option<GroupTag>,
    pub content: C,
}

impl<C: AppContent> Message<C> {
    pub fn encode(&self) -> Result<Vec<u8>, oyip::Error> {
        self.content.encode(self.sent_at_ms, self.group, None)
    }

    /// As `encode`, carrying the sender's profile key where the app's type takes it (spec 3.2).
    pub fn encode_with_key(&self, profile_key: Option<KeyedBy>) -> Result<Vec<u8>, oyip::Error> {
        self.content.encode(self.sent_at_ms, self.group, profile_key)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, oyip::Error> {
        let (sent_at_ms, group, content) = C::decode(bytes)?;
        Ok(Message { sent_at_ms, group, content })
    }

    pub fn profile_key_of(bytes: &[u8]) -> Option<KeyedBy> {
        C::profile_key_of(bytes)
    }
}
