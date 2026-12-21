//! The plaintext of a message between devices (spec 3.2), as far as OyIP reads it: its frame (version, when it was
//! sent, its type, its body), the attachments an app's message may carry (`With`, sorted by kind, each once), and the
//! control messages every client handles alike: a contact's name, a delivery receipt, a group's change, the sender's
//! profile key, a probe and its reply, a sync between own devices. What an app's own types and attachments mean is
//! the app's (Yo's: YoIP); a client hands them to it as they came.

use crate::Error;
use serde::{Deserialize, Serialize};
use tls_codec::{TlsDeserializeBytes, TlsSerialize, TlsSize, VLBytes};

/// The id of a blob at the hub (spec 4.3): 16 random bytes the uploader chooses.
pub const BLOB_ID_LEN: usize = 16;
pub type BlobId = [u8; BLOB_ID_LEN];

/// A profile key and its generation (the account's count of its keys, 1 the first): which of two is the later.
pub type KeyedBy = ([u8; 32], u32);

/// Attachment kinds OyIP reads on any app message: the group it goes to (spec 3.4: its master key and the revision
/// the sender has), and the sender's profile key with its generation (spec 3.3: `opaque key[32]; uint32 generation`),
/// as Signal's `DataMessage.profileKey`: a key missed or forgotten comes back with the next one. Kinds 1–5 and 9 and
/// up are the app's.
pub const WITH_GROUP: u16 = 6;
pub const WITH_PROFILE_KEY: u16 = 7;
/// On a sent transcript to own devices only (spec 3.2): the recipient's username as the sending device knows it, so
/// another device of the account that does not know the contact yet needs no lookup for its name. UTF-8, 1–64 bytes.
pub const WITH_NAME: u16 = 8;
/// The longest name `WITH_NAME` carries, in bytes (a username's most, spec 2.2).
pub const MAX_WITH_NAME_LEN: usize = 64;

/// Control types (spec 3.2). Types 1, 3–5, 7, 9 and 14 and up are the apps' (Yo's: 1 a Yo, 14 a service's
/// connection).
pub const TYPE_PROFILE: u16 = 2;
/// Silent: a delivery receipt, the answer that moves the sender's ratchet on (spec 3.2).
pub const TYPE_RECEIPT: u16 = 6;
/// Silent: a group was made or changed at the hub (spec 3.4): its master key and the revision now.
pub const TYPE_GROUP: u16 = 8;
/// The sender's profile key (spec 3.3): with it, the receiver's deliveries to the sender are a contact's, not a
/// request. Never shown.
pub const TYPE_PROFILE_KEY: u16 = 10;
/// Silent roundtrip request / response, carrying a random 32-byte token.
pub const TYPE_PROBE: u16 = 11;
pub const TYPE_PROBE_REPLY: u16 = 12;
pub const TYPE_SYNC: u16 = 13;

/// Whether a message type is one of OyIP's control types; any other is an app's.
pub fn is_control(kind: u16) -> bool {
    matches!(
        kind,
        TYPE_PROFILE | TYPE_RECEIPT | TYPE_GROUP | TYPE_PROFILE_KEY | TYPE_PROBE | TYPE_PROBE_REPLY | TYPE_SYNC
    )
}

/// A read watermark (Signal's `SyncMessage.Read`): one direct or group thread, read through the message sent then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct Read {
    pub user: Option<crate::UserId>,
    pub group: Option<[u8; 32]>,
    pub through_sent_at: u64,
}

/// The most threads one `SyncMessage::Read` names.
pub const MAX_READ: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Type 13 (spec 3.2): what one device of an account tells its other devices, Signal's `SyncMessage`. Own devices
/// only; unknown kinds are skipped, later own-device syncs come as new kinds.
pub enum SyncMessage {
    /// Kind 0: threads shown on the sending device, each naming exactly one thread.
    Read(Vec<Read>),
    /// Kind 1: the storage (spec 4.3) changed: read it.
    StorageChanged,
    /// A kind this version does not know, its body kept as it came.
    Unknown(u8, Vec<u8>),
}

impl SyncMessage {
    pub fn body(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Read(reads)
                if !reads.is_empty()
                    && reads.len() <= MAX_READ
                    && reads.iter().all(|r| r.user.is_some() != r.group.is_some()) =>
            {
                let mut bytes = vec![0];
                bytes.extend(crate::encode(reads));
                Ok(bytes)
            }
            Self::StorageChanged => Ok(vec![1]),
            Self::Unknown(kind, body) if *kind > 1 => Ok([&[*kind][..], body].concat()),
            _ => Err(Error::Format),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.split_first() {
            Some((0, body)) => {
                let reads: Vec<Read> = crate::decode(body)?;
                let message = Self::Read(reads);
                // Only what `body` makes: one thread each, at most `MAX_READ`.
                message.body()?;
                Ok(message)
            }
            Some((1, [])) => Ok(Self::StorageChanged),
            Some((1, _)) | None => Err(Error::Format),
            Some((&kind, body)) => Ok(Self::Unknown(kind, body.to_vec())),
        }
    }
}

/// A group's master key (Signal's `GroupMasterKey`, zkgroup): 32 random bytes its creator chooses; its members hold it,
/// the hub never does. The group's id at the hub (its `GroupIdentifier`) is derived from it.
pub const GROUP_KEY_LEN: usize = 32;
pub type GroupKey = [u8; GROUP_KEY_LEN];
/// The most accounts in a group, its creator among them, whatever a hub's config says (spec 3.4).
pub const MAX_GROUP: usize = 50;
/// The most where the hub says nothing (`group_size` in `/.well-known/yo-hub`): what every client from before it takes.
pub const GROUP_SIZE: usize = 20;
/// The longest name a profile message carries, in bytes.
pub const MAX_NAME_LEN: usize = 32;
/// The frame's version.
pub const FRAME_VERSION: u16 = 1;

/// What a group message or a group's change names (spec 3.4): the group's master key, and its revision as the sender
/// has it. A receiver at an older revision fetches the group from the hub.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct GroupTag {
    pub key: GroupKey,
    pub revision: u32,
}

/// No key in a log.
impl std::fmt::Debug for GroupTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupTag").field("revision", &self.revision).finish_non_exhaustive()
    }
}

/// A message's frame: its version (`FRAME_VERSION`), when it was sent (ms, the sender's clock), its type, its body.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct Frame {
    pub version: u16,
    pub sent_at: u64,
    pub kind: u16,
    pub body: VLBytes,
}

impl Frame {
    /// A frame of this version.
    pub fn new(sent_at_ms: u64, kind: u16, body: Vec<u8>) -> Self {
        Frame { version: FRAME_VERSION, sent_at: sent_at_ms, kind, body: body.into() }
    }

    pub fn encode(&self) -> Vec<u8> {
        crate::encode(self)
    }

    /// A frame of this version (`Unsupported` another).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let frame: Frame = crate::decode(bytes)?;
        if frame.version != FRAME_VERSION {
            return Err(Error::Unsupported);
        }
        Ok(frame)
    }
}

/// One thing an app's message carries.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct With {
    pub kind: u16,
    pub data: VLBytes,
}

#[derive(TlsSerialize, TlsDeserializeBytes, TlsSize)]
struct WithList {
    with: Vec<With>,
}

/// An app message's body: what it carries, by kind (ascending); empty for one that carries nothing.
pub fn attach(items: Vec<(u16, Vec<u8>)>) -> Vec<u8> {
    if items.is_empty() {
        return Vec::new();
    }
    crate::encode(&WithList { with: items.into_iter().map(|(kind, data)| With { kind, data: data.into() }).collect() })
}

/// What an app message's body carries: none for an empty body, else at least one, sorted by kind, each kind once
/// (`Format` otherwise).
pub fn attachments(body: &[u8]) -> Result<Vec<With>, Error> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let WithList { with } = crate::decode(body)?;
    if with.is_empty() || with.windows(2).any(|pair| pair[0].kind >= pair[1].kind) {
        return Err(Error::Format);
    }
    Ok(with)
}

/// A profile key attachment's data: the key and its generation.
pub fn profile_key_data((key, generation): KeyedBy) -> Vec<u8> {
    [&key[..], &generation.to_be_bytes()].concat()
}

/// The sender's profile key an attachment list carries (`WITH_PROFILE_KEY`), with its generation, if it does.
pub fn profile_key_in(with: &[With]) -> Option<KeyedBy> {
    let data = with.iter().find(|w| w.kind == WITH_PROFILE_KEY)?.data.as_slice();
    (data.len() == 36)
        .then(|| (data[..32].try_into().expect("32"), u32::from_be_bytes(data[32..].try_into().expect("4"))))
}

/// The group an attachment list names (`WITH_GROUP`), if it does.
pub fn group_in(with: &[With]) -> Result<Option<GroupTag>, Error> {
    with.iter().find(|w| w.kind == WITH_GROUP).map(|w| crate::decode::<GroupTag>(w.data.as_slice())).transpose()
}

/// A message frame with `name` added as `WITH_NAME` (spec 3.2), for a sent transcript; none for a frame that is not
/// an app message whose body is a `With` list (empty or not) without one, or for a name it cannot carry.
pub fn with_name(message: &[u8], name: &str) -> Option<Vec<u8>> {
    let frame = Frame::decode(message).ok()?;
    if is_control(frame.kind) || !carried_name(name) {
        return None;
    }
    let with = attachments(frame.body.as_slice()).ok()?;
    if with.iter().any(|w| w.kind == WITH_NAME) {
        return None;
    }
    let mut items: Vec<(u16, Vec<u8>)> = with.into_iter().map(|w| (w.kind, w.data.as_slice().to_vec())).collect();
    items.push((WITH_NAME, name.as_bytes().to_vec()));
    items.sort_by_key(|(kind, _)| *kind);
    Some(Frame::new(frame.sent_at, frame.kind, attach(items)).encode())
}

/// The name a message frame carries (`WITH_NAME`), if it is an app message with a well-formed one.
pub fn name_in(message: &[u8]) -> Option<String> {
    let frame = Frame::decode(message).ok()?;
    if is_control(frame.kind) {
        return None;
    }
    let with = attachments(frame.body.as_slice()).ok()?;
    let data = with.iter().find(|w| w.kind == WITH_NAME)?.data.as_slice();
    let name = std::str::from_utf8(data).ok()?;
    carried_name(name).then(|| name.to_owned())
}

/// Whether `WITH_NAME` carries `name`: 1–64 bytes, no control characters.
fn carried_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_WITH_NAME_LEN && !name.chars().any(char::is_control)
}

#[derive(TlsSerialize, TlsDeserializeBytes, TlsSize)]
struct Text {
    text: VLBytes,
}

fn text(value: &str, max: usize) -> Result<Vec<u8>, Error> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(Error::Format);
    }
    Ok(crate::encode(&Text { text: value.as_bytes().to_vec().into() }))
}

fn read_text(body: &[u8], max: usize) -> Result<String, Error> {
    let Text { text } = crate::decode(body)?;
    let value = String::from_utf8(text.as_slice().to_vec()).map_err(|_| Error::Format)?;
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(Error::Format);
    }
    Ok(value)
}

#[derive(TlsSerialize, TlsDeserializeBytes, TlsSize)]
struct ProfileKeyBody {
    key: [u8; 32],
}

/// A control message (spec 3.2): every client handles these alike, whatever its app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Control {
    /// The sender's display name.
    Profile {
        name: String,
    },
    /// Something from the receiver arrived (spec 3.2). Never shown.
    Receipt,
    /// A group made or changed at the hub: fetch it there. Never shown.
    Group(GroupTag),
    /// The sender's profile key: what the receiver shows the hub so that its deliveries to the sender are a contact's
    /// (spec 3.3). Never shown.
    ProfileKey([u8; 32]),
    Probe([u8; 32]),
    ProbeReply([u8; 32]),
    Sync(SyncMessage),
}

impl Control {
    /// Its type and body.
    pub fn encode(&self) -> Result<(u16, Vec<u8>), Error> {
        Ok(match self {
            Control::Profile { name } => (TYPE_PROFILE, text(name, MAX_NAME_LEN)?),
            Control::Probe(token) => (TYPE_PROBE, token.to_vec()),
            Control::ProbeReply(token) => (TYPE_PROBE_REPLY, token.to_vec()),
            Control::Sync(seen) => (TYPE_SYNC, seen.body()?),
            Control::Receipt => (TYPE_RECEIPT, Vec::new()),
            Control::Group(tag) => (TYPE_GROUP, crate::encode(tag)),
            Control::ProfileKey(key) => (TYPE_PROFILE_KEY, crate::encode(&ProfileKeyBody { key: *key })),
        })
    }

    /// The control message of a type and body; none for an app's type.
    pub fn decode(kind: u16, body: &[u8]) -> Result<Option<Control>, Error> {
        Ok(Some(match kind {
            TYPE_PROFILE => Control::Profile { name: read_text(body, MAX_NAME_LEN)? },
            TYPE_SYNC => Control::Sync(SyncMessage::decode(body)?),
            TYPE_RECEIPT if !body.is_empty() => return Err(Error::Format),
            TYPE_RECEIPT => Control::Receipt,
            TYPE_PROBE => Control::Probe(body.try_into().map_err(|_| Error::Format)?),
            TYPE_PROBE_REPLY => Control::ProbeReply(body.try_into().map_err(|_| Error::Format)?),
            TYPE_GROUP => Control::Group(crate::decode::<GroupTag>(body)?),
            TYPE_PROFILE_KEY => Control::ProfileKey(crate::decode::<ProfileKeyBody>(body)?.key),
            _ => return Ok(None),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_messages_round_trip_and_app_types_are_none() {
        for control in [
            Control::Profile { name: "Ann".into() },
            Control::Receipt,
            Control::Group(GroupTag { key: [9; 32], revision: 3 }),
            Control::ProfileKey([5; 32]),
            Control::Probe([1; 32]),
            Control::ProbeReply([2; 32]),
            Control::Sync(SyncMessage::StorageChanged),
        ] {
            let (kind, body) = control.encode().unwrap();
            assert!(is_control(kind));
            assert_eq!(Control::decode(kind, &body).unwrap(), Some(control));
        }
        for app in [1, 3, 4, 5, 7, 9, 14, 99] {
            assert!(!is_control(app));
            assert_eq!(Control::decode(app, &[1, 2]).unwrap(), None);
        }
        assert_eq!(Control::decode(TYPE_RECEIPT, &[0]), Err(Error::Format));
    }

    #[test]
    fn a_frame_is_versioned_and_tiny() {
        let frame = Frame::new(1, 1, Vec::new());
        assert_eq!(frame.encode().len(), 2 + 8 + 2 + 1);
        assert_eq!(Frame::decode(&frame.encode()).unwrap(), frame);
        let other = Frame { version: 2, ..frame };
        assert_eq!(Frame::decode(&other.encode()), Err(Error::Unsupported));
    }

    #[test]
    fn attachments_are_strict_and_carry_the_profile_key_and_the_group() {
        let tag = GroupTag { key: [3; 32], revision: 2 };
        let body = attach(vec![(WITH_GROUP, crate::encode(&tag)), (WITH_PROFILE_KEY, profile_key_data(([7; 32], 3)))]);
        let with = attachments(&body).unwrap();
        assert_eq!(profile_key_in(&with), Some(([7; 32], 3)));
        assert_eq!(group_in(&with).unwrap(), Some(tag));
        assert!(attachments(&[]).unwrap().is_empty());
        let twice = attach(vec![(4, vec![1]), (4, vec![2])]);
        assert_eq!(attachments(&twice), Err(Error::Format));
        let unsorted = attach(vec![(9, vec![1]), (4, vec![2])]);
        assert_eq!(attachments(&unsorted), Err(Error::Format));
        assert!(!format!("{tag:?}").contains("[3"));
    }

    #[test]
    fn a_name_goes_into_an_app_message_in_order_and_nowhere_else() {
        let key = (WITH_PROFILE_KEY, profile_key_data(([7; 32], 3)));
        let photo = (4, vec![1, 2]);
        let late = (16, vec![3]);
        for items in [vec![], vec![key.clone()], vec![photo.clone(), key.clone(), late.clone()]] {
            let message = Frame::new(5, 1, attach(items.clone())).encode();
            assert_eq!(name_in(&message), None);
            let named = with_name(&message, "Ann").unwrap();
            assert_eq!(name_in(&named).as_deref(), Some("Ann"));
            let frame = Frame::decode(&named).unwrap();
            assert_eq!((frame.sent_at, frame.kind), (5, 1));
            let mut kinds: Vec<u16> = items.iter().map(|(kind, _)| *kind).collect();
            kinds.push(WITH_NAME);
            kinds.sort();
            let with = attachments(frame.body.as_slice()).unwrap();
            assert_eq!(with.iter().map(|w| w.kind).collect::<Vec<_>>(), kinds);
            assert_eq!(profile_key_in(&with), items.contains(&key).then_some(([7; 32], 3)));
            assert_eq!(with_name(&named, "Bob"), None, "one name only");
        }
        let message = Frame::new(5, 1, Vec::new()).encode();
        for bad in ["", "a\nb", &"x".repeat(MAX_WITH_NAME_LEN + 1)] {
            assert_eq!(with_name(&message, bad), None);
        }
        assert!(with_name(&message, &"x".repeat(MAX_WITH_NAME_LEN)).is_some());
        // Control messages, a body that is no `With` list, no frame: none.
        let (kind, body) = Control::Profile { name: "Ann".into() }.encode().unwrap();
        assert_eq!(with_name(&Frame::new(5, kind, body).encode(), "Ann"), None);
        assert_eq!(with_name(&Frame::new(5, 14, [&[2][..], &[3; 32]].concat()).encode(), "Ann"), None);
        assert_eq!(with_name(&[1, 2, 3], "Ann"), None);
        // A name that is not text is none.
        let raw = Frame::new(5, 1, attach(vec![(WITH_NAME, vec![0xff])])).encode();
        assert_eq!(name_in(&raw), None);
    }

    #[test]
    fn sync_bodies_are_exact_and_unknown_kinds_are_kept() {
        for seen in [
            SyncMessage::Read(vec![
                Read { user: Some([3; 16]), group: None, through_sent_at: 10 },
                Read { user: None, group: Some([4; 32]), through_sent_at: 11 },
            ]),
            SyncMessage::StorageChanged,
            SyncMessage::Unknown(42, vec![1, 2]),
        ] {
            assert_eq!(SyncMessage::decode(&seen.body().unwrap()).unwrap(), seen);
        }
        assert_eq!(SyncMessage::decode(&[1, 0]), Err(Error::Format));
        let neither = crate::encode(&vec![Read { user: None, group: None, through_sent_at: 1 }]);
        assert_eq!(SyncMessage::decode(&[&[0][..], &neither].concat()), Err(Error::Format));
        assert_eq!(SyncMessage::decode(&[&[0][..], &crate::encode(&Vec::<Read>::new())].concat()), Err(Error::Format));
        assert_eq!(SyncMessage::decode(&[0; 11]), Err(Error::Format));
    }
}
