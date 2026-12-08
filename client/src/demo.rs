//! The demo app's content: the smallest app on Oy (the reference client `oy-client`, app id `demo`, and the client
//! core's own tests). A message is type 1 with attachments (`With`, sorted by kind): a text (16), a media item (4),
//! the group (6, OyIP's) and the sender's profile key (7, OyIP's); nothing of its own is a ping.

use crate::app::AppContent;
use oyip::seal::control::{self, BlobId, Control, Frame, GroupTag, KeyedBy, WITH_GROUP, WITH_PROFILE_KEY};
use oyip::seal::media::Media;
use oyip::Error;
use serde::{Deserialize, Serialize};
use tls_codec::{TlsDeserializeBytes, TlsSerialize, TlsSize};

/// The demo app's id at the server (`[apps.demo]`).
pub const APP: &str = "demo";
/// A message of the demo app.
pub const TYPE_MESSAGE: u16 = 1;
pub const WITH_MEDIA: u16 = 4;
pub const WITH_TEXT: u16 = 16;
/// The longest text, in bytes.
pub const MAX_TEXT: usize = 1000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Demo {
    /// A message with nothing.
    #[default]
    Ping,
    Text(String),
    Media(Media),
    /// One of OyIP's control messages.
    Control(Control),
    /// A type this version does not know.
    Unknown(u16),
}

#[derive(TlsSerialize, TlsDeserializeBytes, TlsSize)]
struct Item {
    id: BlobId,
    key: [u8; 32],
    sha256: [u8; 32],
    size: u32,
    width: u16,
    height: u16,
}

impl AppContent for Demo {
    fn control(&self) -> Option<Control> {
        match self {
            Demo::Control(control) => Some(control.clone()),
            _ => None,
        }
    }

    fn from_control(control: Control) -> Self {
        Demo::Control(control)
    }

    fn unknown(&self) -> Option<u16> {
        match self {
            Demo::Unknown(kind) => Some(*kind),
            _ => None,
        }
    }

    fn shown(&self) -> bool {
        matches!(self, Demo::Ping | Demo::Text(_) | Demo::Media(_))
    }

    fn media(&self) -> Option<&Media> {
        match self {
            Demo::Media(media) => Some(media),
            _ => None,
        }
    }

    fn without_media_key(self) -> Self {
        match self {
            Demo::Media(media) => Demo::Media(crate::media::without_key(media)),
            other => other,
        }
    }

    fn encode(&self, sent_at_ms: u64, group: Option<GroupTag>, key: Option<KeyedBy>) -> Result<Vec<u8>, Error> {
        if group.is_some() && !self.shown() {
            return Err(Error::Format);
        }
        let mut with: Vec<(u16, Vec<u8>)> = Vec::new();
        let (kind, body) = match self {
            Demo::Ping | Demo::Text(_) | Demo::Media(_) => {
                match self {
                    Demo::Text(text) if text.is_empty() || text.len() > MAX_TEXT => return Err(Error::Format),
                    Demo::Text(text) => with.push((WITH_TEXT, text.as_bytes().to_vec())),
                    Demo::Media(m) => with.push((
                        WITH_MEDIA,
                        oyip::encode(&Item {
                            id: m.id,
                            key: m.key,
                            sha256: m.sha256,
                            size: m.size,
                            width: m.width,
                            height: m.height,
                        }),
                    )),
                    _ => {}
                }
                with.extend(group.map(|tag| (WITH_GROUP, oyip::encode(&tag))));
                with.extend(key.map(|keyed| (WITH_PROFILE_KEY, control::profile_key_data(keyed))));
                with.sort_by_key(|(kind, _)| *kind);
                (TYPE_MESSAGE, control::attach(with))
            }
            Demo::Control(control) => control.encode()?,
            Demo::Unknown(_) => return Err(Error::Unsupported),
        };
        Ok(Frame::new(sent_at_ms, kind, body).encode())
    }

    fn decode(bytes: &[u8]) -> Result<(u64, Option<GroupTag>, Self), Error> {
        let frame = Frame::decode(bytes)?;
        let body = frame.body.as_slice();
        let mut group = None;
        let content = match frame.kind {
            TYPE_MESSAGE => {
                let with = control::attachments(body)?;
                group = control::group_in(&with)?;
                let mut content = Demo::Ping;
                for item in &with {
                    match item.kind {
                        WITH_TEXT => {
                            let text = String::from_utf8(item.data.as_slice().to_vec()).map_err(|_| Error::Format)?;
                            content = Demo::Text(text);
                        }
                        WITH_MEDIA => {
                            let i: Item = oyip::decode(item.data.as_slice())?;
                            content = Demo::Media(Media {
                                id: i.id,
                                key: i.key,
                                sha256: i.sha256,
                                size: i.size,
                                width: i.width,
                                height: i.height,
                            });
                        }
                        _ => {}
                    }
                }
                content
            }
            other => match Control::decode(other, body)? {
                Some(control) => Demo::Control(control),
                None => Demo::Unknown(other),
            },
        };
        Ok((frame.sent_at, group, content))
    }

    fn profile_key_of(bytes: &[u8]) -> Option<KeyedBy> {
        let frame = Frame::decode(bytes).ok()?;
        if frame.kind != TYPE_MESSAGE || frame.body.as_slice().is_empty() {
            return None;
        }
        control::profile_key_in(&control::attachments(frame.body.as_slice()).ok()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Message;

    #[test]
    fn every_kind_round_trips() {
        let media = Media { id: [1; 16], key: [2; 32], sha256: [3; 32], size: 9, width: 1, height: 2 };
        let tag = GroupTag { key: [4; 32], revision: 2 };
        for (content, group) in [
            (Demo::Ping, None),
            (Demo::Text("hello".into()), Some(tag)),
            (Demo::Media(media), Some(tag)),
            (Demo::Control(Control::Receipt), None),
        ] {
            let message = Message { sent_at_ms: 7, group, content };
            let bytes = message.encode_with_key(Some(([9; 32], 3))).unwrap();
            assert_eq!(Message::<Demo>::decode(&bytes).unwrap(), message);
        }
        let ping = Message { sent_at_ms: 7, group: None, content: Demo::Ping };
        assert_eq!(
            Message::<Demo>::profile_key_of(&ping.encode_with_key(Some(([9; 32], 3))).unwrap()),
            Some(([9; 32], 3))
        );
    }
}
