//! Photos and videos (spec 3.2, 4.3): each sealed under its own key and uploaded as a blob; key, hash and size go in
//! the Yo. The hub never sees the key, the picture, or who fetches. Uploads and fetches never hold the client.

use crate::AppContent;
use crate::{Client, Error, Response, Result, Transport};
use oyip::net::api::{self, status, HEADER_BLOB_ACK, HEADER_BODY_HASH};
use oyip::net::limits::MAX_BLOB_FETCHES;
use oyip::sha256;
use std::sync::Arc;

use oyip::seal::media;
pub use oyip::seal::media::{without_key, Media, MAX_MEDIA_LEN};

/// Seals a photo or video under a new key, with a new id: what the Yo carries, and the ciphertext to upload.
pub fn seal(plain: &[u8], width: u16, height: u16) -> Result<(Media, Vec<u8>)> {
    media::seal(plain, width, height, crate::identity::random, crate::identity::random).map_err(|error| match error {
        oyip::Error::Size => Error::Protocol("media size"),
        _ => Error::Internal("seal"),
    })
}

/// The same sealed media for an upload of its own (`Error::MediaClosed`): under a new id, as a hub may still count the
/// fetches of the blob before.
pub fn again(media: &Media) -> Media {
    Media { id: crate::identity::random(), ..media.clone() }
}

/// Opens a fetched blob: its size and hash must be the ones the Yo named, then it must decrypt.
pub fn open(media: &Media, ciphertext: &[u8]) -> Result<Vec<u8>> {
    media::open(media, ciphertext).map_err(Error::Protocol)
}

/// Fetches a blob without the client or identity (spec 4.3) and checks it against the Yo. `None`: unavailable.
/// Call `ack` only after the opened file is durably stored.
pub fn fetch(transport: &dyn Transport, media: &Media) -> Result<Option<Vec<u8>>> {
    let response = transport.request("GET", &api::blob_path(&media.id), &[], &[]).map_err(Error::Network)?;
    match response.status {
        status::OK if response.body.len() == media.size as usize && sha256(&response.body) == media.sha256 => {
            Ok(Some(response.body))
        }
        // Not the bytes the Yo named. Given up, not tried again: a sender can name a hash its blob does not have, and
        // a retry would fetch the whole blob again and again. Bytes changed on the direct transfer look the same; only
        // availability is lost, which whoever sits in between can take anyway (spec 4.1).
        status::OK => Err(Error::Protocol("media hash")),
        status::NOT_FOUND => Ok(None),
        other => Err(Error::Refused(other)),
    }
}

/// `fetch` without holding the blob: its bytes counted and hashed as they come, then dropped. Whether they were the
/// ones the Yo named (`Some`), none (gone at the hub); a blob of other bytes is an error, as for `fetch`.
pub fn fetch_checked(transport: &dyn Transport, media: &Media) -> Result<Option<()>> {
    use sha2::Digest;
    struct Check {
        hash: sha2::Sha256,
        len: u64,
        limit: u64,
    }
    impl std::io::Write for Check {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.len += bytes.len() as u64;
            if self.len > self.limit {
                return Err(std::io::Error::other("more than the Yo named"));
            }
            self.hash.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut check = Check { hash: sha2::Sha256::new(), len: 0, limit: u64::from(media.size) };
    match transport.get_into(&api::blob_path(&media.id), &mut check) {
        Ok(status::OK) if check.len == u64::from(media.size) && check.hash.finalize()[..] == media.sha256 => {
            Ok(Some(()))
        }
        Ok(status::OK) => Err(Error::Protocol("media hash")),
        Ok(status::NOT_FOUND) => Ok(None),
        Ok(other) => Err(Error::Refused(other)),
        // More bytes than the Yo named: the sink refused them.
        Err(_) if check.len > check.limit => Err(Error::Protocol("media hash")),
        Err(error) => Err(Error::Network(error)),
    }
}

/// What a device's acknowledgements are tagged with (`Client::ack_key`, `ack_once`): the hub cannot tell whose they
/// are, nor that two blobs' are the same device's, but counts one sent again once.
#[derive(Clone)]
pub struct AckKey([u8; 32]);

impl AckKey {
    fn tag(&self, id: &oyip::seal::control::BlobId) -> [u8; 16] {
        let mut tag = [0; 16];
        oyip::seal::storage::hkdf(&self.0, &[b"oy blob ack v1", id.as_slice()].concat(), &mut tag);
        tag
    }
}

/// Acknowledges a durably stored blob anonymously. A lost answer can consume another fetch on retry (`ack_once` not).
pub fn ack(transport: &dyn Transport, id: &oyip::seal::control::BlobId) -> Result<()> {
    acknowledge(transport, id, &[])
}

/// `ack`, tagged: sent again after a lost answer it is the same acknowledgement (a hub from before the tag counts
/// another fetch).
pub fn ack_once(transport: &dyn Transport, key: &AckKey, id: &oyip::seal::control::BlobId) -> Result<()> {
    acknowledge(transport, id, &[(HEADER_BLOB_ACK.to_owned(), oyip::b64(&key.tag(id)))])
}

fn acknowledge(
    transport: &dyn Transport,
    id: &oyip::seal::control::BlobId,
    headers: &[(String, String)],
) -> Result<()> {
    let response = transport.request("DELETE", &api::blob_path(id), headers, &[]).map_err(Error::Network)?;
    match response.status {
        status::NO_CONTENT | status::NOT_FOUND => Ok(()),
        other => Err(Error::Refused(other)),
    }
}

/// The path of a blob, for a fetch by other means.
pub fn blob_path(id: &oyip::seal::control::BlobId) -> String {
    api::blob_path(id)
}

/// `fetch` and `open` in one.
pub fn fetch_open(transport: &dyn Transport, media: &Media) -> Result<Option<Vec<u8>>> {
    fetch(transport, media)?.map(|ciphertext| open(media, &ciphertext)).transpose()
}

/// A signed upload of a sealed blob, made under the client (`Client::upload`) and sent without it.
pub struct Upload {
    transport: Arc<dyn Transport>,
    path: String,
    headers: Vec<(String, String)>,
}

impl Upload {
    /// Sends the blob. `Refused(429)` and `Refused(507)` are "later": sign anew with `Client::upload` and send again.
    pub fn send(&self, ciphertext: &[u8]) -> Result<()> {
        self.send_new(ciphertext).map(|_| ())
    }

    /// `send`, telling whether this try stored it (else one before did, maybe for another number of fetches).
    pub(crate) fn send_new(&self, ciphertext: &[u8]) -> Result<bool> {
        let response: Response =
            self.transport.request("PUT", &self.path, &self.headers, ciphertext).map_err(Error::Network)?;
        match response.status {
            status::CREATED => Ok(true),
            // The id is random: a blob with it is this one, stored by a try whose answer was lost.
            status::CONFLICT => Ok(false),
            status::GONE => Err(Error::Replaced),
            other => Err(Error::Refused(other)),
        }
    }
}

/// Whether an upload's refusal means "later": the core's one rule (`crate::retry_later`).
pub use crate::retry_later;

impl<C: AppContent> Client<C> {
    /// Signs the upload of a sealed blob for `fetches` fetches; each try needs its own signature.
    pub fn upload(&mut self, media: &Media, fetches: u32) -> Result<Upload> {
        self.upload_at(media, api::blob_put_path(&media.id, fetches.clamp(1, MAX_BLOB_FETCHES)))
    }

    /// Signs the upload of a sealed blob to `path`.
    pub(crate) fn upload_at(&mut self, media: &Media, path: String) -> Result<Upload> {
        let (mut headers, _) = self.sign_hash("PUT", &path, &media.sha256);
        headers.push((HEADER_BODY_HASH.to_owned(), oyip::b64(&media.sha256)));
        self.persist()?;
        Ok(Upload { transport: self.transport.clone(), path, headers })
    }

    /// Seal envelopes to `envelope::SMALL_BUCKETS` (spec 4.1): over OHTTP a one-device Yo then fits the smallest
    /// bucket. Only once receivers accept the small bucket: those before it drop such envelopes.
    pub fn set_small_envelopes(&mut self, small: bool) {
        self.small_envelopes = small;
    }

    /// Drops the keys of received media before any event is kept, for a client that never opens them (YoGPT).
    pub fn forget_media_keys(&mut self) {
        self.media_keys_forgotten = true;
    }

    /// What this device's acknowledgements are tagged with (`ack_once`), the same as long as it is registered.
    pub fn ack_key(&self) -> AckKey {
        AckKey(self.state.auth_secret)
    }

    /// The transport, for fetches that need no client (`fetch`).
    pub fn transport(&self) -> Arc<dyn Transport> {
        self.transport.clone()
    }

    /// Starts writing to `to` as the first send would and answers how many fetches media to them is for: the upload
    /// needs their device before the Yo can go.
    pub fn open_chat(&mut self, to: &str) -> Result<(u32, Vec<crate::Event<C>>)> {
        let result = self.open_chat_inner(to);
        self.finish_with(result)
    }

    fn open_chat_inner(&mut self, to: &str) -> Result<u32> {
        if let Some(fetches) = self.media_fetches(to) {
            return Ok(fetches);
        }
        let handle = oyip::net::handle::Handle::parse(to)?;
        if self.is_me(&handle) {
            return Err(Error::Protocol("sending to oneself"));
        }
        // As a send: what waits goes and is received first; offline, nothing can be opened.
        match self.deliver().and_then(|()| self.receive_all(0)) {
            // Too many requests: the one for their devices would be the next.
            Err(error) if self.limited(&error) => return Err(error),
            Err(error) if !crate::retryable(&error) => return Err(error),
            _ => {}
        }
        let user = self.send_target(&handle)?;
        self.check_sendable(user.as_deref())?;
        let user = match user.filter(|u| self.has_chat(u)) {
            Some(user) => user,
            None => self.start_chat(&handle)?,
        };
        self.fetches_for(&user).ok_or(Error::Internal("devices"))
    }

    /// The fetch count once this device can send media to the recipient.
    pub fn media_fetches(&self, to: &str) -> Option<u32> {
        let handle = oyip::net::handle::Handle::parse(to).ok()?;
        self.fetches_for(&self.known_user(&handle)?)
    }

    fn fetches_for(&self, user: &str) -> Option<u32> {
        let devices = &self.state.contacts.get(user)?.devices;
        (!devices.is_empty()).then_some(devices.len() as u32)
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
    use std::sync::Mutex;

    type Call = (String, Vec<(String, String)>);

    /// A transport that streams a blob's answer in small pieces, as one that never holds it does.
    struct Pieces(u16, Vec<u8>);
    impl Transport for Pieces {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            unreachable!("a blob's fetch streams")
        }
        fn get_into(&self, _: &str, sink: &mut dyn std::io::Write) -> std::result::Result<u16, String> {
            if self.0 == 200 {
                for piece in self.1.chunks(7) {
                    sink.write_all(piece).map_err(|e| e.to_string())?;
                }
            }
            Ok(self.0)
        }
    }

    /// A blob checked as it comes: the bytes the Yo named, none at the hub, other bytes, more bytes than named.
    #[test]
    fn a_blob_is_checked_as_it_streams() {
        let (media, sealed) = seal(&[5; 1000], 1, 1).unwrap();
        assert_eq!(fetch_checked(&Pieces(200, sealed.clone()), &media).unwrap(), Some(()));
        assert_eq!(fetch_checked(&Pieces(404, Vec::new()), &media).unwrap(), None);
        let mut other = sealed.clone();
        other[3] ^= 1;
        assert!(matches!(fetch_checked(&Pieces(200, other), &media), Err(Error::Protocol(_))));
        let mut longer = sealed.clone();
        longer.extend_from_slice(&[0; 64]);
        assert!(matches!(fetch_checked(&Pieces(200, longer), &media), Err(Error::Protocol(_))));
        assert!(matches!(fetch_checked(&Pieces(200, sealed[..500].to_vec()), &media), Err(Error::Protocol(_))));
    }

    struct Wire {
        response: Response,
        calls: Mutex<Vec<Call>>,
    }

    impl Transport for Wire {
        fn request(
            &self,
            method: &str,
            _: &str,
            headers: &[(String, String)],
            body: &[u8],
        ) -> std::result::Result<Response, String> {
            assert!(body.is_empty());
            self.calls.lock().unwrap().push((method.into(), headers.to_vec()));
            Ok(self.response.clone())
        }
    }

    #[test]
    fn fetching_and_opening_never_acknowledge_even_on_invalid_media() {
        let (m, ciphertext) = seal(b"photo", 1, 1).unwrap();
        let wire = Wire { response: Response { status: status::OK, body: ciphertext }, calls: Mutex::new(vec![]) };
        assert_eq!(fetch_open(&wire, &m).unwrap(), Some(b"photo".to_vec()));
        let wrong_key = Media { key: [0; 32], ..m.clone() };
        assert!(fetch_open(&wire, &wrong_key).is_err());
        let wrong_size = Media { size: m.size + 1, ..m.clone() };
        assert!(fetch_open(&wire, &wrong_size).is_err());
        let wrong_hash = Media { sha256: [0; 32], ..m };
        assert!(fetch_open(&wire, &wrong_hash).is_err());
        let calls = wire.calls.lock().unwrap();
        assert_eq!(calls.len(), 4);
        for (method, headers) in calls.iter() {
            assert_eq!(method, "GET");
            assert!(headers.is_empty());
        }
    }

    #[test]
    fn explicit_ack_is_anonymous_and_failures_are_returned_for_retry() {
        for (status, expected) in
            [(204, Ok(())), (404, Ok(())), (429, Err(Error::Refused(429))), (503, Err(Error::Refused(503)))]
        {
            let wire = Wire { response: Response { status, body: vec![] }, calls: Mutex::new(vec![]) };
            let key = AckKey([3; 32]);
            assert_eq!(ack(&wire, &[1; 16]), expected);
            assert_eq!(ack_once(&wire, &key, &[1; 16]), expected);
            assert_eq!(ack_once(&wire, &key, &[1; 16]), expected);
            let calls = wire.calls.lock().unwrap();
            assert_eq!(calls[0], ("DELETE".into(), vec![]));
            // Its tag alone, the same again: nothing of who asks.
            assert_eq!((calls[1].0.as_str(), calls[1].1.len()), ("DELETE", 1));
            assert_eq!(calls[1].1[0].0, HEADER_BLOB_ACK);
            assert_eq!(calls[1], calls[2]);
        }
        let tag = |key: u8, id: u8| AckKey([key; 32]).tag(&[id; 16]);
        assert!(tag(1, 1) != tag(1, 2) && tag(1, 1) != tag(2, 1), "another blob's, another device's");
    }
}
