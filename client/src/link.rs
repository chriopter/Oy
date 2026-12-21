//! Linking a device (spec 2.5). The new device opens a link (`start`), shows its `text` (a QR code, or text to paste)
//! and waits (`wait`); the old device reads it (`offer`), and only after the owner's tap (the app's) seals the account
//! to it (`Client::link_approve`). The new device then registers with the bundle's account secret as an added device
//! (`Client::register_username` with it, `legacy_storage_key` from `Linked::legacy_storage_key`) and loads the storage.
use crate::error::{Error, Result};
use crate::AppContent;
use crate::{Client, Transport};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use oyip::net::api::{self, status};
use oyip::{b64, decode, encode, unb64};

type Kem = hpke::kem::X25519HkdfSha256;
type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::AesGcm128;

/// What the text a new device shows starts with.
pub const PREFIX: &str = "yo-link:";
/// Link v2 (ML-KEM-1024, spec 2.5): the text holds the SHA-256 of the new device's key, the key is at the hub.
pub const PREFIX_PQ: &str = "yo-link2:";
const LABEL_PQ: &[u8] = b"yo link v2";
const INFO: &[u8] = b"yo link bundle";
const ENC_LEN: usize = 32;

/// A link this device opened: its id, the one-time key's secret (keep it until `wait` has the bundle), and the text
/// to show (`yo-link:<id>.<public key>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub secret: [u8; 32],
    pub text: String,
    /// Link v2: the key is ML-KEM-1024 from HKDF(secret), the text holds its hash.
    pub pq: bool,
}

/// A link another device showed, read from its text: where and to whom the bundle goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub id: String,
    /// v1: the X25519 key; v2: the SHA-256 of the ML-KEM-1024 key at the hub.
    pub key: [u8; 32],
    pub pq: bool,
}

/// What the old device handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    pub username: String,
    pub account_secret: [u8; 32],
    /// The storage key if it is not the one the account secret gives (an account migrated from the old keys).
    pub legacy_storage_key: Option<[u8; 32]>,
    /// Link v2: the account, and for an account with a vault its vault key and an admit token (spec 2.6).
    pub user_id: Option<[u8; 16]>,
    pub vault_key: Option<[u8; 32]>,
    pub admit: Option<[u8; 32]>,
    /// Link v2: the new device's link key, kept as its mailbox (`Client::register_linked`).
    pub mailbox_seed: Option<[u8; 64]>,
}

/// A v2 link's ML-KEM-1024 key from the request's secret.
fn pq_key(secret: &[u8; 32]) -> (oyip::seal::vault::MailboxKey, [u8; 64]) {
    let mut seed = [0; 64];
    oyip::seal::storage::hkdf(secret, b"yo link v2 key", &mut seed);
    (oyip::seal::vault::MailboxKey::from_seed(&seed), seed)
}

fn keys(secret: &[u8; 32]) -> (<Kem as hpke::Kem>::PrivateKey, <Kem as hpke::Kem>::PublicKey) {
    <Kem as hpke::Kem>::derive_keypair(secret)
}

fn id_bytes(id: &str) -> Result<[u8; 16]> {
    unb64(id).ok().and_then(|id| id.try_into().ok()).ok_or(Error::Protocol("link id"))
}

/// Opens a link at the hub (anonymous). The ML-KEM-1024 key of a v2 link goes with it (spec 2.5): a hub that keeps it
/// (an app with the vault) answers `ID.pq` and the code is v2's, `yo-link2:<id>.<hash>`; any other hub ignores it and
/// the code is v1's, `yo-link:<id>.<X25519 key>`, both from the same 32 random bytes. `Refused(404)`: the hub adds no
/// devices.
pub fn start(transport: &dyn Transport) -> Result<Request> {
    let secret = crate::identity::random::<32>();
    let pq_public = pq_key(&secret).0.public();
    let response = transport.request("POST", api::LINK, &[], &pq_public).map_err(Error::Network)?;
    if response.status != status::OK {
        return Err(Error::Refused(response.status));
    }
    let answer = String::from_utf8(response.body).map_err(|_| Error::Protocol("link id"))?;
    let (id, pq) = match answer.strip_suffix(".pq") {
        Some(id) => (id.to_owned(), true),
        None => (answer, false),
    };
    id_bytes(&id)?;
    let text = match pq {
        true => format!("{PREFIX_PQ}{id}.{}", b64(&oyip::sha256(&pq_public))),
        false => format!("{PREFIX}{id}.{}", b64(&keys(&secret).1.to_bytes())),
    };
    Ok(Request { id, secret, text, pq })
}

/// Reads a link's text (`yo-link:<id>.<public key>`, or v2's `yo-link2:<id>.<hash>`). Nothing is sent: the owner
/// confirms first.
pub fn offer(text: &str) -> Result<Offer> {
    let text = text.trim();
    let (rest, pq) = match text.strip_prefix(PREFIX_PQ) {
        Some(rest) => (rest, true),
        None => (text.strip_prefix(PREFIX).ok_or(Error::Protocol("link"))?, false),
    };
    let (id, key) = rest.split_once('.').ok_or(Error::Protocol("link"))?;
    id_bytes(id)?;
    let key: [u8; 32] = unb64(key).ok().and_then(|k| k.try_into().ok()).ok_or(Error::Protocol("link key"))?;
    Ok(Offer { id: id.to_owned(), key, pq })
}

/// Waits up to `wait_s` for the bundle (the hub ends the link as it hands it out): `None` none yet, `Refused(404)` the
/// link is over (expired or taken).
pub fn wait(transport: &dyn Transport, request: &Request, wait_s: u64) -> Result<Option<Linked>> {
    let path = format!("{}?wait={wait_s}", api::link_path(&request.id));
    let response = transport.request("GET", &path, &[], &[]).map_err(Error::Network)?;
    match response.status {
        status::OK if request.pq => open_pq(request, &response.body).map(Some),
        status::OK => open(request, &response.body).map(Some),
        status::NO_CONTENT => Ok(None),
        // Too many requests from this address says nothing about the link: none yet, once that time is over.
        status::RATE_LIMITED => {
            let wait_ms = match crate::refused(&response) {
                Error::Limited(ms) => ms,
                _ => crate::LIMIT_WAIT_MS,
            };
            std::thread::sleep(std::time::Duration::from_millis(wait_ms.min(wait_s * 1000)));
            Ok(None)
        }
        other => Err(Error::Refused(other)),
    }
}

/// Opens a sealed bundle: `enc` (32 bytes), then the ciphertext; the link id is the aad.
pub fn open(request: &Request, sealed: &[u8]) -> Result<Linked> {
    let bad = || Error::Protocol("link bundle");
    if sealed.len() <= ENC_LEN {
        return Err(bad());
    }
    let (enc, ciphertext) = sealed.split_at(ENC_LEN);
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| bad())?;
    let aad = id_bytes(&request.id)?;
    let plain = hpke::single_shot_open::<Aead, Kdf, Kem>(
        &OpModeR::Base,
        &keys(&request.secret).0,
        &enc,
        INFO,
        ciphertext,
        &aad,
    )
    .map_err(|_| bad())?;
    let bundle: api::LinkBundle = decode(&plain)?;
    let username = String::from_utf8(bundle.username.as_slice().to_vec()).map_err(|_| bad())?;
    let derived = oyip::seal::storage::key(&bundle.account_secret);
    let legacy_storage_key = (bundle.storage_key != derived).then_some(bundle.storage_key);
    Ok(Linked {
        username,
        account_secret: bundle.account_secret,
        legacy_storage_key,
        user_id: None,
        vault_key: None,
        admit: None,
        mailbox_seed: None,
    })
}

/// Opens a v2 bundle (`LinkBundle2` sealed to the link's ML-KEM-1024 key, the link id as aad).
pub fn open_pq(request: &Request, sealed: &[u8]) -> Result<Linked> {
    let bad = || Error::Protocol("link bundle");
    let (key, seed) = pq_key(&request.secret);
    let aad = id_bytes(&request.id)?;
    let plain = key.open(LABEL_PQ, &aad, sealed).ok_or_else(bad)?;
    let bundle: api::LinkBundle2 = decode(&plain)?;
    let username = String::from_utf8(bundle.username.as_slice().to_vec()).map_err(|_| bad())?;
    let derived = oyip::seal::storage::key(&bundle.account_secret);
    Ok(Linked {
        username,
        account_secret: bundle.account_secret,
        legacy_storage_key: (bundle.storage_key != derived).then_some(bundle.storage_key),
        user_id: Some(bundle.user_id),
        vault_key: bundle.vault_key,
        admit: bundle.admit,
        mailbox_seed: Some(seed),
    })
}

/// Seals a bundle to `offer`'s key, its id as aad.
pub fn seal(offer: &Offer, bundle: &api::LinkBundle) -> Result<Vec<u8>> {
    let key = <Kem as hpke::Kem>::PublicKey::from_bytes(&offer.key).map_err(|_| Error::Protocol("link key"))?;
    let aad = id_bytes(&offer.id)?;
    let (enc, ciphertext) = hpke::single_shot_seal::<Aead, Kdf, Kem>(&OpModeS::Base, &key, INFO, &encode(bundle), &aad)
        .map_err(|_| Error::Internal("hpke"))?;
    Ok([enc.to_bytes().as_slice(), &ciphertext].concat())
}

impl<C: AppContent> Client<C> {
    /// The owner confirmed (spec 2.5: never without that tap): seals this account (username, account secret, storage
    /// key) to the new device and leaves it at the link. `Refused(404)`: the link is over; `Refused(409)`: answered.
    pub fn link_approve(&mut self, offer: &Offer) -> Result<()> {
        let username = self.state.username.clone().ok_or(Error::Protocol("no username"))?;
        let storage_key =
            self.state.legacy_storage_key.unwrap_or_else(|| oyip::seal::storage::key(&self.state.account_secret));
        if offer.pq {
            return self.link_approve_pq(offer, username, storage_key);
        }
        // An account with a vault takes a device only with an admit token (spec 2.6): v1 links cannot carry one. In the
        // dry run the account key still registers a device: a v1 link as before.
        if self.has_vault() && self.state.vault_enforced {
            return Err(Error::Protocol("link v1 for an account with a vault"));
        }
        let bundle = api::LinkBundle {
            username: username.into_bytes().into(),
            account_secret: self.state.account_secret,
            storage_key,
        };
        let sealed = seal(offer, &bundle)?;
        let response = self.signed("PUT", &api::link_path(&offer.id), &sealed)?;
        crate::expect(response, status::NO_CONTENT).map(drop)
    }
}

impl<C: AppContent> Client<C> {
    /// Link v2: the key from the hub checked against the code's hash, then the bundle sealed to it; with the vault, the
    /// vault key and a fresh admit token in it (this device lets the new one in for `ADMIT_MS`).
    fn link_approve_pq(&mut self, offer: &Offer, username: String, storage_key: [u8; 32]) -> Result<()> {
        let response = self.unsigned("GET", &api::link_key_path(&offer.id), &[], &[])?;
        let public = crate::expect(response, status::OK)?.body;
        if oyip::sha256(&public) != offer.key {
            return Err(Error::Protocol("link key"));
        }
        // The vault key as it is now: another device may have drawn a new one since this device last looked.
        if self.has_vault() {
            self.vault_sync()?;
        }
        let (vault_key, admit) = match self.state.vault.as_ref().map(|held| held.key) {
            Some(key) => (Some(key), Some(self.admit_device()?)),
            None => (None, None),
        };
        let bundle = api::LinkBundle2 {
            username: username.into_bytes().into(),
            user_id: crate::user_bytes(&self.state.user_id)?,
            account_secret: self.state.account_secret,
            storage_key,
            vault_key,
            admit,
        };
        let aad = id_bytes(&offer.id)?;
        let sealed = oyip::seal::vault::seal_to(
            &public,
            LABEL_PQ,
            &aad,
            &encode(&bundle),
            crate::identity::random(),
            crate::identity::random(),
        )
        .map_err(|_| Error::Protocol("link key"))?;
        let response = self.signed("PUT", &api::link_path(&offer.id), &sealed)?;
        crate::expect(response, status::NO_CONTENT).map(drop)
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

    /// Many phones on one Wi-Fi: a limit by address while the new device waits is no end of its link.
    #[test]
    fn a_limit_while_waiting_does_not_end_the_link() {
        struct Limited(&'static [u8]);
        impl Transport for Limited {
            fn request(
                &self,
                _: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<crate::Response, String> {
                Ok(crate::Response { status: status::RATE_LIMITED, body: self.0.to_vec() })
            }
        }
        let request = Request { id: "ab".repeat(16), secret: [1; 32], text: String::new(), pq: false };
        let began = std::time::Instant::now();
        assert_eq!(wait(&Limited(b"ip 300"), &request, 1).map(|l| l.is_none()), Ok(true));
        assert!(began.elapsed() >= std::time::Duration::from_secs(1), "not asked again at once");
        assert_eq!(wait(&Limited(b""), &request, 0).map(|l| l.is_none()), Ok(true));
    }

    #[test]
    fn a_bundle_opens_only_with_its_key_and_link_id() {
        let secret = [7; 32];
        let id = b64(&[1; 16]);
        let request = Request {
            id: id.clone(),
            secret,
            text: format!("{PREFIX}{id}.{}", b64(&keys(&secret).1.to_bytes())),
            pq: false,
        };
        let offer = offer(&request.text).unwrap();
        let bundle =
            api::LinkBundle { username: b"Max".to_vec().into(), account_secret: [3; 32], storage_key: [4; 32] };
        let sealed = seal(&offer, &bundle).unwrap();
        let linked = open(&request, &sealed).unwrap();
        assert_eq!((linked.username.as_str(), linked.account_secret), ("Max", [3; 32]));
        assert_eq!(linked.legacy_storage_key, Some([4; 32]));
        let other = Request { id: b64(&[2; 16]), ..request.clone() };
        assert!(open(&other, &sealed).is_err(), "another link id");
        let stranger = Request { secret: [8; 32], ..request.clone() };
        assert!(open(&stranger, &sealed).is_err(), "another key");
        assert!(super::offer("yo-link:nonsense").is_err());
    }
}
