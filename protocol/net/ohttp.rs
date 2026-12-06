//! Oblivious HTTP with ML-KEM-1024 (spec 4.1): RFC 9458's framing, written here because the `ohttp` crate knows only
//! X25519, P-256 and X-Wing. Pure post-quantum, as both ends are ours: KEM ML-KEM-1024 (FIPS 203, HPKE KEM 0x0042),
//! KDF HKDF-SHA256 (0x0001), AEAD AES-256-GCM (0x0002). Both ends use libcrux's ML-KEM-1024 (formally verified, SIMD
//! where the CPU has it: far faster than the pure Rust `ml-kem`'s, which was most of a wrapped request's cost) and the
//! HPKE key schedule below; `hpke` stays only to derive the hub's key pair and as a reference in tests.
//!
//! The X25519 suite stays the `ohttp` crate's on both sides until the cutoff; both share `/v1/ohttp`, and the key id
//! (the first byte of a wrapped request) selects the key. Nothing here keeps a key: the hub hands its key in, a client
//! a pinned config.
//!
//! Request (RFC 9458 4.3): `hdr = key_id(1) ‖ kem(2) ‖ kdf(2) ‖ aead(2)`; `enc, ctx = SetupBaseS(pk, "message/bhttp
//! request" ‖ 0 ‖ hdr)`; the request is `hdr ‖ enc ‖ ctx.Seal("", bhttp)`.
//! Answer (4.4): `secret = ctx.Export("message/bhttp response", 32)`; a random 32-byte `response_nonce`;
//! `prk = Extract(enc ‖ response_nonce, secret)`; key `Expand(prk, "key", 32)`, nonce `Expand(prk, "nonce", 12)`; the
//! answer is `response_nonce ‖ AES-256-GCM(key, nonce, "", bhttp)`.

use aes_gcm::aead::{Aead, KeyInit};
use hkdf::Hkdf;
use hpke::kem::MlKem1024;
use hpke::{Kem, Serializable};
use libcrux_ml_kem::mlkem1024;
use sha2::Sha256;

/// HPKE ids (RFC 9180; ML-KEM: draft-ietf-hpke-pq).
pub const KEM_X25519: u16 = 0x0020;
pub const KEM_MLKEM1024: u16 = 0x0042;
pub const KDF_HKDF_SHA256: u16 = 0x0001;
pub const AEAD_AES_256_GCM: u16 = 0x0002;
/// An ML-KEM-1024 encapsulation key, and the `enc` (ciphertext) of a request.
pub const PUBLIC_KEY_LEN: usize = 1568;
pub const ENC_LEN: usize = 1568;
/// Key id and the three algorithm ids.
pub const HEADER_LEN: usize = 7;
/// A key config (`application/ohttp-keys` item): header without the KDF and AEAD, the key, one suite.
pub const CONFIG_LEN: usize = 1 + 2 + PUBLIC_KEY_LEN + 2 + 4;
/// What wrapping adds to a request: header, `enc`, tag.
pub const REQUEST_OVERHEAD: usize = HEADER_LEN + ENC_LEN + TAG_LEN;
/// What wrapping adds to an answer: its nonce and tag.
pub const RESPONSE_OVERHEAD: usize = RESPONSE_NONCE_LEN + TAG_LEN;

const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
/// max(Nn, Nk).
const RESPONSE_NONCE_LEN: usize = 32;
const REQUEST_LABEL: &[u8] = b"message/bhttp request";
const RESPONSE_LABEL: &[u8] = b"message/bhttp response";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("ohttp: malformed")]
    Format,
    #[error("ohttp: another key or suite")]
    Unsupported,
    #[error("ohttp: does not open")]
    Open,
    #[error("ohttp: no randomness")]
    Random,
}

/// The KEM a key config (or a wrapped request) names, if it is long enough to name one.
pub fn kem_of(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(1..3)?.try_into().ok()?))
}

fn header(id: u8) -> [u8; HEADER_LEN] {
    let [k0, k1] = KEM_MLKEM1024.to_be_bytes();
    let [d0, d1] = KDF_HKDF_SHA256.to_be_bytes();
    let [a0, a1] = AEAD_AES_256_GCM.to_be_bytes();
    [id, k0, k1, d0, d1, a0, a1]
}

fn info(header: &[u8; HEADER_LEN]) -> Vec<u8> {
    let mut info = Vec::with_capacity(REQUEST_LABEL.len() + 1 + HEADER_LEN);
    info.extend_from_slice(REQUEST_LABEL);
    info.push(0);
    info.extend_from_slice(header);
    info
}

/// The answer's AEAD from the request's exported secret, its `enc` and the answer's nonce.
fn response_cipher(secret: &[u8; KEY_LEN], enc: &[u8], response_nonce: &[u8]) -> (aes_gcm::Aes256Gcm, [u8; NONCE_LEN]) {
    let mut salt = Vec::with_capacity(enc.len() + response_nonce.len());
    salt.extend_from_slice(enc);
    salt.extend_from_slice(response_nonce);
    let (_, prk) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(&salt), secret);
    let (mut key, mut nonce) = ([0u8; KEY_LEN], [0u8; NONCE_LEN]);
    prk.expand(b"key", &mut key).expect("32 bytes");
    prk.expand(b"nonce", &mut nonce).expect("12 bytes");
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).expect("a 32-byte key");
    zeroize::Zeroize::zeroize(&mut key);
    (cipher, nonce)
}

/// A hub's ML-KEM-1024 OHTTP key, derived from 32 bytes of key material (HPKE `DeriveKeyPair`), as the X25519 key
/// is: the same key file format, so the key is the material and its key id.
/// libcrux's key type is not wiped when dropped; a hub keeps its key for as long as it runs.
pub struct PrivateKey {
    id: u8,
    pair: mlkem1024::MlKem1024KeyPair,
}

impl PrivateKey {
    /// HPKE's `DeriveKeyPair` gives the 64-byte seed (d ‖ z); FIPS 203's key generation from that seed is the same
    /// key in any implementation, which the derived public keys confirm once here.
    pub fn derive(id: u8, ikm: &[u8; 32]) -> PrivateKey {
        let (secret, public) = MlKem1024::derive_keypair(ikm);
        let mut seed: [u8; 64] = secret.to_bytes().as_slice().try_into().expect("a 64-byte seed");
        let pair = mlkem1024::generate_key_pair(seed);
        zeroize::Zeroize::zeroize(&mut seed);
        assert_eq!(pair.pk(), public.to_bytes().as_slice(), "ML-KEM-1024 from the seed: the same public key");
        PrivateKey { id, pair }
    }

    pub fn id(&self) -> u8 {
        self.id
    }

    /// Its key config, as apps pin it and `/.well-known/yo-ohttp` lists it.
    pub fn config(&self) -> Vec<u8> {
        let mut config = Vec::with_capacity(CONFIG_LEN);
        config.extend_from_slice(&header(self.id)[..3]);
        config.extend_from_slice(self.pair.pk());
        config.extend_from_slice(&4u16.to_be_bytes());
        config.extend_from_slice(&header(self.id)[3..]);
        config
    }

    /// Where a request's `enc` lies.
    pub fn enc(request: &[u8]) -> Option<&[u8]> {
        request.get(HEADER_LEN..HEADER_LEN + ENC_LEN)
    }

    /// A wrapped request opened: its Binary HTTP message and the key its answer goes back under.
    pub fn decapsulate(&self, request: &[u8]) -> Result<(Vec<u8>, ResponseKey), Error> {
        let hdr = header(self.id);
        if request.len() < REQUEST_OVERHEAD {
            return Err(Error::Format);
        }
        if request[..HEADER_LEN] != hdr {
            return Err(Error::Unsupported);
        }
        let enc = &request[HEADER_LEN..HEADER_LEN + ENC_LEN];
        let ciphertext: mlkem1024::MlKem1024Ciphertext = enc.try_into().map_err(|_| Error::Format)?;
        let mut shared = mlkem1024::decapsulate(self.pair.private_key(), &ciphertext);
        let schedule = Schedule::base(&shared, &info(&hdr));
        zeroize::Zeroize::zeroize(&mut shared[..]);
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&schedule.key).expect("a 32-byte key");
        // The first (and only) message of the context: its nonce is the base nonce.
        let plain =
            cipher.decrypt(&schedule.base_nonce.into(), &request[HEADER_LEN + ENC_LEN..]).map_err(|_| Error::Open)?;
        let secret = schedule.export(RESPONSE_LABEL);
        Ok((plain, ResponseKey { secret, enc: enc.to_vec() }))
    }
}

/// HPKE's key schedule in Base mode (RFC 9180 5.1, no PSK) for this suite, from the KEM's shared secret: the request's
/// key and nonce, and the exporter secret its answer is keyed from.
struct Schedule {
    key: [u8; KEY_LEN],
    base_nonce: [u8; NONCE_LEN],
    exporter: [u8; KEY_LEN],
}

impl Drop for Schedule {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
        zeroize::Zeroize::zeroize(&mut self.exporter);
    }
}

/// `"HPKE" ‖ kem ‖ kdf ‖ aead` (RFC 9180 5.1).
fn suite_id() -> [u8; 10] {
    let mut id = *b"HPKE\0\0\0\0\0\0";
    id[4..].copy_from_slice(&header(0)[1..]);
    id
}

/// `LabeledExtract` (RFC 9180 4): the pseudorandom key.
fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let input = [&b"HPKE-v1"[..], &suite_id(), label, ikm].concat();
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &input);
    prk.as_slice().try_into().expect("32 bytes")
}

/// `LabeledExpand` (RFC 9180 4).
fn labeled_expand(prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let length = (out.len() as u16).to_be_bytes();
    let hkdf = Hkdf::<Sha256>::from_prk(prk).expect("a 32-byte key");
    hkdf.expand_multi_info(&[&length, b"HPKE-v1", &suite_id(), label, info], out).expect("a short output");
}

impl Schedule {
    fn base(shared: &[u8], info: &[u8]) -> Schedule {
        let psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(b"", b"info_hash", info);
        let context = [&[0u8][..], &psk_id_hash, &info_hash].concat(); // mode_base ‖ psk_id_hash ‖ info_hash
        let mut secret = labeled_extract(shared, b"secret", b"");
        let mut schedule = Schedule { key: [0; KEY_LEN], base_nonce: [0; NONCE_LEN], exporter: [0; KEY_LEN] };
        labeled_expand(&secret, b"key", &context, &mut schedule.key);
        labeled_expand(&secret, b"base_nonce", &context, &mut schedule.base_nonce);
        labeled_expand(&secret, b"exp", &context, &mut schedule.exporter);
        zeroize::Zeroize::zeroize(&mut secret);
        schedule
    }

    /// `Context.Export(exporter_context, 32)`.
    fn export(&self, exporter_context: &[u8]) -> [u8; KEY_LEN] {
        let mut out = [0u8; KEY_LEN];
        labeled_expand(&self.exporter, b"sec", exporter_context, &mut out);
        out
    }
}

/// What a hub needs to wrap the answer to one request.
pub struct ResponseKey {
    secret: [u8; KEY_LEN],
    enc: Vec<u8>,
}

impl Drop for ResponseKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

impl ResponseKey {
    /// The answer wrapped: a fresh nonce, then the sealed Binary HTTP message.
    pub fn encapsulate(&self, answer: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; RESPONSE_NONCE_LEN];
        getrandom::fill(&mut out).map_err(|_| Error::Random)?;
        let (cipher, nonce) = response_cipher(&self.secret, &self.enc, &out);
        out.extend(cipher.encrypt(&nonce.into(), answer).map_err(|_| Error::Open)?);
        Ok(out)
    }
}

/// A key config this side can wrap to: ML-KEM-1024 with HKDF-SHA256 and AES-256-GCM (the only suite listed).
pub struct Config {
    id: u8,
    public: mlkem1024::MlKem1024PublicKey,
}

impl Config {
    pub fn decode(config: &[u8]) -> Result<Config, Error> {
        if kem_of(config) != Some(KEM_MLKEM1024) {
            return Err(Error::Unsupported);
        }
        if config.len() != CONFIG_LEN {
            return Err(Error::Format);
        }
        let (key, rest) = config[3..].split_at(PUBLIC_KEY_LEN);
        if rest != [&4u16.to_be_bytes()[..], &header(config[0])[3..]].concat() {
            return Err(Error::Unsupported);
        }
        let public: mlkem1024::MlKem1024PublicKey = key.try_into().map_err(|_| Error::Format)?;
        if !mlkem1024::validate_public_key(&public) {
            return Err(Error::Format);
        }
        Ok(Config { id: config[0], public })
    }

    pub fn id(&self) -> u8 {
        self.id
    }

    /// A request wrapped to this key, and what opens its answer.
    pub fn encapsulate(&self, plain: &[u8]) -> Result<(Vec<u8>, ClientResponse), Error> {
        let mut randomness = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *randomness).map_err(|_| Error::Random)?;
        self.encapsulate_with(plain, &randomness)
    }

    /// `encapsulate` with the encapsulation's 32 random bytes given (FIPS 203's m): the same bytes, the same request.
    fn encapsulate_with(&self, plain: &[u8], randomness: &[u8; 32]) -> Result<(Vec<u8>, ClientResponse), Error> {
        let hdr = header(self.id);
        let (ciphertext, mut shared) = mlkem1024::encapsulate(&self.public, *randomness);
        let schedule = Schedule::base(&shared, &info(&hdr));
        zeroize::Zeroize::zeroize(&mut shared[..]);
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&schedule.key).expect("a 32-byte key");
        // The first (and only) message of the context: its nonce is the base nonce.
        let sealed = cipher.encrypt(&schedule.base_nonce.into(), plain).map_err(|_| Error::Open)?;
        let secret = schedule.export(RESPONSE_LABEL);
        let enc = ciphertext.as_slice();
        let mut request = Vec::with_capacity(HEADER_LEN + enc.len() + sealed.len());
        request.extend_from_slice(&hdr);
        request.extend_from_slice(enc);
        request.extend_from_slice(&sealed);
        Ok((request, ClientResponse { secret, enc: enc.to_vec() }))
    }
}

/// What opens the answer to one wrapped request.
pub struct ClientResponse {
    secret: [u8; KEY_LEN],
    enc: Vec<u8>,
}

impl Drop for ClientResponse {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

impl ClientResponse {
    pub fn decapsulate(&self, answer: &[u8]) -> Result<Vec<u8>, Error> {
        if answer.len() < RESPONSE_OVERHEAD {
            return Err(Error::Format);
        }
        let (response_nonce, sealed) = answer.split_at(RESPONSE_NONCE_LEN);
        let (cipher, nonce) = response_cipher(&self.secret, &self.enc, response_nonce);
        cipher.decrypt(&nonce.into(), sealed).map_err(|_| Error::Open)
    }
}

/// Key configs as `application/ohttp-keys` lists them: each with its length (2 bytes) before it.
pub fn encode_list(configs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for config in configs {
        out.extend_from_slice(&(config.len() as u16).to_be_bytes());
        out.extend_from_slice(config);
    }
    out
}

/// The configs of an `application/ohttp-keys` list.
pub fn decode_list(mut list: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut configs = Vec::new();
    while !list.is_empty() {
        let len = u16::from_be_bytes(list.get(..2).ok_or(Error::Format)?.try_into().expect("2 bytes")) as usize;
        configs.push(list.get(2..2 + len).ok_or(Error::Format)?.to_vec());
        list = &list[2 + len..];
    }
    Ok(configs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::Deserializable;

    #[test]
    fn a_request_and_its_answer_round_trip_and_fill_their_sizes() {
        let key = PrivateKey::derive(3, &[7; 32]);
        let config = key.config();
        assert_eq!(config.len(), CONFIG_LEN);
        assert_eq!((config[0], kem_of(&config)), (3, Some(KEM_MLKEM1024)));
        // Derived: the same material, the same key.
        assert_eq!(PrivateKey::derive(3, &[7; 32]).config(), config);
        assert_ne!(PrivateKey::derive(3, &[8; 32]).config(), config);

        let (request, opener) = Config::decode(&config).unwrap().encapsulate(b"hello").unwrap();
        assert_eq!(request.len(), 5 + REQUEST_OVERHEAD);
        assert_eq!(PrivateKey::enc(&request).unwrap().len(), ENC_LEN);
        let (plain, answer_key) = key.decapsulate(&request).unwrap();
        assert_eq!(plain, b"hello");
        let answer = answer_key.encapsulate(b"world").unwrap();
        assert_eq!(answer.len(), 5 + RESPONSE_OVERHEAD);
        assert_eq!(opener.decapsulate(&answer).unwrap(), b"world");

        // Another key, a changed byte, an answer to another request: nothing opens.
        assert!(PrivateKey::derive(3, &[8; 32]).decapsulate(&request).is_err());
        assert_eq!(PrivateKey::derive(4, &[7; 32]).decapsulate(&request).err(), Some(Error::Unsupported));
        let mut broken = request.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert!(key.decapsulate(&broken).is_err());
        let (_, other) = Config::decode(&config).unwrap().encapsulate(b"hello").unwrap();
        assert!(other.decapsulate(&answer).is_err());
        let mut broken = answer;
        broken[0] ^= 1;
        assert!(opener.decapsulate(&broken).is_err());
    }

    /// The hub's opening (libcrux and the key schedule here) is HPKE's: for many requests, the `hpke` crate's receiver
    /// with the same derived key opens each to the same message and exports the same answer secret.
    #[test]
    fn the_hub_opens_as_the_hpke_receiver_does() {
        let ikm = [7; 32];
        let key = PrivateKey::derive(3, &ikm);
        // The config apps pin is HPKE's derived public key, byte for byte.
        let (reference, public) = MlKem1024::derive_keypair(&ikm);
        assert_eq!(&key.config()[3..3 + PUBLIC_KEY_LEN], public.to_bytes().as_slice());
        let config = Config::decode(&key.config()).unwrap();
        for n in 0..32u8 {
            let plain = vec![n; 1 + 37 * n as usize];
            let (request, _) = config.encapsulate(&plain).unwrap();
            let enc = <MlKem1024 as Kem>::EncappedKey::from_bytes(PrivateKey::enc(&request).unwrap()).unwrap();
            let mut context = hpke::setup_receiver::<hpke::aead::AesGcm256, hpke::kdf::HkdfSha256, MlKem1024>(
                &hpke::OpModeR::Base,
                &reference,
                &enc,
                &info(&header(3)),
            )
            .unwrap();
            assert_eq!(context.open(&request[HEADER_LEN + ENC_LEN..], b"").unwrap(), plain);
            let mut exported = [0u8; KEY_LEN];
            context.export(RESPONSE_LABEL, &mut exported).unwrap();
            let (opened, answer) = key.decapsulate(&request).unwrap();
            assert_eq!(opened, plain);
            assert_eq!(answer.secret, exported);
        }
    }

    /// m, given: what the `hpke` crate's sender draws for its ML-KEM encapsulation.
    struct Fixed([u8; 32]);

    impl rand_core::TryRng for Fixed {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!("ML-KEM draws bytes")
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("ML-KEM draws bytes")
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
            out.copy_from_slice(&self.0[..out.len()]);
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for Fixed {}

    /// The client wraps as the `hpke` crate did before: for the same random m, the same request byte for byte (header,
    /// `enc`, sealed) and the same answer secret, for many sizes.
    #[test]
    fn the_client_wraps_as_hpke_does_byte_for_byte() {
        let config = Config::decode(&PrivateKey::derive(3, &[7; 32]).config()).unwrap();
        let (_, public) = MlKem1024::derive_keypair(&[7; 32]);
        for n in 0..32u8 {
            let m = [n.wrapping_mul(37).wrapping_add(1); 32];
            let plain = vec![n; 37 * n as usize];
            let (enc, mut context) = hpke::setup_sender_with_rng::<
                hpke::aead::AesGcm256,
                hpke::kdf::HkdfSha256,
                MlKem1024,
            >(&hpke::OpModeS::Base, &public, &info(&header(3)), &mut Fixed(m))
            .unwrap();
            let expected = [&header(3)[..], &enc.to_bytes(), &context.seal(&plain, b"").unwrap()].concat();
            let mut secret = [0u8; KEY_LEN];
            context.export(RESPONSE_LABEL, &mut secret).unwrap();
            let (request, opener) = config.encapsulate_with(&plain, &m).unwrap();
            assert_eq!(request, expected);
            assert_eq!(opener.secret, secret);
        }
    }

    #[test]
    fn only_the_one_suite_decodes() {
        let config = PrivateKey::derive(3, &[7; 32]).config();
        let mut x25519 = config.clone();
        x25519[1..3].copy_from_slice(&KEM_X25519.to_be_bytes());
        assert_eq!(Config::decode(&x25519).err(), Some(Error::Unsupported));
        let mut aes128 = config.clone();
        *aes128.last_mut().unwrap() = 1;
        assert_eq!(Config::decode(&aes128).err(), Some(Error::Unsupported));
        assert_eq!(Config::decode(&config[..100]).err(), Some(Error::Format));
        let mut bad_pk = config.clone();
        bad_pk[3..3 + PUBLIC_KEY_LEN].fill(0xff);
        assert_eq!(Config::decode(&bad_pk).err(), Some(Error::Format));
        let list = encode_list(&[config.clone(), vec![1, 2, 3]]);
        assert_eq!(decode_list(&list).unwrap(), [config, vec![1, 2, 3]]);
        assert!(decode_list(&list[..list.len() - 1]).is_err());
    }
}
