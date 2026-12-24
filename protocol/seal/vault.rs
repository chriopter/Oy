//! The account's vault and its doors (spec 2.6): what only the account's devices read.
//!
//! One random vault key seals the vault (the account identity's private keys and the account's own data) and the
//! storage (spec 4.3, `storage_key`). The vault key is sealed to mailboxes: an ML-KEM-1024 key per door (recovery
//! key, passkey, synced keychain), derived from the door's secret, and one per signed-in device. The account identity
//! (ML-DSA-87) signs the roster: which devices and doors the account has, with a serial no device goes back from.
//! Pure post-quantum where Oy owns both ends; the libsignal account key stays as libsignal designs it and is bound to
//! the identity by both signatures (`Binding`).

use crate::net::vault::{self as wire, Mailbox, DOOR_ID_LEN, TOKEN_LEN};
use crate::seal::aead;
use crate::seal::storage::hkdf;
use crate::{sha256, Error, UserId, KEY_LEN};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tls_codec::{TlsDeserializeBytes, TlsSerialize, TlsSize, VLBytes};
use zeroize::Zeroizing;

/// An ML-DSA-87 public key (FIPS 204).
pub const IDENTITY_KEY_LEN: usize = 2592;
/// An ML-DSA-87 signature.
pub const IDENTITY_SIGNATURE_LEN: usize = 4627;
/// An ML-KEM-1024 encapsulation key (FIPS 203).
pub const MAILBOX_KEY_LEN: usize = 1568;
/// An ML-KEM-1024 ciphertext.
pub const MAILBOX_CIPHERTEXT_LEN: usize = 1568;
/// The seed of an ML-KEM-1024 key pair (d ‖ z).
pub const MAILBOX_SEED_LEN: usize = 64;
/// A sealed vault key: the ML-KEM ciphertext, then the key under ChaCha20-Poly1305 (nonce, 32 bytes, tag).
pub const SEALED_KEY_LEN: usize = MAILBOX_CIPHERTEXT_LEN + 12 + 32 + 16;
/// The format of the vault's contents.
pub const FORMAT: u8 = 1;
/// The format of `Binding`: 2 names the network and the app the identity is for; one of format 1 (neither) is read no
/// more.
pub const BINDING_FORMAT: u8 = 2;
/// The longest network or app name a binding carries.
pub const MAX_SCOPE_LEN: usize = 63;
/// The format of `Roster`: 3 commits to the vault key and the vault, binds each door to the identity and chains to the
/// roster before (issue #20, K2/K3a); one of format 2 or 1 is read no more (a test network makes its vaults again).
pub const ROSTER_FORMAT: u8 = 3;

const MAILBOX_LABEL: &[u8] = b"yo mailbox v1";
const VAULT_LABEL: &[u8] = b"yo vault v1";
const ROSTER_LABEL: &[u8] = b"yo roster v1";
const IDENTITY_LABEL: &[u8] = b"yo identity v1";
const OFFER_LABEL: &[u8] = b"yo vault mailbox offer v1";

// ---- doors ----

/// What a door's secret is (spec 2.6): its kind, and the bytes everything about it is derived from.
#[derive(Clone)]
pub struct DoorSecret {
    pub kind: u8,
    ikm: Zeroizing<Vec<u8>>,
}

impl DoorSecret {
    /// The recovery key's door: its backup key (libsignal's `BackupKey` of the `AccountEntropyPool`).
    pub fn recovery_key(pool: &crate::seal::backup::AccountEntropyPool) -> Self {
        let backup_key = libsignal_account_keys::BackupKey::derive_from_account_entropy_pool(pool);
        DoorSecret { kind: wire::DOOR_RECOVERY_KEY, ikm: Zeroizing::new(backup_key.0.to_vec()) }
    }

    /// The passkey's door: its WebAuthn PRF output (salt SHA-256("yo backup v1"), as backup v3).
    pub fn passkey(prf: &[u8]) -> Self {
        DoorSecret { kind: wire::DOOR_PASSKEY, ikm: Zeroizing::new(prf.to_vec()) }
    }

    /// The synced keychain's door: 32 random bytes of its own, in the keychain item.
    pub fn keychain(secret: &[u8; 32]) -> Self {
        DoorSecret { kind: wire::DOOR_KEYCHAIN, ikm: Zeroizing::new(secret.to_vec()) }
    }

    fn derive<const N: usize>(&self, what: &str) -> Zeroizing<[u8; N]> {
        let name = match self.kind {
            wire::DOOR_RECOVERY_KEY => "recovery key",
            wire::DOOR_PASSKEY => "passkey",
            _ => "keychain",
        };
        let mut out = Zeroizing::new([0; N]);
        hkdf(&self.ikm, format!("yo door v1 {what} {name}").as_bytes(), &mut *out);
        out
    }

    /// Where the hub finds the door: HKDF(secret, "yo door v1 id KIND"), 16 bytes.
    pub fn id(&self) -> [u8; DOOR_ID_LEN] {
        *self.derive("id")
    }

    /// What opens it at the hub: HKDF(secret, "yo door v1 token KIND"); the hub keeps only its SHA-256.
    pub fn token(&self) -> Zeroizing<[u8; TOKEN_LEN]> {
        self.derive("token")
    }

    /// The SHA-256 of the token, as the hub keeps it.
    pub fn verifier(&self) -> [u8; 32] {
        sha256(&*self.token())
    }

    /// The door's binding to its account (issue #20, K3a): HKDF(HKDF(secret, "yo door v1 binding KIND"),
    /// "yo door binding v1" ‖ user id ‖ SHA-256(identity key)), in the signed roster beside the door. Only who holds the
    /// door's secret makes it: a vault a hub makes up for this door under an identity of its own cannot carry it.
    pub fn binding(&self, user: &UserId, identity_key: &[u8]) -> [u8; 32] {
        let key = self.derive::<32>("binding");
        let mut out = [0; 32];
        hkdf(&*key, &[b"yo door binding v1".as_slice(), user, &sha256(identity_key)].concat(), &mut out);
        out
    }

    /// The door's mailbox: an ML-KEM-1024 key pair from HKDF(secret, "yo door v1 mailbox KIND"), 64 bytes.
    pub fn mailbox(&self) -> MailboxKey {
        MailboxKey::from_seed(&self.derive("mailbox"))
    }
}

// ---- mailboxes (ML-KEM-1024) ----

/// An ML-KEM-1024 key pair that opens one mailbox: a door's (derived) or a device's (random, in its state).
pub struct MailboxKey(ml_kem::ml_kem_1024::DecapsulationKey);

impl MailboxKey {
    pub fn from_seed(seed: &[u8; MAILBOX_SEED_LEN]) -> Self {
        MailboxKey(ml_kem::ml_kem_1024::DecapsulationKey::from_seed((*seed).into()))
    }

    /// The encapsulation key, its `MAILBOX_KEY_LEN` bytes.
    pub fn public(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    /// Bytes sealed to this key with `seal_to` under `label` and `aad`, `None` if they do not open.
    pub fn open(&self, label: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (ct, wrapped) = sealed.split_at_checked(MAILBOX_CIPHERTEXT_LEN)?;
        let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct).ok()?;
        let shared = Zeroizing::new(<[u8; 32]>::from(self.0.decapsulate(&ct)));
        let key = labelled_key(label, &shared, &self.public());
        aead::open(&key, aad, wrapped).map(Zeroizing::new)
    }

    /// The vault key sealed to this mailbox (`seal_key`), `None` if it does not open.
    pub fn open_key(&self, user: &UserId, mailbox_id: &[u8], sealed: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let (ct, wrapped) = sealed.split_at_checked(MAILBOX_CIPHERTEXT_LEN)?;
        let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct).ok()?;
        let shared = Zeroizing::new(<[u8; 32]>::from(self.0.decapsulate(&ct)));
        let key = wrap_key(&shared, &self.public());
        let plain = Zeroizing::new(aead::open(&key, &mailbox_aad(user, mailbox_id), wrapped)?);
        plain.as_slice().try_into().ok().map(Zeroizing::new)
    }
}

/// HKDF(ML-KEM shared secret, label ‖ SHA-256(public key)).
fn labelled_key(label: &[u8], shared: &[u8; 32], public: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf(shared, &[label, &sha256(public)].concat(), &mut *key);
    key
}

/// Seals `plain` to an ML-KEM-1024 public key: ciphertext ‖ ChaCha20-Poly1305 under HKDF(shared secret, label ‖
/// SHA-256(public key)), `aad` bound. `m` and `nonce`: fresh random bytes. (Linking, spec 2.5.)
pub fn seal_to(
    public: &[u8],
    label: &[u8],
    aad: &[u8],
    plain: &[u8],
    m: [u8; 32],
    nonce: [u8; 12],
) -> Result<Vec<u8>, Error> {
    let encoded = ml_kem::Key::<ml_kem::ml_kem_1024::EncapsulationKey>::try_from(public).map_err(|_| Error::Format)?;
    let ek = ml_kem::ml_kem_1024::EncapsulationKey::new(&encoded).map_err(|_| Error::Format)?;
    let (ct, shared) = ek.encapsulate_deterministic(&m.into());
    let shared = Zeroizing::new(<[u8; 32]>::from(shared));
    let key = labelled_key(label, &shared, public);
    Ok([ct.as_slice(), &aead::seal(&key, aad, plain, nonce)].concat())
}

/// The key the vault key is wrapped under: HKDF(ML-KEM shared secret, "yo mailbox v1" ‖ SHA-256(public key)).
fn wrap_key(shared: &[u8; 32], public: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf(shared, &[MAILBOX_LABEL, &sha256(public)].concat(), &mut *key);
    key
}

fn mailbox_aad(user: &UserId, mailbox_id: &[u8]) -> Vec<u8> {
    [MAILBOX_LABEL, user, mailbox_id].concat()
}

/// Seals the vault key to a mailbox's public key: ML-KEM-1024 ciphertext ‖ ChaCha20-Poly1305(wrap key, vault key),
/// the user and the mailbox id as aad. `m` and `nonce`: fresh random bytes.
pub fn seal_key(
    public: &[u8],
    user: &UserId,
    mailbox_id: &[u8],
    vault_key: &[u8; 32],
    m: [u8; 32],
    nonce: [u8; 12],
) -> Result<Vec<u8>, Error> {
    let encoded = ml_kem::Key::<ml_kem::ml_kem_1024::EncapsulationKey>::try_from(public).map_err(|_| Error::Format)?;
    let ek = ml_kem::ml_kem_1024::EncapsulationKey::new(&encoded).map_err(|_| Error::Format)?;
    let (ct, shared) = ek.encapsulate_deterministic(&m.into());
    let shared = Zeroizing::new(<[u8; 32]>::from(shared));
    let key = wrap_key(&shared, public);
    Ok([ct.as_slice(), &aead::seal(&key, &mailbox_aad(user, mailbox_id), vault_key, nonce)].concat())
}

/// Whether bytes are an ML-KEM-1024 encapsulation key (FIPS 203's modulus check).
pub fn mailbox_key_usable(public: &[u8]) -> bool {
    ml_kem::Key::<ml_kem::ml_kem_1024::EncapsulationKey>::try_from(public)
        .ok()
        .is_some_and(|encoded| ml_kem::ml_kem_1024::EncapsulationKey::new(&encoded).is_ok())
}

// ---- the vault ----

/// The key the storage (spec 4.3) is sealed under once the account has a vault: HKDF(vault key, "yo storage v2").
pub fn storage_key(vault_key: &[u8; 32]) -> [u8; 32] {
    let mut key = [0; 32];
    hkdf(vault_key, b"yo storage v2", &mut key);
    key
}

fn vault_aad(user: &UserId, serial: u64) -> Vec<u8> {
    [VAULT_LABEL, user, &serial.to_be_bytes()].concat()
}

/// What the vault holds. JSON, so a field an app adds later is kept by every device that does not know it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct Contents {
    pub format: u8,
    /// The libsignal account key's private key (Curve25519), as libsignal serializes it.
    #[serde(with = "b64")]
    pub account_secret: Vec<u8>,
    /// The ML-DSA-87 identity's seed (ξ, 32 bytes).
    #[serde(with = "b64")]
    pub identity_seed: Vec<u8>,
    pub username: String,
    /// The recovery key (libsignal `AccountEntropyPool`), so a device can show it again; none until made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key: Option<String>,
    /// The doors the account has, as the devices know them: what the app tells the person (spec 2.6, backup status).
    #[serde(default)]
    pub doors: Vec<DoorNote>,
    /// The account's profile key (zkgroup, spec 3.3) and its generation: a mutable field of the vault, new on a block.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "b64_option")]
    pub profile_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub profile_key_gen: u32,
    /// The devices' names, by device key (hex): only the account's devices read them; the hub sees ciphertext.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub device_names: BTreeMap<String, String>,
    /// Each passkey door's name and WebAuthn credential id, by door id (hex): only the account's devices read them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub passkeys: BTreeMap<String, PasskeyNote>,
    /// The old path is off for this account (`vault_enforce`, spec 2.6): once true, true for good. Sealed with the
    /// rest, so the hub cannot take it back; a device that opens the vault takes it over, whatever the hub says.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enforced: bool,
    /// Fields of later versions, kept as they are.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

impl Contents {
    /// A vault's first contents: the account's two private keys and its username.
    pub fn new(account_secret: &[u8; KEY_LEN], identity_seed: &[u8; 32], username: &str) -> Self {
        let mut contents = Contents::default();
        contents.format = FORMAT;
        contents.account_secret = account_secret.to_vec();
        contents.identity_seed = identity_seed.to_vec();
        contents.username = username.to_owned();
        contents
    }
}

impl std::fmt::Debug for Contents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Contents").field("username", &self.username).field("doors", &self.doors).finish_non_exhaustive()
    }
}

impl Drop for Contents {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.account_secret.zeroize();
        self.identity_seed.zeroize();
        if let Some(key) = self.recovery_key.as_mut() {
            key.zeroize();
        }
        self.profile_key.zeroize();
    }
}

/// A door as the vault notes it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DoorNote {
    pub kind: u8,
    #[serde(with = "b64")]
    pub id: Vec<u8>,
    pub created_ms: u64,
    /// The person confirmed it (typed part of the recovery key back, or saved its code); a keychain door: it opened
    /// the vault on another device.
    #[serde(default)]
    pub confirmed: bool,
}

/// A passkey door's own note in the vault: its name and WebAuthn credential id (for `excludeCredentials`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PasskeyNote {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub credential: Vec<u8>,
}

/// Seals the vault's contents under the vault key at `serial` (padded as storage: 1, 4 or 16 KiB).
pub fn seal_vault(
    vault_key: &[u8; 32],
    user: &UserId,
    serial: u64,
    contents: &Contents,
    nonce: [u8; 12],
) -> Result<wire::Vault, Error> {
    let plain = Zeroizing::new(serde_json::to_vec(contents).map_err(|_| Error::Format)?);
    let data = crate::seal::storage::seal_padded(vault_key, &vault_aad(user, serial), &plain, || nonce)?;
    if data.len() > wire::MAX_VAULT_DATA {
        return Err(Error::Size);
    }
    Ok(wire::Vault { serial, data: data.into() })
}

/// Opens a sealed vault: under that key, for that user, at the serial it names.
pub fn open_vault(vault_key: &[u8; 32], user: &UserId, vault: &wire::Vault) -> Result<Contents, Error> {
    let aad = vault_aad(user, vault.serial);
    let plain = Zeroizing::new(
        crate::seal::storage::open_padded(vault_key, &aad, vault.data.as_slice()).ok_or(Error::Signature)?,
    );
    let contents: Contents = serde_json::from_slice(&plain).map_err(|_| Error::Format)?;
    if contents.format != FORMAT || contents.account_secret.len() != KEY_LEN || contents.identity_seed.len() != 32 {
        return Err(Error::Unsupported);
    }
    Ok(contents)
}

// ---- the roster and the identity (ML-DSA-87) ----

/// A device of the account: its device key, its number among the account's devices (the hub's, signed here so a
/// device is taken out by the number the roster gives it, never by one the hub maps to another), and the SHA-256 of
/// its mailbox key (zeros: none yet).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct RosterDevice {
    pub device_key: [u8; 32],
    pub slot: u8,
    pub mailbox: [u8; 32],
}

/// A door of the account: its kind, id, the SHA-256 of its mailbox key, and its binding to this account's user id and
/// identity (`DoorSecret::binding`), which only the door's secret makes: a device opening the vault through the door
/// takes it only with that (issue #20, K3a). Carried over unchanged by every write (the identity never changes).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct RosterDoor {
    pub kind: u8,
    pub id: [u8; DOOR_ID_LEN],
    pub mailbox: [u8; 32],
    pub binding: [u8; 32],
}

/// The one truth of the account (spec 2.6), signed by its identity: which devices and doors it has, which vault key
/// and which vault are its now, and which roster this one follows. `serial` is the vault's: devices keep the highest
/// they saw and refuse an older one. A device takes a vault key (from its mailbox or a door's) and a vault only as the
/// roster commits to them (issue #20, K2): a hub can seal a key of its own to a mailbox, never sign for it.
/// Self-contained for a transparency log (#9): user, identity, serial, the chain, the commitments.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct Roster {
    pub format: u8,
    pub user_id: UserId,
    pub serial: u64,
    /// SHA-256 of the identity's public key, the one that signs this roster.
    pub identity: [u8; 32],
    /// SHA-256 of the roster before (its encoded bytes, as signed); zeros for a first one (or one made again).
    pub previous: [u8; 32],
    /// `vault_commit` of the vault key.
    pub vault_commit: [u8; 32],
    /// SHA-256 of the vault's ciphertext (`Vault::data`).
    pub vault_hash: [u8; 32],
    pub devices: Vec<RosterDevice>,
    pub doors: Vec<RosterDoor>,
}

/// The vault key's commitment in the roster: HKDF(vault key, "yo vault commit v1").
pub fn vault_commit(vault_key: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    hkdf(vault_key, b"yo vault commit v1", &mut out);
    out
}

/// The account identity bound to the libsignal account key, for one network and one app: `network` the name the
/// network's apps pin for it (a domain, say), `app` the app's (`[apps.NAME]`, as the hub keeps it with the account).
/// An identity bound on one network, or for one app, is no identity on another (`verify_binding_in`).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct Binding {
    pub format: u8,
    pub network: VLBytes,
    pub app: VLBytes,
    pub user_id: UserId,
    pub account_key: [u8; KEY_LEN],
    pub identity_key: VLBytes,
    pub created_ms: u64,
}

/// What the identity signs for a roster: "yo roster v1" ‖ the roster.
pub fn roster_to_be_signed(roster: &[u8]) -> Vec<u8> {
    [ROSTER_LABEL, roster].concat()
}

/// What both keys sign for a binding: "yo identity v1" ‖ the binding.
pub fn binding_to_be_signed(binding: &[u8]) -> Vec<u8> {
    [IDENTITY_LABEL, binding].concat()
}

/// Whether `signature` is the ML-DSA-87 signature (FIPS 204, pure, empty context) of `key` over `message`.
pub fn identity_verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = EncodedVerifyingKey::<MlDsa87>::try_from(key) else { return false };
    let Ok(encoded) = EncodedSignature::<MlDsa87>::try_from(signature) else { return false };
    let Some(signature) = Signature::<MlDsa87>::decode(&encoded) else { return false };
    VerifyingKey::<MlDsa87>::decode(&key).verify_with_context(message, &[], &signature)
}

/// Whether `network` and `app` can name a binding's scope: 1 to `MAX_SCOPE_LEN` bytes of `a-z`, `0-9`, `.` and `-`.
pub fn scope_name_valid(name: &str) -> bool {
    (1..=MAX_SCOPE_LEN).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// A bound identity checked: both signatures hold, its sizes and its scope's names are right. The binding, for any
/// network and app: the hub checks the app; a client checks both (`verify_binding_in`).
pub fn verify_binding(bound: &wire::BoundIdentity) -> Result<Binding, Error> {
    let binding: Binding = crate::decode(bound.binding.as_slice())?;
    let message = binding_to_be_signed(bound.binding.as_slice());
    let names = [binding.network.as_slice(), binding.app.as_slice()];
    if binding.format != BINDING_FORMAT
        || binding.identity_key.as_slice().len() != IDENTITY_KEY_LEN
        || !names.iter().all(|n| std::str::from_utf8(n).is_ok_and(scope_name_valid))
    {
        return Err(Error::Unsupported);
    }
    let by_key = crate::xeddsa_verify(&binding.account_key, &message, bound.by_account_key.as_slice());
    let by_identity = identity_verify(binding.identity_key.as_slice(), &message, bound.by_identity.as_slice());
    match by_key && by_identity {
        true => Ok(binding),
        false => Err(Error::Signature),
    }
}

/// A bound identity checked (`verify_binding`) and for this network and this app: one bound elsewhere is
/// `Unsupported`, as if it were none.
pub fn verify_binding_in(bound: &wire::BoundIdentity, network: &str, app: &str) -> Result<Binding, Error> {
    let binding = verify_binding(bound)?;
    match binding.network.as_slice() == network.as_bytes() && binding.app.as_slice() == app.as_bytes() {
        true => Ok(binding),
        false => Err(Error::Unsupported),
    }
}

/// A device's mailbox as it offers it for the vault key (`PUT /v1/vault/mailbox`, spec 2.6): its ML-KEM-1024 public
/// key, the vault's serial it saw when it offered, the hash of the admit token it came in with (zeros: none), and the
/// account key's signature (XEdDSA) over `mailbox_to_be_signed`. A vault holder seals the vault key only to an offer
/// the account key signed for the vault of now: the hub, which lists the devices and keeps the offers, can make none,
/// and an offer it kept (a removed device's) is for a vault gone by.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct OfferedMailbox {
    pub public_key: VLBytes,
    pub serial: u64,
    pub admit: [u8; 32],
    pub by_account_key: VLBytes,
}

/// What the account key signs for a device's mailbox: "yo vault mailbox offer v1" ‖ user id ‖ device key ‖ serial (8
/// bytes, big endian) ‖ admit ‖ public key.
pub fn mailbox_to_be_signed(
    user: &UserId,
    device_key: &[u8; KEY_LEN],
    serial: u64,
    admit: &[u8; 32],
    public_key: &[u8],
) -> Vec<u8> {
    [OFFER_LABEL, user.as_slice(), device_key.as_slice(), &serial.to_be_bytes(), admit, public_key].concat()
}

/// An offered mailbox checked (`verify_offered_mailbox`): its key, the serial and the admit token's hash it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub public_key: Vec<u8>,
    pub serial: u64,
    pub admit: [u8; 32],
}

/// An offered mailbox (`OfferedMailbox`, encoded) checked: a usable key, signed by `account_key` for this user and
/// device. What it offers; whether that is for the vault of now, the holder decides.
pub fn verify_offered_mailbox(
    account_key: &[u8; KEY_LEN],
    user: &UserId,
    device_key: &[u8; KEY_LEN],
    offered: &[u8],
) -> Result<Offer, Error> {
    let offered: OfferedMailbox = crate::decode(offered)?;
    let public = offered.public_key.as_slice();
    if !mailbox_key_usable(public) {
        return Err(Error::Unsupported);
    }
    let message = mailbox_to_be_signed(user, device_key, offered.serial, &offered.admit, public);
    match crate::xeddsa_verify(account_key, &message, offered.by_account_key.as_slice()) {
        true => Ok(Offer { public_key: public.to_vec(), serial: offered.serial, admit: offered.admit }),
        false => Err(Error::Signature),
    }
}

/// A signed roster checked against the identity key: the roster.
pub fn verify_roster(identity_key: &[u8], signed: &wire::SignedRoster) -> Result<Roster, Error> {
    // A roster of an older format first: its fields differ, so the format byte decides before anything else.
    if signed.roster.as_slice().first() != Some(&ROSTER_FORMAT) {
        return Err(Error::Unsupported);
    }
    let roster: Roster = crate::decode(signed.roster.as_slice())?;
    if roster.format != ROSTER_FORMAT || roster.identity != sha256(identity_key) {
        return Err(Error::Unsupported);
    }
    match identity_verify(identity_key, &roster_to_be_signed(signed.roster.as_slice()), signed.signature.as_slice()) {
        true => Ok(roster),
        false => Err(Error::Signature),
    }
}

/// Whether a set of mailboxes is the one a roster names: every door with its key, every device with a mailbox key
/// with it, nothing else, each once.
pub fn mailboxes_match(roster: &Roster, mailboxes: &[Mailbox]) -> bool {
    let hash = |m: &Mailbox| sha256(m.public_key.as_slice());
    let doors_ok = roster.doors.iter().all(|door| {
        mailboxes.iter().filter(|m| m.kind == door.kind && m.id.as_slice() == door.id).count() == 1
            && mailboxes.iter().any(|m| m.kind == door.kind && m.id.as_slice() == door.id && hash(m) == door.mailbox)
    });
    let with_mailbox = roster.devices.iter().filter(|d| d.mailbox != [0; 32]);
    let devices_ok = with_mailbox.clone().all(|device| {
        let mine = |m: &&Mailbox| m.kind == wire::MAILBOX_DEVICE && m.id.as_slice() == device.device_key;
        mailboxes.iter().filter(mine).count() == 1 && mailboxes.iter().filter(mine).all(|m| hash(m) == device.mailbox)
    });
    doors_ok && devices_ok && mailboxes.len() == roster.doors.len() + with_mailbox.count()
}

/// The mailboxes' own checks: kinds known, ids and keys of their sizes, a door with its verifier, sealed keys whole.
pub fn mailbox_well_formed(m: &Mailbox) -> bool {
    let id_len = match m.kind {
        wire::MAILBOX_DEVICE => 32,
        wire::DOOR_RECOVERY_KEY | wire::DOOR_PASSKEY | wire::DOOR_KEYCHAIN => DOOR_ID_LEN,
        _ => return false,
    };
    let verifier_len = if m.kind == wire::MAILBOX_DEVICE { 0 } else { 32 };
    m.id.as_slice().len() == id_len
        && m.public_key.as_slice().len() == MAILBOX_KEY_LEN
        && m.sealed_key.as_slice().len() == SEALED_KEY_LEN
        && m.verifier.as_slice().len() == verifier_len
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

mod b64_option {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => s.serialize_some(&crate::b64(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?.map(|t| crate::unb64(&t).map_err(serde::de::Error::custom)).transpose()
    }
}

mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::b64(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        crate::unb64(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: UserId = [7; 16];

    fn random<const N: usize>() -> [u8; N] {
        let mut bytes = [0; N];
        getrandom::fill(&mut bytes).unwrap();
        bytes
    }

    /// An offer counts only as the account key signed it: that user, device, key, serial and admit token.
    #[test]
    fn an_offered_mailbox_holds_every_field_it_names() {
        let account = libsignal_core::curve::KeyPair::generate(&mut rand::rng());
        let account_key: [u8; KEY_LEN] = account.public_key.public_key_bytes().try_into().unwrap();
        let (device, public) = ([2; KEY_LEN], MailboxKey::from_seed(&random()).public());
        let offered = |serial: u64, admit: [u8; 32], public: &[u8], signed: &[u8]| {
            let message = mailbox_to_be_signed(&USER, &device, serial, &admit, signed);
            let signature = account.private_key.calculate_signature(&message, &mut rand::rng()).unwrap();
            crate::encode(&OfferedMailbox {
                public_key: public.to_vec().into(),
                serial,
                admit,
                by_account_key: signature.to_vec().into(),
            })
        };
        let good = offered(7, [4; 32], &public, &public);
        let offer = verify_offered_mailbox(&account_key, &USER, &device, &good).unwrap();
        assert_eq!(offer, Offer { public_key: public.clone(), serial: 7, admit: [4; 32] });
        assert!(verify_offered_mailbox(&account_key, &[8; 16], &device, &good).is_err(), "another user");
        assert!(verify_offered_mailbox(&account_key, &USER, &[3; KEY_LEN], &good).is_err(), "another device");
        let other = MailboxKey::from_seed(&random()).public();
        assert!(verify_offered_mailbox(&account_key, &USER, &device, &offered(7, [4; 32], &other, &public)).is_err());
        let mut decoded: OfferedMailbox = crate::decode(&good).unwrap();
        for change in [|o: &mut OfferedMailbox| o.serial = 8, |o: &mut OfferedMailbox| o.admit = [0; 32]] {
            let mut changed = decoded.clone();
            change(&mut changed);
            assert!(verify_offered_mailbox(&account_key, &USER, &device, &crate::encode(&changed)).is_err());
        }
        decoded.by_account_key = vec![0; 64].into();
        assert!(verify_offered_mailbox(&account_key, &USER, &device, &crate::encode(&decoded)).is_err(), "unsigned");
    }

    /// A binding is for its network and its app: both signatures over both names; one for another network or app,
    /// one of format 1 and one with a name out of the rules is none here.
    #[test]
    fn a_binding_is_for_its_network_and_app_only() {
        use ml_dsa::signature::Keypair;
        let account = libsignal_core::curve::KeyPair::generate(&mut rand::rng());
        let account_key: [u8; KEY_LEN] = account.public_key.public_key_bytes().try_into().unwrap();
        let identity = ml_dsa::SigningKey::<MlDsa87>::from_seed(&random::<32>().into());
        let bound = |format: u8, network: &str, app: &str| {
            let binding = crate::encode(&Binding {
                format,
                network: network.as_bytes().to_vec().into(),
                app: app.as_bytes().to_vec().into(),
                user_id: USER,
                account_key,
                identity_key: identity.verifying_key().encode().to_vec().into(),
                created_ms: 1,
            });
            let message = binding_to_be_signed(&binding);
            let by_identity = identity.expanded_key().sign_internal(&[&[0, 0], &message], &random::<32>().into());
            wire::BoundIdentity {
                binding: binding.into(),
                by_account_key: account
                    .private_key
                    .calculate_signature(&message, &mut rand::rng())
                    .unwrap()
                    .to_vec()
                    .into(),
                by_identity: by_identity.encode().to_vec().into(),
            }
        };
        let good = bound(BINDING_FORMAT, "hub.example", "yo");
        assert_eq!(verify_binding_in(&good, "hub.example", "yo").unwrap().app.as_slice(), b"yo");
        assert_eq!(verify_binding(&good).unwrap().network.as_slice(), b"hub.example");
        assert_eq!(verify_binding_in(&good, "dev.example", "yo"), Err(Error::Unsupported), "another network");
        assert_eq!(verify_binding_in(&good, "hub.example", "todo"), Err(Error::Unsupported), "another app");
        assert_eq!(verify_binding(&bound(1, "hub.example", "yo")), Err(Error::Unsupported), "format 1");
        assert_eq!(verify_binding(&bound(BINDING_FORMAT, "Hub", "yo")), Err(Error::Unsupported), "not a name");
        assert_eq!(verify_binding(&bound(BINDING_FORMAT, "hub.example", "")), Err(Error::Unsupported), "no app");
        // The names are signed: changed, neither signature holds.
        let mut changed: Binding = crate::decode(good.binding.as_slice()).unwrap();
        changed.network = b"dev.example".to_vec().into();
        let forged = wire::BoundIdentity { binding: crate::encode(&changed).into(), ..good.clone() };
        assert_eq!(verify_binding_in(&forged, "dev.example", "yo"), Err(Error::Signature));
        assert!(scope_name_valid(&"a".repeat(MAX_SCOPE_LEN)) && !scope_name_valid(&"a".repeat(MAX_SCOPE_LEN + 1)));
    }

    #[test]
    fn a_mailbox_opens_only_with_its_key_for_its_user_and_id() {
        let mailbox = MailboxKey::from_seed(&random());
        let public = mailbox.public();
        assert_eq!(public.len(), MAILBOX_KEY_LEN);
        assert!(mailbox_key_usable(&public));
        let vault_key = random();
        let sealed = seal_key(&public, &USER, b"door", &vault_key, random(), random()).unwrap();
        assert_eq!(sealed.len(), SEALED_KEY_LEN);
        assert_eq!(*mailbox.open_key(&USER, b"door", &sealed).unwrap(), vault_key);
        assert!(mailbox.open_key(&[8; 16], b"door", &sealed).is_none(), "another user");
        assert!(mailbox.open_key(&USER, b"other", &sealed).is_none(), "another mailbox");
        assert!(MailboxKey::from_seed(&random()).open_key(&USER, b"door", &sealed).is_none(), "another key");
        let mut cut = sealed.clone();
        cut[3] ^= 1;
        assert!(mailbox.open_key(&USER, b"door", &cut).is_none(), "a changed ciphertext");
        assert!(!mailbox_key_usable(&[0xff; MAILBOX_KEY_LEN]), "coefficients past the modulus");
    }

    #[test]
    fn each_door_derives_its_own_id_token_and_mailbox() {
        let secret = random::<32>();
        let keychain = DoorSecret::keychain(&secret);
        let passkey = DoorSecret::passkey(&secret);
        assert_ne!(keychain.id(), passkey.id(), "the kind is in every label");
        assert_ne!(*keychain.token(), *passkey.token());
        assert_ne!(keychain.mailbox().public(), passkey.mailbox().public());
        assert_eq!(keychain.mailbox().public(), DoorSecret::keychain(&secret).mailbox().public(), "derived again");
        assert_eq!(keychain.verifier(), sha256(&*keychain.token()));
        let pool = crate::seal::backup::AccountEntropyPool::generate(&mut rand::rng());
        let code = DoorSecret::recovery_key(&pool);
        assert_eq!(code.id(), DoorSecret::recovery_key(&pool).id());
        assert_ne!(code.id(), keychain.id());
    }

    #[test]
    fn a_vault_opens_at_its_serial_only() {
        let key = random();
        let contents = Contents::new(&[1; 32], &[2; 32], "LEO");
        let vault = seal_vault(&key, &USER, 3, &contents, random()).unwrap();
        assert_eq!(vault.data.as_slice().len(), 1024, "padded to the first bucket");
        assert_eq!(open_vault(&key, &USER, &vault).unwrap(), contents);
        let older = wire::Vault { serial: 2, data: vault.data.clone() };
        assert!(open_vault(&key, &USER, &older).is_err(), "another serial");
        assert!(open_vault(&random(), &USER, &vault).is_err());
        // A field of a later version stays.
        let mut later = contents.clone();
        later.other.insert("settings".into(), serde_json::json!({"x": 1}));
        let vault = seal_vault(&key, &USER, 4, &later, random()).unwrap();
        assert_eq!(open_vault(&key, &USER, &vault).unwrap().other["settings"]["x"], 1);
    }

    #[test]
    fn passkey_notes_round_trip_and_stay_optional() {
        let mut contents = Contents::new(&[1; 32], &[2; 32], "LEO");
        // Without passkeys, the field is omitted and still parses back empty.
        let without = serde_json::to_string(&contents).unwrap();
        assert!(!without.contains("\"passkeys\""));
        assert!(serde_json::from_str::<Contents>(&without).unwrap().passkeys.is_empty());
        // Passkey notes round-trip, and empty fields stay omitted.
        let note = PasskeyNote { name: "YubiKey".into(), credential: vec![1, 2, 3, 4] };
        let empty = PasskeyNote { name: String::new(), credential: vec![] };
        assert_eq!(serde_json::to_string(&empty).unwrap(), "{}");
        assert_eq!(serde_json::from_str::<PasskeyNote>("{}").unwrap(), empty);
        contents.passkeys.insert("0102".into(), note.clone());
        contents.passkeys.insert("0304".into(), empty.clone());
        // Unknown future fields survive alongside passkeys.
        let mut value = serde_json::to_value(&contents).unwrap();
        value["future"] = serde_json::json!({"n": 7});
        let parsed: Contents = serde_json::from_value(value).unwrap();
        let key = random();
        let vault = seal_vault(&key, &USER, 1, &parsed, random()).unwrap();
        let opened = open_vault(&key, &USER, &vault).unwrap();
        assert_eq!(opened.passkeys.get("0102"), Some(&note));
        assert_eq!(opened.passkeys.get("0304"), Some(&empty));
        assert_eq!(opened.other["future"]["n"], 7);
    }

    #[test]
    fn roster_mailboxes_must_be_exactly_the_ones_named() {
        let door = MailboxKey::from_seed(&random());
        let device = MailboxKey::from_seed(&random());
        let mailbox = |kind, id: Vec<u8>, key: &MailboxKey, verifier: Vec<u8>| Mailbox {
            kind,
            id: id.into(),
            public_key: key.public().into(),
            sealed_key: vec![0; SEALED_KEY_LEN].into(),
            verifier: verifier.into(),
        };
        let boxes = vec![
            mailbox(wire::DOOR_KEYCHAIN, vec![1; 16], &door, vec![9; 32]),
            mailbox(wire::MAILBOX_DEVICE, vec![2; 32], &device, vec![]),
        ];
        assert!(boxes.iter().all(mailbox_well_formed));
        let roster = Roster {
            format: ROSTER_FORMAT,
            user_id: USER,
            serial: 1,
            identity: [0; 32],
            previous: [0; 32],
            vault_commit: [0; 32],
            vault_hash: [0; 32],
            devices: vec![
                RosterDevice { device_key: [2; 32], slot: 1, mailbox: sha256(&device.public()) },
                RosterDevice { device_key: [3; 32], slot: 2, mailbox: [0; 32] },
            ],
            doors: vec![RosterDoor {
                kind: wire::DOOR_KEYCHAIN,
                id: [1; 16],
                mailbox: sha256(&door.public()),
                binding: [0; 32],
            }],
        };
        assert!(mailboxes_match(&roster, &boxes));
        assert!(!mailboxes_match(&roster, &boxes[..1]), "a device's mailbox missing");
        let mut extra = boxes.clone();
        extra.push(mailbox(wire::DOOR_PASSKEY, vec![4; 16], &door, vec![9; 32]));
        assert!(!mailboxes_match(&roster, &extra), "a door the roster does not name");
        let swapped = vec![mailbox(wire::DOOR_KEYCHAIN, vec![1; 16], &device, vec![9; 32]), boxes[1].clone()];
        assert!(!mailboxes_match(&roster, &swapped), "another key behind the door");
    }
}
