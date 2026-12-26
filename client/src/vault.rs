//! The account's vault on this device (spec 2.6): restoring through a door (recovery key, passkey, synced keychain),
//! doors added and taken out, the signed roster, devices taken out with a new vault key, and the hub password. The
//! one-time migration of an account from before is in `migrations/`.
//!
//! The hub holds the sealed vault, the mailboxes and the roster; a device holds the vault key, the identity's seed,
//! its own mailbox seed and its hub password, all in its state (under the state key). Every write goes through
//! `write_vault`: read what the hub has, check it (the binding, the roster's signature, a serial not older than seen),
//! change it, seal the vault key to every mailbox again, sign the new roster, write with the serial; `409` reads again.
//! What a device changes about doors is decided there too, on the vault just read (`Change`), never before on a copy.

use super::*;
use ml_dsa::{MlDsa87, SigningKey};
use oyip::net::vault::{self as wire, Mailbox, VaultState, VaultWrite};
use oyip::seal::vault::{
    self as seal, Contents, DoorNote, DoorSecret, MailboxKey, PasskeyNote, Roster, RosterDevice, RosterDoor,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub use crate::migrations::backup_v3_to_vault::Migrated;

/// Writes tried before a vault change gives up (each `409` reads the hub's again).
const WRITE_TRIES: usize = 4;
/// Passkey doors an account may hold at once. With the recovery key's one and `MAX_KEYCHAIN_DOORS` all a hub takes
/// (`MAX_DOORS`), so no kind takes another's place. (An account of a build before may hold more: they stay.)
pub const MAX_PASSKEYS: usize = 7;
/// Synced keychain doors an account may hold at once: one per cloud account or phone that backs it up.
pub const MAX_KEYCHAIN_DOORS: usize = wire::MAX_DOORS - 1 - MAX_PASSKEYS;
/// The vault's field (spec 2.6) that says which devices have a keychain door's secret: device keys by door id (hex).
/// Kept by builds that do not know it, as every field of the vault.
const KEYCHAIN_DEVICES: &str = "keychain_devices";

/// The vault as this device holds it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub key: [u8; 32],
    pub serial: u64,
    pub contents: Contents,
    /// The admit tokens this device handed out (their hashes), each with until when (wall ms) it lets a device the
    /// roster does not list yet in: the offer of a device it let in names its token (`welcome`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admitting: Vec<([u8; 32], u64)>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held").field("serial", &self.serial).finish_non_exhaustive()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Another account's identity as this device first saw it (spec 2.6): trust on first use, as the account key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityPin {
    #[serde(with = "pin_b64")]
    pub key: Vec<u8>,
    /// The highest roster serial seen: an older roster is the hub going back.
    pub serial: u64,
    /// The device keys the latest roster vouches for.
    pub devices: Vec<Key>,
    /// Those a roster checked here before it did and this one does not (the last few).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<Key>,
}

mod pin_b64 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&oyip::b64(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        oyip::unb64(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// The network and the app an account identity is bound to (spec 2.6): the app pins both, as it pins the hub's keys,
/// `network` its name for the network (a domain, say: the same for all of the network's apps, another for a test
/// network) and `app` its name there (`[apps.NAME]`). A binding made here names them; one another names is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultScope {
    pub network: String,
    pub app: String,
}

impl VaultScope {
    /// The scope, its names checked (`seal::vault::scope_name_valid`: `a-z`, `0-9`, `.`, `-`, at most 63 bytes).
    pub fn new(network: &str, app: &str) -> Result<VaultScope> {
        match seal::scope_name_valid(network) && seal::scope_name_valid(app) {
            true => Ok(VaultScope { network: network.to_owned(), app: app.to_owned() }),
            false => Err(Error::Protocol("vault scope")),
        }
    }

    /// A bound identity checked for this network and app (`seal::vault::verify_binding_in`).
    pub(crate) fn binding(&self, bound: &wire::BoundIdentity) -> Result<seal::Binding> {
        seal::verify_binding_in(bound, &self.network, &self.app).map_err(vault_error)
    }
}

/// The account identity (ML-DSA-87, FIPS 204) from its seed: it signs the roster and the binding.
pub struct Identity(SigningKey<MlDsa87>);

impl Identity {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Identity(SigningKey::from_seed(&(*seed).into()))
    }

    /// Its public key, `seal::vault::IDENTITY_KEY_LEN` bytes.
    pub fn public(&self) -> Vec<u8> {
        use ml_dsa::signature::Keypair;
        self.0.verifying_key().encode().to_vec()
    }

    /// ML-DSA-87, pure, empty context, hedged (fresh randomness with every signature).
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rnd: [u8; 32] = identity::random();
        self.0.expanded_key().sign_internal(&[&[0, 0], message], &rnd.into()).encode().to_vec()
    }
}

/// How the person's ways back stand (spec 2.6, backup status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupStatus {
    /// No vault: the account is from before, or this device cannot open it yet.
    None,
    /// A confirmed recovery key or a passkey: nothing to say.
    Safe,
    /// Only the synced keychain: "add a second way back".
    KeychainOnly,
    /// No door at all: only this device.
    OnlyThisDevice,
}

/// A vault opened through a door (`Client::open_door`), for a new device to register with.
pub struct Opened {
    pub user_id: UserId,
    pub username: String,
    /// The network and app it was checked for (`open_door`): the registration through the door goes by it.
    pub(crate) scope: VaultScope,
    pub(crate) key: [u8; 32],
    pub(crate) serial: u64,
    pub(crate) contents: Contents,
}

impl Opened {
    /// For tests: the vault key the door opened.
    #[cfg(any(test, feature = "test-support"))]
    pub fn key_for_tests(&self) -> [u8; 32] {
        self.key
    }

    /// For tests: the keys a device that comes in now opens the storage with, the account's last, unless the vault says
    /// that nothing is under it any more.
    #[cfg(any(test, feature = "test-support"))]
    pub fn storage_keys_for_tests(&self) -> Vec<[u8; 32]> {
        let noted = self.contents.other.get(STORAGE_KEYS_BEFORE).cloned().unwrap_or_default();
        let mut keys = vec![seal::storage_key(&self.key)];
        keys.extend(serde_json::from_value::<Vec<[u8; 32]>>(noted).unwrap_or_default());
        if !storage_moved(&self.contents) {
            keys.push(oyip::seal::storage::key(&self.account_secret()));
        }
        keys
    }

    /// The libsignal account key's secret from the vault.
    pub fn account_secret(&self) -> [u8; 32] {
        self.contents.account_secret.as_slice().try_into().expect("checked when opened")
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// What a vault write does to one passkey's note.
enum PasskeyEdit {
    Set { id: Vec<u8>, note: PasskeyNote },
    Rename { id: Vec<u8>, name: String },
}

/// A change to the vault, made by `write_vault` on the state the hub has.
#[derive(Default)]
struct Change {
    /// A new vault key: on a new recovery key, a passkey removed, a device taken out, a device in through a door.
    new_key: bool,
    /// Doors to add. A recovery key's replaces the one before; passkeys' and keychain doors only one of the same id.
    add_doors: Vec<DoorSecret>,
    /// Passkey or keychain doors to take out, by kind and door id.
    remove_doors: Vec<(u8, Vec<u8>)>,
    /// This device's keychain door (`keychain_door`), with the secrets its app has: the first whose door is there is
    /// this device's, else one made in this write.
    keychain: Option<Vec<[u8; 32]>>,
    /// Passkey note to set or rename.
    passkey_note: Option<PasskeyEdit>,
    /// A device to take out.
    remove: Option<Going>,
    /// Doors to mark confirmed, by kind.
    confirm: Vec<u8>,
    /// A device's name (by device key; empty: none).
    device_name: Option<(Key, String)>,
}

/// The device a write takes out: by its number, as the person chose it from the account's, or by its key (its number may
/// go to another).
#[derive(Clone, Copy)]
pub(crate) enum Going {
    Number(u8),
    Key(Key),
}

pub(crate) fn vault_error(_: oyip::Error) -> Error {
    Error::Protocol("vault")
}

/// Another account's roster older than the one known here.
const ROSTER_OLDER: &str = "roster older";

impl<C: AppContent> Client<C> {
    // ---- what the app asks ----

    /// Whether the hub keeps vaults for this app (`/.well-known/yo-hub` names `vault`, spec 2.6): only then does an
    /// app migrate or show doors. A hub before it, or without it on: `false`. Discovery: the direct transport, not
    /// OHTTP (spec 4.1).
    pub fn vault_offered(transport: &dyn Transport) -> Result<bool> {
        let response = transport.request("GET", api::FEATURES_PATH, &[], &[]).map_err(Error::Network)?;
        if response.status != status::OK {
            return Ok(false);
        }
        let features: serde_json::Value = serde_json::from_slice(&response.body).unwrap_or_default();
        Ok(features["vault"] == true)
    }

    /// What the hub says of the vault for this app (`/.well-known/yo-hub`, sent with the app's `Yo-App`; the direct
    /// transport: OHTTP carries only `/v1/`): `None`
    /// not shown to this build; `Some(enforce)` offered, `enforce` the old path off (else a dry run). For
    /// `set_vault_enforced`.
    pub fn vault_mode(transport: &dyn Transport) -> Result<Option<bool>> {
        let response = transport.request("GET", api::FEATURES_PATH, &[], &[]).map_err(Error::Network)?;
        if response.status != status::OK {
            return Ok(None);
        }
        let features: serde_json::Value = serde_json::from_slice(&response.body).unwrap_or_default();
        let enforce = features["vault_enforce"] == true;
        Ok((features["vault"] == true || enforce).then_some(enforce))
    }

    /// Whether the old path is off (`set_vault_enforced`): only then does the app's keychain item give up the
    /// account key for the keychain door.
    pub fn vault_enforced(&self) -> bool {
        self.state.vault_enforced
    }

    /// Whether `secret` is a keychain door the vault has now (else it was taken out, or a build of before replaced it):
    /// what the app checks before it writes a secret it kept aside over its keychain item.
    pub fn keychain_door_current(&self, secret: &[u8; 32]) -> bool {
        let id = DoorSecret::keychain(secret).id();
        self.state.vault.as_ref().is_some_and(|held| {
            held.contents.doors.iter().any(|d| d.kind == wire::DOOR_KEYCHAIN && d.id.as_slice() == id)
        })
    }

    /// Pins the network and app an account identity is bound to (`VaultScope`), as the app does at each start with the
    /// hub's keys. Without it there is no vault here: no migration, no door opened, no identity of a contact or of
    /// this account taken (each is refused as `Protocol("vault scope")`).
    pub fn set_vault_scope(&mut self, scope: VaultScope) {
        self.vault_scope = Some(scope);
    }

    /// A test network's build only: a vault the hub no longer has (its operator reset the app's vaults, `oy vault
    /// reset`) is made again with the same identity (spec 2.6, "Made again"). Off (the default, every build for real
    /// people): a hub that answers it has none changes nothing here, it is the hub withholding the vault. In memory: the
    /// app says so at each start.
    pub fn allow_vault_remake(&mut self, allowed: bool) {
        self.vault_remake = allowed;
    }

    /// The pinned scope (`set_vault_scope`).
    pub(crate) fn scope(&self) -> Result<&VaultScope> {
        self.vault_scope.as_ref().ok_or(Error::Protocol("vault scope"))
    }

    /// The hub's mode (`vault_mode`): the old path off, or the dry run. Saved; the app sets it at each start. Once off
    /// it stays off here (day X is one way): a later "dry run" (an older answer, a hub rolled back) changes nothing,
    /// so the storage is never sealed under the account key again.
    pub fn set_vault_enforced(&mut self, enforced: bool) -> Result<()> {
        if enforced && !self.state.vault_enforced {
            // The storage goes under the vault's key with the next sync, page by page.
            self.enforce_vault();
            self.persist()?;
        }
        Ok(())
    }

    /// Whether this device holds the account's vault.
    pub fn has_vault(&self) -> bool {
        self.state.vault.is_some()
    }

    /// The doors the vault notes (spec 2.6): kind, when made, confirmed.
    pub fn vault_doors(&self) -> Vec<DoorNote> {
        self.state.vault.as_ref().map(|held| held.contents.doors.clone()).unwrap_or_default()
    }

    /// Each passkey door's name and WebAuthn credential id, by door id (hex).
    pub fn passkey_notes(&self) -> BTreeMap<String, PasskeyNote> {
        self.state.vault.as_ref().map(|held| held.contents.passkeys.clone()).unwrap_or_default()
    }

    /// How the ways back stand. `cloud_signed_in`: the platform says an iCloud / Google account is signed in (the
    /// keychain door counts only then, and only as "probably").
    pub fn backup_status(&self, cloud_signed_in: bool) -> BackupStatus {
        let Some(held) = &self.state.vault else { return BackupStatus::None };
        let doors = &held.contents.doors;
        let has = |kind: u8, confirmed: bool| doors.iter().any(|d| d.kind == kind && (d.confirmed || !confirmed));
        if has(wire::DOOR_RECOVERY_KEY, true) || has(wire::DOOR_PASSKEY, false) {
            BackupStatus::Safe
        } else if has(wire::DOOR_KEYCHAIN, false) && (cloud_signed_in || has(wire::DOOR_KEYCHAIN, true)) {
            BackupStatus::KeychainOnly
        } else {
            BackupStatus::OnlyThisDevice
        }
    }

    // ---- keeping up ----

    /// Brings this device's vault in line with the hub's: a newer vault key opened from its own mailbox, a device it
    /// let in (or a sibling the roster lists without a mailbox) given the vault key. Nothing to do: nothing asked.
    pub fn vault_sync(&mut self) -> Result<()> {
        self.follow_vault(true)
    }

    /// `vault_sync`; `write` false: only read (from within a storage read, which a vault write with a new key
    /// begins with, and the migration's check of its keychain door).
    pub(crate) fn follow_vault(&mut self, write: bool) -> Result<()> {
        // A migration this device began, or a vault it makes again, is finished by `migrate_to_vault` (its hub
        // password, its keychain door).
        if self.state.vault_migrating.is_some() {
            return Ok(());
        }
        let state = match self.vault_get()? {
            Some(Some(state)) => state,
            // None for an account whose vault this device holds: the operator's reset of a test network.
            Some(None) if write && self.state.vault.is_some() => return self.remake_vault(),
            _ => return Ok(()),
        };
        let roster = self.check_state(&state)?;
        let user = user_bytes(&self.state.user_id)?;
        let me = self.state.device_key;
        let mut legacy_recovery_key = false;
        if let Some(mine) = state.mailboxes.iter().find(|m| m.kind == wire::MAILBOX_DEVICE && m.id.as_slice() == me) {
            let key =
                self.mailbox_key().open_key(&user, &me, mine.sealed_key.as_slice()).ok_or(Error::Protocol("vault"))?;
            // Only the vault key the signed roster commits to: a hub can seal one of its own to the mailbox, never
            // sign for it (issue #20, K2).
            if seal::vault_commit(&key) != roster.vault_commit {
                return Err(Error::Protocol("vault key"));
            }
            let mut contents = seal::open_vault(&key, &user, &state.vault).map_err(vault_error)?;
            self.check_contents(&state, &contents)?;
            // A recovery key a device of an older build kept in the vault (and so on every device): never taken into
            // this device's state, and out of the vault with a write below (issue #20, K1).
            legacy_recovery_key = drop_legacy_recovery_key(&mut contents);
            let changed =
                self.state.vault.as_ref().is_none_or(|held| held.key != *key || held.serial != state.vault.serial);
            if changed {
                let admitting = self.state.vault.as_ref().map(|held| held.admitting.clone()).unwrap_or_default();
                self.take_vault_profile_key(&contents);
                self.latch_enforced(&contents);
                self.hold_vault(Held { key: *key, serial: state.vault.serial, contents, admitting });
                // A storage this device could not open (sealed under this key before it held it) is read again.
                if self.state.storage_locked {
                    self.state.storage_fetched = false;
                }
                self.persist()?;
            }
        } else if self.state.vault.is_none() {
            // Not in yet: the mailbox offered again (a newer hub may have dropped it), for a vault holder.
            return self.offer_mailbox();
        } else if roster.devices.iter().any(|d| d.device_key == me && d.mailbox == [0; 32]) {
            // The vault made again by a sibling (`remake_vault`, after a reset) with the same identity: it lists this
            // device without a mailbox, as a first roster lists the siblings. This device offers its mailbox and
            // waits; the vault it holds stays until the new key comes (its storage under it, its devices by the
            // roster), and writes nothing over the new one (`write_vault`: a device without a mailbox is out).
            return self.offer_mailbox();
        }
        // Within a storage read only read: a vault write may begin with a storage read (a new key), which would ask
        // for the vault again. Devices waiting and a due profile are written by the next `vault_sync`.
        if self.state.vault.is_none() || !write {
            return Ok(());
        }
        // Devices waiting for the key that this device may let in (`welcome`), from a device the account still has (one
        // gone leaves its offer behind).
        let waiting: Vec<Key> =
            state.pending.iter().filter(|p| self.welcome(&roster, &user, p).is_some()).map(|p| p.device_key).collect();
        let welcome = !waiting.is_empty() && self.account_devices()?.iter().any(|d| waiting.contains(d));
        // The roster kept to the account's devices: in the dry run they come and go by the old path too (spec 2.6,
        // issue #20). One gone takes the vault key with it.
        // Once the old path is off a device comes only through a door or an admit token, which writes it in: one the
        // hub lists unasked is not added here.
        let (unlisted, gone) = self.roster_drift(&roster)?;
        // But those that came by it before it went off, once (asked of the hub: a sibling may not be known here yet).
        let due = self.state.vault_siblings_due;
        let unlisted = match due {
            true => self.account_devices()?.iter().any(|key| !roster.devices.iter().any(|d| d.device_key == *key)),
            false => unlisted && !self.state.vault_enforced,
        };
        // A device gone takes the vault key with it: `write_vault` sees that itself.
        // The old path off here, all of the storage under the vault's key, and neither yet in the vault: written in once, so
        // no hub can take it back from a device that opens the vault later (a new phone, a linked one).
        let unsealed_enforce = self.state.vault_enforced
            && self.state.storage_moved
            && self.state.vault.as_ref().is_some_and(|h| !h.contents.enforced || !storage_moved(&h.contents));
        // The keys of before it: out of the vault with the last of the storage under them, so that no device that comes in
        // later takes what a removed one could have sealed.
        let keys_done = self.storage_keys_done();
        // A held copy from before this check too (a state an older build saved).
        let stored_recovery_key =
            legacy_recovery_key || self.state.vault.as_ref().is_some_and(|h| h.contents.recovery_key.is_some());
        if welcome
            || unlisted
            || gone
            || self.state.vault_profile_due
            || unsealed_enforce
            || keys_done
            || stored_recovery_key
        {
            self.write_vault(Change::default())?;
        }
        if due && self.state.vault_siblings_due {
            self.state.vault_siblings_due = false;
            self.persist()?;
        }
        Ok(())
    }

    /// With the old path off, the vault step within an app's own syncs, so that nobody waits for another device's next
    /// start: a device with no vault that finds the storage under its key offers its mailbox (for the vault of now: each
    /// write makes the offer of before too old), at most once a minute; one that holds it looks once an hour, and as long
    /// as it has the siblings of the dry run to take in or the storage's move to note. A failure is for later.
    pub(crate) fn vault_step_quietly(&mut self) -> Result<()> {
        let state = &self.state;
        if !state.vault_enforced && state.vault.is_some() || state.vault_join_due || state.vault_migrating.is_some() {
            return Ok(());
        }
        let wanted = match &state.vault {
            None => self.shut_out(),
            Some(held) => {
                state.vault_siblings_due
                    || (state.storage_moved && !storage_moved(&held.contents))
                    || self.storage_keys_done()
                    || crate::passed((self.clock)(), state.storage_read_at, crate::storage::REREAD_MS)
            }
        };
        // It may ask for the account's devices, a lookup: not while a `429` holds those (`prepare`).
        if !wanted || self.monotonic() < self.vault_step_at || self.asks_held() {
            return Ok(());
        }
        self.vault_step_at = self.monotonic() + VAULT_STEP_MS;
        match self.follow_vault(true) {
            Err(
                error @ (Error::Refused(status::RATE_LIMITED) | Error::Limited(_) | Error::Save(_) | Error::Replaced),
            ) => {
                // One it meets holds the next, whoever asks.
                self.limited(&error);
                Err(error)
            }
            Err(error) => {
                self.note(format!("vault: {error}"));
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// No vault here, and the storage at the hub is under its key: until another device lets this one in, nothing of the
    /// storage is read or written.
    fn shut_out(&self) -> bool {
        self.state.vault.is_none() && (self.state.storage_locked || !self.state.storage_unread.is_empty())
    }

    /// This device waits until another one of the account lets it into the vault (that one's next sync does): `Some`,
    /// with how many friends added or changed here are on this device alone meanwhile, and lost if it is signed out or
    /// taken out before. Asks nobody.
    pub fn waits_for_vault(&self) -> Option<usize> {
        let state = &self.state;
        // The account has one as far as this device knows: else the storage is shut for another reason.
        let known = state.vault_enforced || state.roster_serial > 0;
        if !known || !self.shut_out() || state.vault_join_due || state.vault_migrating.is_some() {
            return None;
        }
        // Not those of whom only the profile key is newer: that one they send again.
        let saved = state.storage_saved_at;
        let mine = |user: &&String| {
            state.lists.friend(user).is_some_and(|f| {
                !f.removed.value && [f.name.at, f.color.at, f.blocked.at, f.removed.at].iter().any(|at| *at > saved)
            })
        };
        Some(state.storage_touched.iter().filter(mine).count())
    }

    /// The vault as the hub has it now, held here. A keychain door still to be saved that was in the one before and is
    /// not in this one was taken out: its secret is not handed out again, nor its door made again. A new vault key: the
    /// storage goes under it, and the one before still opens what is not yet.
    fn hold_vault(&mut self, held: Held) {
        let had = self.state.keychain_door_due.filter(|due| self.keychain_door_current(due));
        let newer = self.state.vault.as_ref().is_none_or(|before| before.serial != held.serial);
        let before = self.state.vault.as_ref().map(|before| before.key);
        let new = before != Some(held.key);
        self.state.vault = Some(held);
        if new {
            self.take_storage_keys();
            if let Some(before) = before {
                self.remember_storage_key(seal::storage_key(&before));
            }
            self.storage_rekeyed();
        } else if newer && self.state.vault.as_ref().is_some_and(|h| h.contents.other.contains_key(STORAGE_KEYS_BEFORE))
        {
            // Another device may have put something under one of them since this one read the storage: whatever it was
            // sure of (`storage_proven`) holds no more, and what did not open here may now.
            self.take_storage_keys();
            // In the dry run nothing goes under them.
            if self.sealing_storage_key().is_some() {
                self.storage_read_again();
            }
        }
        if had.is_some_and(|due| !self.keychain_door_current(&due)) {
            self.set_keychain_door_due(None);
        }
    }

    /// The vault still names storage keys of before (`STORAGE_KEYS_BEFORE`), and nothing is under them any more.
    fn storage_keys_done(&self) -> bool {
        self.storage_proven()
            && self.state.vault.as_ref().is_some_and(|held| held.contents.other.contains_key(STORAGE_KEYS_BEFORE))
    }

    /// The storage keys of before that the vault just held keeps (`STORAGE_KEYS_BEFORE`): the storage may still be under
    /// one this device never had.
    fn take_storage_keys(&mut self) {
        let noted = self.state.vault.as_ref().and_then(|held| held.contents.other.get(STORAGE_KEYS_BEFORE).cloned());
        let keys: Vec<[u8; 32]> = noted.and_then(|keys| serde_json::from_value(keys).ok()).unwrap_or_default();
        for key in keys {
            self.remember_storage_key(key);
        }
    }

    /// Notes in the vault about to be written the storage keys that may still be in use, `key` and `serial` those of the
    /// vault at the hub now and `replaced` whether this write replaces the key: the writer may be gone before it has
    /// written the storage under the new one, and who comes in through a door has none of before. Those another device
    /// noted stay, this one's own come before them, whether or not it knows yet that the old path is off; none of them
    /// once it has seen all of the storage under `key` with this very vault held: a newer one may name a key it did not
    /// look for.
    fn note_storage_keys(&self, contents: &mut Contents, key: &[u8; 32], serial: u64, replaced: bool) {
        let noted = contents.other.remove(STORAGE_KEYS_BEFORE);
        let mut keys: Vec<[u8; 32]> = Vec::new();
        let held = self.state.vault.as_ref().map(|held| held.key);
        let this = self.state.vault.as_ref().is_some_and(|held| held.key == *key && held.serial == serial);
        if !this || !self.storage_proven() {
            keys.extend(self.state.storage_key_before.iter().chain(&self.state.storage_keys_before));
            keys.extend(held.as_ref().map(seal::storage_key));
            let noted: Vec<[u8; 32]> = noted.and_then(|keys| serde_json::from_value(keys).ok()).unwrap_or_default();
            keys.retain(|key| !noted.contains(key));
            keys.extend(noted);
        }
        let now = seal::storage_key(key);
        keys.retain(|key| *key != now);
        if replaced {
            keys.push(now);
        }
        keys.drain(..keys.len().saturating_sub(crate::storage::MAX_KEYS_BEFORE));
        if !keys.is_empty() {
            contents.other.insert(STORAGE_KEYS_BEFORE.to_owned(), serde_json::json!(keys));
        }
    }

    /// The secret of the keychain door this device made and its app has not saved yet: set and cleared only here,
    /// saved with the next `persist`.
    pub(crate) fn set_keychain_door_due(&mut self, due: Option<[u8; 32]>) {
        self.state.keychain_door_due.zeroize();
        self.state.keychain_door_due = due;
    }

    /// The vault says the old path is off (`Contents::enforced`, sealed by a device that knew it and had the storage
    /// under the vault's key): latched here, for good, whatever the hub's well-known says; and no record under another
    /// key is taken in, nor a page once the vault says that of them too (spec 2.6).
    pub(crate) fn latch_enforced(&mut self, contents: &Contents) {
        if contents.enforced {
            self.enforce_vault();
            self.state.storage_vault_only = true;
            self.state.storage_moved |= storage_moved(contents);
        }
    }

    /// The mailbox key of a waiting device this device may seal the vault key to (spec 2.6): an offer the account key
    /// signed for that device and for the vault of now (`roster`'s serial; one the hub kept from before, a removed
    /// device's, is for a vault gone by), from a device the roster lists without a mailbox (a sibling from before the
    /// vault), or one it does not list yet: in the dry run any (the account key lets devices in), once enforced only
    /// one this device let in, whose offer names the hash of a token it handed out and still keeps (or, once, one from
    /// before the old path went off: `State::vault_siblings_due`).
    fn welcome(&self, roster: &Roster, user: &oyip::UserId, pending: &wire::PendingMailbox) -> Option<Vec<u8>> {
        let account_key = self.my_account_key();
        let offer =
            seal::verify_offered_mailbox(&account_key, user, &pending.device_key, pending.public_key.as_slice())
                .ok()?;
        let now = wall_ms();
        let invited = |hash: &[u8; 32]| {
            let held = self.state.vault.as_ref();
            held.is_some_and(|held| held.admitting.iter().any(|(h, until)| h == hash && now < *until))
        };
        let fits = match roster.devices.iter().find(|d| d.device_key == pending.device_key) {
            Some(listed) => listed.mailbox == [0; 32],
            None => !self.state.vault_enforced || self.state.vault_siblings_due || invited(&offer.admit),
        };
        (fits && offer.serial == roster.serial).then_some(offer.public_key)
    }

    /// Whether the account has devices the roster does not list, and whether it lists devices the account no longer
    /// has: from the siblings known here, then (on a difference) asked of the hub.
    fn roster_drift(&mut self, roster: &Roster) -> Result<(bool, bool)> {
        let me = self.state.device_key;
        let known: Vec<Key> = std::iter::once(me).chain(self.state.siblings.iter().map(|d| d.key)).collect();
        let drift = |devices: &[Key]| {
            let unlisted = devices.iter().any(|k| !roster.devices.iter().any(|d| d.device_key == *k));
            let gone = roster.devices.iter().any(|d| !devices.contains(&d.device_key));
            (unlisted, gone)
        };
        if drift(&known) == (false, false) {
            return Ok((false, false));
        }
        Ok(drift(&self.account_devices()?))
    }

    /// The vault's profile key where it is newer than this device's (a sibling rotated it, a new phone): taken. Not put
    /// into the storage: that may have a newer one, which the vault gets last.
    pub(crate) fn take_vault_profile_key(&mut self, contents: &Contents) {
        let key: Option<[u8; 32]> = contents.profile_key.as_deref().and_then(|k| k.try_into().ok());
        if let Some(key) = key.filter(|_| contents.profile_key_gen > self.state.profile_key_gen) {
            self.own_key_taken(key, contents.profile_key_gen);
            // Made for a block this device may not know of: the storage is read before the key goes to anyone.
            self.state.storage_fetched = false;
        }
    }

    // ---- device names ----

    /// Names this device for the account's devices list (spec 2.6): in the vault, so the hub never reads it.
    /// Empty: no name.
    pub fn set_device_name(&mut self, name: &str) -> Result<()> {
        let device = self.state.device_key;
        self.write_vault(Change { device_name: Some((device, name.to_owned())), ..Change::default() })
    }

    /// The name of the account's device `number`, as the vault has it.
    pub fn device_name(&self, number: u8) -> Option<String> {
        let held = self.state.vault.as_ref()?;
        let key = match number == self.state.device_number {
            true => self.state.device_key,
            false => self.signed_device(number)?,
        };
        held.contents.device_names.get(&hex(&key)).cloned()
    }

    /// The device of `number`: as the signed roster numbers it where this device has one (a hub cannot map a number to
    /// another device there), else as the hub lists the siblings.
    pub(crate) fn signed_device(&self, number: u8) -> Option<Key> {
        match self.state.roster_devices.is_empty() {
            false => self.state.roster_devices.iter().find(|(_, slot)| *slot == number).map(|(key, _)| *key),
            true => self.state.siblings.iter().find(|d| d.slot == number).map(|d| d.key),
        }
    }

    /// `vault_sync` where it is a side matter: failures wait for the next call.
    pub(crate) fn vault_sync_quietly(&mut self) {
        if let Err(error) = self.follow_vault(false) {
            self.note(format!("vault: {error}"));
        }
    }

    /// For tests: the minute between two vault steps is over.
    #[cfg(any(test, feature = "test-support"))]
    pub fn vault_steps_again_for_tests(&mut self) {
        self.vault_step_at = 0;
    }

    /// For tests: the vault key this device holds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn vault_key_for_tests(&self) -> Option<[u8; 32]> {
        self.state.vault.as_ref().map(|held| held.key)
    }

    /// For tests: the hub's vault of this account, as `GET /v1/vault` gives it (`None`: none yet).
    #[cfg(any(test, feature = "test-support"))]
    pub fn vault_state_for_tests(&mut self) -> Result<Option<VaultState>> {
        self.vault_get()?.ok_or(Error::Refused(status::NOT_FOUND))
    }

    /// For tests: the profile key and its generation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn profile_key_for_tests(&self) -> (Option<[u8; 32]>, u32) {
        (self.state.profile_key, self.state.profile_key_gen)
    }

    /// For tests: a lookup of a user (its identity checked and pinned as every lookup does).
    #[cfg(any(test, feature = "test-support"))]
    pub fn whois_for_tests(&mut self, user: &str) {
        let id = user_bytes(user).expect("a user id");
        self.lookup(&Handle::user(&id), 0, Vec::new()).expect("a lookup");
    }

    /// For tests: whether another account's identity is pinned here.
    #[cfg(any(test, feature = "test-support"))]
    pub fn identity_pinned_for_tests(&self, user: &str) -> bool {
        self.state.identities.contains_key(user)
    }

    /// For tests: the hub password.
    #[cfg(any(test, feature = "test-support"))]
    pub fn hub_password_for_tests(&self) -> Option<[u8; 32]> {
        self.state.hub_password
    }

    /// The storage key while this device holds the vault (spec 4.3 under 2.6): what a storage is opened with.
    pub(crate) fn vault_storage_key(&self) -> Option<[u8; 32]> {
        self.state.vault.as_ref().map(|held| seal::storage_key(&held.key))
    }

    /// The storage key a write seals under: the vault's once the hub has the old path off. In the dry run the account
    /// key's, which every device of the account reads (one from before the vault, one linked by v1).
    pub(crate) fn sealing_storage_key(&self) -> Option<[u8; 32]> {
        self.vault_storage_key().filter(|_| self.state.vault_enforced)
    }

    // ---- doors ----

    /// Adds the recovery key's door, replacing the one before, under a new vault key (spec 2.6: every recovery key
    /// change). The recovery key itself is kept nowhere (issue #20, K1): not in the vault, not on this device.
    pub fn set_recovery_key_door(&mut self, recovery_key: &str) -> Result<()> {
        let pool = oyip::seal::backup::parse_recovery_key(recovery_key).ok_or(Error::Protocol("recovery key"))?;
        self.write_vault(Change {
            new_key: true,
            add_doors: vec![DoorSecret::recovery_key(&pool)],
            ..Change::default()
        })
    }

    /// A new recovery key: its door replaces the one before, under a new vault key. Returned to be shown once and
    /// written down; kept nowhere (a lost one is replaced by a new one, never shown again).
    pub fn new_recovery_key(&mut self) -> Result<String> {
        let pool = crate::backup::new_recovery_key();
        let text = pool.to_string();
        self.set_recovery_key_door(&text)?;
        Ok(text)
    }

    /// Adds a passkey door (32-byte PRF output), returning its door id; the same passkey again updates its note.
    /// No new vault key: nothing loses access.
    pub fn add_passkey_door(&mut self, prf: &[u8], credential: &[u8], name: &str) -> Result<Vec<u8>> {
        if prf.len() != 32 {
            return Err(Error::Protocol("passkey"));
        }
        let door = DoorSecret::passkey(prf);
        let id = door.id().to_vec();
        let note = PasskeyNote { name: trim_name(name), credential: credential.to_vec() };
        self.write_vault(Change {
            add_doors: vec![door],
            passkey_note: Some(PasskeyEdit::Set { id: id.clone(), note }),
            ..Change::default()
        })?;
        Ok(id)
    }

    /// Removes a passkey door by id, under a new vault key so its mailbox opens nothing written after.
    pub fn remove_passkey_door(&mut self, id: &[u8]) -> Result<()> {
        if id.len() != wire::DOOR_ID_LEN {
            return Err(Error::Protocol("door"));
        }
        let remove_doors = vec![(wire::DOOR_PASSKEY, id.to_vec())];
        self.write_vault(Change { new_key: true, remove_doors, ..Change::default() })
    }

    /// Renames a passkey door by id, in the vault (empty: no name); keeps the vault key.
    pub fn rename_passkey_door(&mut self, id: &[u8], name: &str) -> Result<()> {
        if id.len() != wire::DOOR_ID_LEN {
            return Err(Error::Protocol("door"));
        }
        self.write_vault(Change {
            passkey_note: Some(PasskeyEdit::Rename { id: id.to_vec(), name: trim_name(name) }),
            ..Change::default()
        })
    }

    /// This device's door for the synced keychain (spec 2.6): its secret, for the app to save there and then call
    /// `keychain_door_saved`. `held`: the secrets the app has, the first that opens the vault given back. Else one
    /// begun here and not saved yet, else a new door beside the others: none of theirs changes, and the vault key
    /// stays. Saved here before the vault is written, so one whose write broke off (or whose app ended) is gone on
    /// with, never left at the hub with nobody knowing it. `Protocol("keychain doors")`: `MAX_KEYCHAIN_DOORS`, each a
    /// device's.
    pub fn keychain_door(&mut self, held: &[[u8; 32]]) -> Result<[u8; 32]> {
        // The vault of now first: a sibling may have made the door meanwhile, or a build of before taken it out.
        self.follow_vault(true)?;
        let has = |c: &Self| held.iter().copied().chain(c.state.keychain_door_due).find(|s| c.keychain_door_current(s));
        // Its door is there and noted as its own: nothing to write. All else is decided by the write.
        if !has(self).is_some_and(|secret| self.keychain_door_is_mine(&secret)) {
            self.write_vault(Change { keychain: Some(held.to_vec()), ..Change::default() })?;
        }
        let secret = has(self).ok_or(Error::Protocol("door"))?;
        // One begun here and not the app's now (it has another's, of the same keychain): never handed out.
        if self.state.keychain_door_due.is_some_and(|due| due != secret) {
            self.set_keychain_door_due(None);
            self.persist()?;
        }
        Ok(secret)
    }

    /// Whether the vault notes this device at `secret`'s door, and at no other.
    fn keychain_door_is_mine(&self, secret: &[u8; 32]) -> bool {
        let (id, me) = (hex(&DoorSecret::keychain(secret).id()), hex(&self.state.device_key));
        let noted = self.state.vault.as_ref().map(|held| keychain_devices(&held.contents)).unwrap_or_default();
        noted.iter().all(|(door, devices)| devices.contains(&me) == (*door == id)) && noted.contains_key(&id)
    }

    /// The secret of a keychain door to make now, saved before the write that makes it: the one begun before, unless its
    /// door was there and is gone (then it was taken out, and is never made again).
    fn keychain_door_to_make(&mut self, held: &[[u8; 32]]) -> Result<[u8; 32]> {
        let begun = self.state.keychain_door_due.filter(|due| !held.contains(due) && !self.keychain_door_current(due));
        if let Some(secret) = begun {
            return Ok(secret);
        }
        let secret: [u8; 32] = identity::random();
        self.set_keychain_door_due(Some(secret));
        if let Err(error) = self.persist() {
            self.set_keychain_door_due(None);
            return Err(error);
        }
        Ok(secret)
    }

    /// Takes one keychain door out by id, under a new vault key so its mailbox opens nothing written after (a cloud
    /// account someone else is in). A device that still has its secret makes itself a new one (`keychain_door`): signed
    /// out of that cloud account, or taken out with it (`remove_device`), it does not.
    pub fn remove_keychain_door(&mut self, id: &[u8]) -> Result<()> {
        if id.len() != wire::DOOR_ID_LEN {
            return Err(Error::Protocol("door"));
        }
        let remove_doors = vec![(wire::DOOR_KEYCHAIN, id.to_vec())];
        self.write_vault(Change { new_key: true, remove_doors, ..Change::default() })
    }

    /// The person confirmed a door: typed part of the recovery key back, saved its code (spec 2.6).
    pub fn confirm_door(&mut self, kind: u8) -> Result<()> {
        self.write_vault(Change { confirm: vec![kind], ..Change::default() })
    }

    // ---- devices ----

    /// Takes a device out of the account: a new vault key it never sees, the roster without it and without a keychain
    /// door only it has (it keeps the secret, and would come back through it), and the hub removes it (spec 2.6). One
    /// rule: it always writes, whoever has the device or was first. `Ok` says that a new vault key without the device
    /// was written since this began; `false`, that no device has that number, which one that was never in the roster and
    /// is gone from the hub may have had, with the vault key. A `404` to any request on the way is an error.
    pub(crate) fn remove_device_with_new_key(&mut self, device: Going) -> Result<bool> {
        match self.write_change(Change { new_key: true, remove: Some(device), ..Change::default() }) {
            Ok(written) => Ok(matches!(written.remove, Some(Going::Key(_)))),
            Err(Error::Refused(status::NOT_FOUND)) => Err(Error::Protocol("vault: not found")),
            Err(error) => Err(error),
        }
    }

    /// A new vault key (on suspicion): every mailbox gets it, nothing else changes.
    pub fn rekey_vault(&mut self) -> Result<()> {
        self.write_vault(Change { new_key: true, ..Change::default() })
    }

    /// An admit token for a device this one links (spec 2.6): it registers with it (`Yo-Admit`), and this device
    /// lets it into the vault for the next `ADMIT_MS` (`vault_sync`).
    pub fn admit_device(&mut self) -> Result<[u8; 32]> {
        let token: [u8; 32] = identity::random();
        let response = self.signed("POST", wire::VAULT_ADMIT, &sha256(&token))?;
        expect(response, status::NO_CONTENT)?;
        let held = self.state.vault.as_mut().ok_or(Error::Protocol("no vault"))?;
        let now = wall_ms();
        held.admitting.retain(|(_, until)| now < *until);
        held.admitting.push((sha256(&token), now + wire::ADMIT_MS));
        self.persist()?;
        Ok(token)
    }

    // ---- a new device ----

    /// Opens the vault behind a door (spec 2.6): the account, its username and the vault, checked against the bound
    /// identity (for `scope`, the app's network and app) and its roster. `NoSuchAccount`: no such door, or the token
    /// does not open it.
    pub fn open_door(transport: &dyn Transport, scope: &VaultScope, door: &DoorSecret) -> Result<Opened> {
        let headers = [(wire::HEADER_DOOR_TOKEN.to_owned(), oyip::b64(&*door.token()))];
        let response = transport.request("GET", &wire::door_path(&door.id()), &headers, &[]).map_err(Error::Network)?;
        Self::door_opened(scope, door, response)
    }

    /// `open_door` by this client: in rounds a question like any other (`line`).
    pub(crate) fn look_through_door(&mut self, door: &DoorSecret) -> Result<Opened> {
        let headers = [(wire::HEADER_DOOR_TOKEN.to_owned(), oyip::b64(&*door.token()))];
        let response = self.on_line(true, "GET", &wire::door_path(&door.id()), &headers, &[])?;
        Self::door_opened(self.scope()?, door, response)
    }

    fn door_opened(scope: &VaultScope, door: &DoorSecret, response: Response) -> Result<Opened> {
        let response = match response.status {
            status::NOT_FOUND => return Err(Error::NoSuchAccount),
            _ => expect(response, status::OK)?,
        };
        let open: wire::DoorOpen = decode(&response.body)?;
        let state = &open.state;
        let binding = scope.binding(&state.identity)?;
        let roster = seal::verify_roster(binding.identity_key.as_slice(), &state.roster).map_err(vault_error)?;
        if binding.user_id != state.user_id
            || roster.user_id != state.user_id
            || roster.serial != state.vault.serial
            || roster.vault_hash != sha256(state.vault.data.as_slice())
        {
            return Err(Error::Protocol("vault"));
        }
        // The door bound to this identity by its own secret (issue #20, K3a): a roster the hub made up for the door,
        // consistent in itself under an identity of its own, carries no such binding.
        let listed =
            roster.doors.iter().find(|d| d.kind == door.kind && d.id == door.id()).ok_or(Error::Protocol("vault"))?;
        if listed.binding != door.binding(&state.user_id, binding.identity_key.as_slice()) {
            return Err(Error::Protocol("door binding"));
        }
        let mailbox = state
            .mailboxes
            .iter()
            .find(|m| m.kind == door.kind && m.id.as_slice() == door.id())
            .ok_or(Error::Protocol("vault"))?;
        let key = door
            .mailbox()
            .open_key(&state.user_id, &door.id(), mailbox.sealed_key.as_slice())
            .ok_or(Error::Protocol("vault"))?;
        // The vault key the roster commits to, none the hub sealed to the door's public half (issue #20, K2).
        if seal::vault_commit(&key) != roster.vault_commit {
            return Err(Error::Protocol("vault key"));
        }
        let contents = seal::open_vault(&key, &state.user_id, &state.vault).map_err(vault_error)?;
        let secret: [u8; 32] = contents.account_secret.as_slice().try_into().map_err(|_| Error::Protocol("vault"))?;
        if identity::public_of(&secret) != binding.account_key || contents.identity_seed.len() != 32 {
            return Err(Error::Protocol("vault"));
        }
        if Identity::from_seed(contents.identity_seed.as_slice().try_into().expect("32")).public()
            != binding.identity_key.as_slice()
        {
            return Err(Error::Protocol("vault"));
        }
        Ok(Opened {
            user_id: state.user_id,
            username: String::from_utf8_lossy(open.username.as_slice()).into_owned(),
            scope: scope.clone(),
            key: *key,
            serial: state.vault.serial,
            contents,
        })
    }

    /// Registers this device through a door (spec 2.6): the account opened by `open_door`, `Yo-Door` and a new hub
    /// password with the registration, saved to `store` before it leaves; once in, this device takes its place in the
    /// vault under a new vault key (the replaced device never sees it). The door is marked confirmed.
    #[allow(clippy::too_many_arguments)]
    pub fn register_through_door(
        transport: Arc<dyn Transport>,
        store: Arc<dyn Store<C>>,
        key: [u8; 32],
        opened: Opened,
        door: &DoorSecret,
        name: Option<String>,
        push: Push,
    ) -> Result<Client<C>> {
        let secret = opened.account_secret();
        let mut client = Client::registering(transport, &opened.username, Some(secret), None, name, push, None)?;
        client.set_vault_scope(opened.scope.clone());
        let password: [u8; 32] = identity::random();
        let token = door.token();
        let pending = client.state.registering.as_mut().expect("registering");
        pending.vault_headers = vec![
            (wire::HEADER_DOOR.to_owned(), format!("{}.{}", oyip::b64(&door.id()), oyip::b64(&*token))),
            (wire::HEADER_PASSWORD.to_owned(), oyip::b64(&password)),
        ];
        client.state.hub_password = Some(password);
        let mut contents = opened.contents.clone();
        client.take_vault_profile_key(&contents);
        // Before registering: a vault that says the old path is off makes this new device enforce it from the start.
        client.latch_enforced(&contents);
        // A recovery key kept in the vault by an older build: not kept here; the write after the registration drops it.
        drop_legacy_recovery_key(&mut contents);
        client.state.vault = Some(Held { key: opened.key, serial: opened.serial, contents, admitting: Vec::new() });
        client.take_storage_keys();
        client.state.roster_serial = opened.serial;
        client.state.vault_join_due = true;
        client.state.vault_join_door = Some(door.id().to_vec());
        // Saved before it is written into the vault: with that answer lost, only it opens this device's mailbox.
        client.mailbox_key();
        client.persist_to(store, key)?;
        let mut client = client.backed()?;
        (client.joining, client.coming_in) = (Some(door.clone()), true);
        let joined = client.finish_registration();
        (client.joining, client.coming_in) = (None, false);
        joined?;
        Ok(client)
    }

    /// Registers this device with an admit token from a signed-in device of the account (linking, spec 2.5, 2.6),
    /// and offers its mailbox for that device to let it into the vault (`scope`, the app's: `set_vault_scope`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_admitted(
        transport: Arc<dyn Transport>,
        store: Arc<dyn Store<C>>,
        key: [u8; 32],
        username: &str,
        account_secret: [u8; 32],
        admit: [u8; 32],
        name: Option<String>,
        push: Push,
        scope: VaultScope,
    ) -> Result<Client<C>> {
        let mut client = Client::registering(transport, username, Some(account_secret), None, name, push, None)?;
        client.set_vault_scope(scope);
        let password: [u8; 32] = identity::random();
        let pending = client.state.registering.as_mut().expect("registering");
        pending.vault_headers = vec![
            (wire::HEADER_ADMIT.to_owned(), oyip::b64(&admit)),
            (wire::HEADER_PASSWORD.to_owned(), oyip::b64(&password)),
        ];
        client.state.hub_password = Some(password);
        client.state.admit_hash = Some(sha256(&admit));
        client.mailbox_key(); // saved before it is offered, as above
        client.persist_to(store, key)?;
        let mut client = client.backed()?;
        client.finish_registration()?;
        client.offer_mailbox()?;
        Ok(client)
    }

    /// Registers a device linked by v2 (spec 2.5): with the bundle's account secret, and for an account with a vault
    /// its admit token and a new hub password; the link key stays as this device's mailbox. Once in, it opens the
    /// vault with the bundle's vault key and takes its place in it under a new vault key, by itself. `scope`: the app's
    /// (`set_vault_scope`); none, a bundle with a vault key is refused (`Protocol("vault scope")`).
    pub fn register_linked(
        transport: Arc<dyn Transport>,
        store: Arc<dyn Store<C>>,
        key: [u8; 32],
        linked: &crate::link::Linked,
        name: Option<String>,
        push: Push,
        scope: Option<VaultScope>,
    ) -> Result<Client<C>> {
        let mut client = Client::registering(
            transport,
            &linked.username,
            Some(linked.account_secret),
            linked.legacy_storage_key,
            name,
            push,
            None,
        )?;
        client.vault_scope = scope;
        client.state.mailbox_seed = linked.mailbox_seed.map(|seed| seed.to_vec());
        if let Some(admit) = linked.admit {
            client.state.admit_hash = Some(sha256(&admit));
            let password: [u8; 32] = identity::random();
            let pending = client.state.registering.as_mut().expect("registering");
            pending.vault_headers = vec![
                (wire::HEADER_ADMIT.to_owned(), oyip::b64(&admit)),
                (wire::HEADER_PASSWORD.to_owned(), oyip::b64(&password)),
            ];
            client.state.hub_password = Some(password);
        }
        client.persist_to(store, key)?;
        let mut client = client.backed()?;
        client.coming_in = linked.vault_key.is_some();
        let joined = client.finish_registration().and_then(|()| client.open_linked_vault(linked));
        client.coming_in = false;
        joined?;
        Ok(client)
    }

    /// The vault of a link's bundle opened, and this device's place in it taken (`register_linked`).
    fn open_linked_vault(&mut self, linked: &crate::link::Linked) -> Result<()> {
        let client = self;
        if let Some(vault_key) = linked.vault_key {
            let user = user_bytes(&client.state.user_id)?;
            if linked.user_id.is_some_and(|id| id != user) {
                return Err(Error::Protocol("linked to another account"));
            }
            let state = client.vault_get()?.flatten().ok_or(Error::Protocol("no vault"))?;
            let roster = client.check_state(&state)?;
            // A vault key drawn anew since the bundle was sealed (or any the roster does not commit to, issue #20 K2):
            // this device's mailbox is offered, and the device that let it in (its admit window open) seals the key
            // of now to it (`vault_sync` on both).
            let committed = seal::vault_commit(&vault_key) == roster.vault_commit;
            let opened = seal::open_vault(&vault_key, &user, &state.vault).ok().filter(|_| committed);
            let Some(contents) = opened else {
                return client.offer_mailbox();
            };
            client.check_contents(&state, &contents)?;
            client.take_vault_profile_key(&contents);
            // Before anything of the storage is read: what the vault says of it holds from the start.
            client.latch_enforced(&contents);
            client.state.vault =
                Some(Held { key: vault_key, serial: state.vault.serial, contents, admitting: Vec::new() });
            client.take_storage_keys();
            // Checked again with the vault held: its identity is the one bound to this account key.
            client.check_state(&state)?;
            // Read under this key, before the write draws a new one (which reads the storage first).
            client.state.storage_fetched = false;
            client.state.storage_change = 0;
            client.write_vault(Change { new_key: true, ..Change::default() })?;
        }
        Ok(())
    }

    /// After a registration through a door: this device in the roster with its mailbox, under a new vault key.
    pub(crate) fn vault_after_registration(&mut self) -> Result<()> {
        if !self.state.vault_join_due {
            return Ok(());
        }
        self.write_vault(Change { new_key: true, ..Change::default() })
    }

    /// The vault of now for a device in through a door and not written in yet: under the key the door opened, or, where
    /// another device drew a new one meanwhile, opened through the door again (never the copy it came with, which
    /// lacks what others wrote since). The door gone, or not known any more (the app ended): it offers its mailbox and
    /// waits, or the person signs in again.
    fn joining_vault(&mut self, state: &VaultState, roster: &Roster, held: [u8; 32]) -> Result<([u8; 32], Contents)> {
        let mut key = held;
        if seal::vault_commit(&key) != roster.vault_commit {
            let Some(door) = self.joining.clone() else {
                self.offer_mailbox()?;
                return Err(Error::Protocol("vault: this device is out"));
            };
            key = self.look_through_door(&door)?.key;
            if seal::vault_commit(&key) != roster.vault_commit {
                return Err(Error::Refused(status::CONFLICT)); // written once more just now
            }
        }
        let user = user_bytes(&self.state.user_id)?;
        Ok((key, seal::open_vault(&key, &user, &state.vault).map_err(vault_error)?))
    }

    // ---- contacts' identities ----

    /// This account's identity key, where this device holds the vault.
    pub(crate) fn own_identity_key(&self) -> Option<Vec<u8>> {
        let held = self.state.vault.as_ref()?;
        Some(Identity::from_seed(held.contents.identity_seed.as_slice().try_into().ok()?).public())
    }

    /// Whether `user`'s identity vouches for device `key`: yes for an account without one (from before the vault).
    pub(crate) fn vouched(&self, user: &str, key: &Key) -> bool {
        if user == self.state.user_id {
            // This account's own: once the vault is enforced, the devices its signed roster lists (the hub could name
            // one of its own); before, every device the account key let in.
            let enforced = self.state.vault_enforced && self.state.vault.is_some();
            return !enforced
                || *key == self.state.device_key
                || self.state.roster_devices.iter().any(|(k, _)| k == key);
        }
        self.state.identities.get(user).is_none_or(|pin| pin.devices.contains(key))
    }

    /// Before the safety number is shown (spec 2.3): the contact looked up again, so its identity is pinned (or
    /// checked) here as on its side. Both sides doing so show the same number, version 3 once both have an identity.
    /// A contact whose account key is not here yet (known from the storage or a group) is pinned to the one the lookup
    /// names, just as by a first message: the next one goes with it, and another key after is a change.
    pub fn refresh_contact_identity(&mut self, who: &str) -> Result<()> {
        let user = self.contact_user(who)?;
        let id = user_bytes(&user)?;
        let (found, username) = self.lookup(&Handle::user(&id), 0, Vec::new())?;
        if self.state.contacts.get(&user).is_none_or(|c| c.has_key()) {
            return Ok(());
        }
        // Their page first: it may say which key the person checked on another device (`first_binding`).
        self.page_of_opened(&user)?;
        self.atomic(|c| {
            c.pin(&user, found.account_key, username);
            c.persist()
        })
    }

    /// A contact whose devices the pinned identity does not all vouch for: looked up again (its roster may be newer).
    pub(crate) fn refresh_identity(&mut self, user: &str) {
        // This account's own: the roster comes with the vault, asked for before the next delivery (`prepare`).
        if user == self.state.user_id {
            return;
        }
        let unvouched = self.devices_of(user).iter().any(|d| !self.vouched(user, &d.key));
        if unvouched {
            if let Ok(id) = user_bytes(user) {
                if let Err(error) = self.lookup(&Handle::user(&id), 0, Vec::new()) {
                    self.note(format!("identity: {error}"));
                }
            }
        }
    }

    /// Another account's identity proof from a lookup, checked (spec 2.6): bound to the account key the hub named,
    /// the roster signed by it, for that user, not older than seen, the identity the one first seen. Pinned on first
    /// sight; once pinned, a lookup without it is the hub withholding it. This account's own: the vault checks it.
    pub(crate) fn check_identity(
        &mut self,
        found: &api::LookupResult,
        proof: Option<&api::IdentityProof>,
    ) -> Result<()> {
        let user = hex(&found.user_id);
        if user == self.state.user_id {
            return Ok(());
        }
        let Some(proof) = proof else {
            return match self.state.identities.contains_key(&user) {
                true => Err(Error::Protocol("identity withheld")),
                false => Ok(()),
            };
        };
        let binding = self.scope()?.binding(&proof.identity)?;
        if binding.user_id != found.user_id || binding.account_key != found.account_key {
            return Err(Error::Protocol("identity of another account"));
        }
        let roster = seal::verify_roster(binding.identity_key.as_slice(), &proof.roster).map_err(vault_error)?;
        if roster.user_id != found.user_id {
            return Err(Error::Protocol("roster of another account"));
        }
        let devices: Vec<Key> = roster.devices.iter().map(|d| d.device_key).collect();
        let mut before = Vec::new();
        if let Some(pin) = self.state.identities.get(&user) {
            if pin.key != binding.identity_key.as_slice() {
                return Err(Error::Protocol("identity changed"));
            }
            if roster.serial < pin.serial {
                // From before what is known here (a node of the hub behind the others): not now, asked again.
                return Err(Error::Network(ROSTER_OLDER.into()));
            }
            before = pin.devices.iter().chain(&pin.before).filter(|key| !devices.contains(key)).copied().collect();
            before.truncate(crate::gone::PER_CONTACT);
        }
        let key = binding.identity_key.as_slice().to_vec();
        let pin = IdentityPin { key, serial: roster.serial, devices, before };
        self.state.identities.insert(user, pin);
        Ok(())
    }

    // ---- the parts ----

    /// `GET /v1/vault`: `None` the hub keeps no vaults (`404`), `Some(None)` none yet, else the state.
    pub(crate) fn vault_get(&mut self) -> Result<Option<Option<VaultState>>> {
        let response = self.signed("GET", wire::VAULT, &[])?;
        match response.status {
            status::NOT_FOUND => Ok(None),
            status::NO_CONTENT => Ok(Some(None)),
            status::OK => Ok(Some(Some(decode(&response.body)?))),
            _ => Err(refused(&response)),
        }
    }

    /// The hub's vault checked: bound to this account's key, the roster signed by that identity, for this user, at
    /// the vault's serial and not older than this device saw. The roster.
    pub(crate) fn check_state(&mut self, state: &VaultState) -> Result<Roster> {
        let user = user_bytes(&self.state.user_id)?;
        let binding = self.scope()?.binding(&state.identity)?;
        if binding.user_id != user || state.user_id != user || binding.account_key != self.my_account_key() {
            return Err(Error::Protocol("vault"));
        }
        let roster = seal::verify_roster(binding.identity_key.as_slice(), &state.roster).map_err(vault_error)?;
        if roster.user_id != user || roster.serial != state.vault.serial || roster.serial < self.state.roster_serial {
            return Err(Error::Protocol("vault roster"));
        }
        if !seal::mailboxes_match(&roster, &state.mailboxes) {
            return Err(Error::Protocol("vault mailboxes"));
        }
        // The vault the roster names, none the hub put in its place (issue #20, K2).
        if roster.vault_hash != sha256(state.vault.data.as_slice()) {
            return Err(Error::Protocol("vault"));
        }
        if let Some(held) = &self.state.vault {
            if Identity::from_seed(held.contents.identity_seed.as_slice().try_into().expect("32")).public()
                != binding.identity_key.as_slice()
            {
                return Err(Error::Protocol("vault identity"));
            }
        }
        self.state.roster_serial = roster.serial;
        self.state.roster_devices = roster.devices.iter().map(|d| (d.device_key, d.slot)).collect();
        Ok(roster)
    }

    /// A vault's contents as opened with a key the roster commits to: the identity the binding names and this
    /// account's secret (spec 2.6).
    fn check_contents(&self, state: &VaultState, contents: &Contents) -> Result<()> {
        let binding = self.scope()?.binding(&state.identity)?;
        let seed: [u8; 32] = contents.identity_seed.as_slice().try_into().map_err(|_| Error::Protocol("vault"))?;
        if Identity::from_seed(&seed).public() != binding.identity_key.as_slice()
            || contents.account_secret.as_slice() != self.state.account_secret.as_slice()
        {
            return Err(Error::Protocol("vault identity"));
        }
        Ok(())
    }

    /// The change made to the hub's vault and written, read again on `409`.
    fn write_vault(&mut self, change: Change) -> Result<()> {
        self.write_change(change).map(drop)
    }

    /// `write_vault`; the change as it was written, the device to take out by its key where there was one.
    fn write_change(&mut self, mut change: Change) -> Result<Change> {
        let user = user_bytes(&self.state.user_id)?;
        // The storage read under the key of now before a new one: a device just in through a door has not read it.
        if change.new_key && !self.state.storage_fetched {
            self.sync_storage_quietly()?;
        }
        for _ in 0..WRITE_TRIES {
            let state = self.vault_get()?.flatten().ok_or(Error::Protocol("no vault"))?;
            let roster = self.check_state(&state)?;
            let listed = self.account_slots()?;
            let (gone, remove) = match change.remove {
                Some(device) => device_going(&roster, &listed, device)?,
                None => (None, None),
            };
            if gone == Some(self.state.device_key) {
                return Err(Error::Refused(status::BAD_REQUEST));
            }
            // Looked at again, it is this device still, or nobody still: the number may be another's by then.
            change.remove = gone.map(Going::Key);
            let held = self.state.vault.clone().ok_or(Error::Protocol("no vault"))?;
            let me = self.state.device_key;
            // The hub's vault is newer than this device's (a sibling wrote): its contents, opened from its mailbox. Newer
            // and none for this device: it is out (taken out, or dropped by a hub), and writes nothing over the vault.
            // (A device in through a door and not written in yet is not out: it joins with this write, `joining_vault`.)
            let mine = state.mailboxes.iter().find(|m| m.kind == 0 && m.id.as_slice() == me);
            if mine.is_none() && state.vault.serial != held.serial && !self.state.vault_join_due {
                return Err(Error::Protocol("vault: this device is out"));
            }
            let (key, mut contents) = match mine {
                Some(mine) if state.vault.serial != held.serial => {
                    let key = self.mailbox_key().open_key(&user, &me, mine.sealed_key.as_slice());
                    let key = key.ok_or(Error::Protocol("vault"))?;
                    if seal::vault_commit(&key) != roster.vault_commit {
                        return Err(Error::Protocol("vault key"));
                    }
                    (*key, seal::open_vault(&key, &user, &state.vault).map_err(vault_error)?)
                }
                None if state.vault.serial != held.serial => match self.joining_vault(&state, &roster, held.key) {
                    Err(Error::Refused(status::CONFLICT)) => continue,
                    joined => joined?,
                },
                _ => (held.key, held.contents.clone()),
            };
            // A sibling's newer vault: its identity and account the bound ones, and a day X it says latched here before
            // the members are chosen (spec 2.6).
            self.check_contents(&state, &contents)?;
            self.latch_enforced(&contents);
            let seed: [u8; 32] = contents.identity_seed.as_slice().try_into().map_err(|_| Error::Protocol("vault"))?;
            let identity = Identity::from_seed(&seed);
            let now = wall_ms();
            for (kind, id) in &change.remove_doors {
                if !state.mailboxes.iter().any(|m| m.kind == *kind && m.id.as_slice() == id.as_slice()) {
                    return Err(Error::Protocol("door"));
                }
            }
            // This device's keychain door, on the doors there are now: one its app has the secret of, else one to make.
            // Without being asked, the one it came in through.
            let there = |id: &[u8]| {
                state.mailboxes.iter().any(|m| m.kind == wire::DOOR_KEYCHAIN && m.id.as_slice() == id)
                    && !change.remove_doors.iter().any(|(_, gone)| gone.as_slice() == id)
            };
            let came_in = self.state.vault_join_door.clone().filter(|_| self.state.vault_join_due);
            let (hold, made) = match &change.keychain {
                None => (came_in.clone().filter(|id| there(id)), None),
                Some(has) => {
                    let mut ids = has.iter().chain(&self.state.keychain_door_due).map(|s| DoorSecret::keychain(s).id());
                    let found = ids.find(|id| there(id));
                    match found {
                        Some(id) => (Some(id.to_vec()), None),
                        None => {
                            let door = DoorSecret::keychain(&self.keychain_door_to_make(has)?);
                            (Some(door.id().to_vec()), Some(door))
                        }
                    }
                }
            };
            // Doors: the hub's, removed ones gone; an added recovery key's replaces the one before, any other only one
            // of the same id.
            let previous_notes = std::mem::take(&mut contents.doors);
            let mut doors: Vec<DoorParts> = state
                .mailboxes
                .iter()
                .filter(|m| {
                    m.kind != wire::MAILBOX_DEVICE
                        && !change
                            .remove_doors
                            .iter()
                            .any(|(kind, id)| *kind == m.kind && id.as_slice() == m.id.as_slice())
                        && !change.add_doors.iter().any(|d| {
                            d.kind == m.kind && (d.kind == wire::DOOR_RECOVERY_KEY || m.id.as_slice() == d.id())
                        })
                })
                .map(|m| {
                    // Its binding as the roster carries it (the identity never changes; `mailboxes_match` saw it there).
                    let binding = roster
                        .doors
                        .iter()
                        .find(|d| d.kind == m.kind && d.id.as_slice() == m.id.as_slice())
                        .map_or([0; 32], |d| d.binding);
                    let (id, public) = (m.id.as_slice().to_vec(), m.public_key.as_slice().to_vec());
                    (m.kind, id, public, m.verifier.as_slice().to_vec(), binding)
                })
                .collect();
            contents.doors = previous_notes
                .iter()
                .filter(|note| doors.iter().any(|(kind, id, ..)| *kind == note.kind && *id == note.id))
                .cloned()
                .collect();
            // A door the vault does not note (a build of before lost its note as another device came in): noted again.
            for (kind, id, ..) in &doors {
                if !contents.doors.iter().any(|n| n.kind == *kind && n.id == *id) {
                    contents.doors.push(DoorNote { kind: *kind, id: id.clone(), created_ms: now, confirmed: false });
                }
            }
            for note in contents.doors.iter_mut().filter(|n| came_in.as_ref() == Some(&n.id)) {
                note.confirmed = true;
            }
            for door in change.add_doors.iter().chain(&made) {
                let id = door.id().to_vec();
                // Bound to this account's identity, which only the door's secret can (issue #20, K3a).
                let binding = door.binding(&user, &identity.public());
                doors.push((door.kind, id.clone(), door.mailbox().public(), door.verifier().to_vec(), binding));
                // The same passkey or keychain door again keeps its note (when made, confirmed).
                let kept = previous_notes
                    .iter()
                    .find(|n| n.kind != wire::DOOR_RECOVERY_KEY && n.kind == door.kind && n.id == id);
                let note = kept.cloned().unwrap_or(DoorNote { kind: door.kind, id, created_ms: now, confirmed: false });
                contents.doors.push(note);
            }
            if change.add_doors.iter().any(|d| d.kind == wire::DOOR_PASSKEY)
                && doors.iter().filter(|(kind, ..)| *kind == wire::DOOR_PASSKEY).count() > MAX_PASSKEYS
            {
                return Err(Error::Protocol("passkeys"));
            }
            if let Some(edit) = &change.passkey_note {
                match edit {
                    PasskeyEdit::Set { id, note } => {
                        let key = hex(id);
                        if note.name.is_empty() && note.credential.is_empty() {
                            contents.passkeys.remove(&key);
                        } else {
                            contents.passkeys.insert(key, note.clone());
                        }
                    }
                    PasskeyEdit::Rename { id, name } => {
                        if !doors.iter().any(|(kind, door_id, ..)| *kind == wire::DOOR_PASSKEY && door_id == id) {
                            return Err(Error::Protocol("door"));
                        }
                        let key = hex(id);
                        let credential = contents.passkeys.get(&key).map(|n| n.credential.clone()).unwrap_or_default();
                        if name.is_empty() && credential.is_empty() {
                            contents.passkeys.remove(&key);
                        } else {
                            contents.passkeys.insert(key, PasskeyNote { name: name.clone(), credential });
                        }
                    }
                }
            }
            // Prune notes whose passkey door is gone (including any left by an older client's replace).
            contents
                .passkeys
                .retain(|key, _| doors.iter().any(|(kind, id, ..)| *kind == wire::DOOR_PASSKEY && hex(id) == *key));
            for note in contents.doors.iter_mut().filter(|n| change.confirm.contains(&n.kind)) {
                note.confirmed = true;
            }
            // The recovery key older builds kept (kept to show it again) goes, its door bound first: the door's public
            // half is all a new vault key needs (issue #20, K1).
            drop_legacy_recovery_key(&mut contents);
            // The old path off, sealed into the vault for good once all of the storage is under the vault's key too (spec
            // 2.6): every device that opens it takes both over, and no storage under the account key is the account's.
            if self.state.vault_enforced && self.state.storage_moved {
                contents.enforced = true;
                contents.other.insert(STORAGE_MOVED.to_owned(), true.into());
            }
            // The profile key: this device's when not older than the vault's (a block rotated it here).
            if self.state.profile_key.is_some() && self.state.profile_key_gen >= contents.profile_key_gen {
                contents.profile_key = self.state.profile_key.map(|key| key.to_vec());
                contents.profile_key_gen = self.state.profile_key_gen;
            }
            if let Some((device, name)) = &change.device_name {
                match name.is_empty() {
                    true => contents.device_names.remove(&hex(device)),
                    false => contents.device_names.insert(hex(device), name.clone()),
                };
            }
            if let Some(gone) = gone {
                contents.device_names.remove(&hex(&gone));
            }
            let at_hub: Vec<Key> = listed.iter().map(|(key, _)| *key).collect();
            let devices = self.members(&roster, &user, &state.pending, listed, gone);
            // Out with this write: the one taken out, and each the roster or this device knew that is in neither now.
            let known = roster.devices.iter().map(|d| d.device_key).chain(self.state.siblings.iter().map(|d| d.key));
            let out: Vec<Key> = known
                .filter(|key| !at_hub.contains(key) && !devices.iter().any(|(k, _)| k == key))
                .chain(gone)
                .collect();
            // Room for a new keychain door: the recovery key's and the passkeys' places are not it (a build of before may
            // have made more of these).
            // Another door too many for the hub (a recovery key's, beside those): room is made for it the same way.
            let passkeys = doors.iter().filter(|(kind, ..)| *kind == wire::DOOR_PASSKEY).count();
            let others = doors.iter().filter(|(kind, ..)| *kind != wire::DOOR_KEYCHAIN).count();
            let most = match made {
                Some(_) => Some(MAX_KEYCHAIN_DOORS.min((wire::MAX_DOORS - 1).saturating_sub(passkeys))),
                None => (doors.len() > wire::MAX_DOORS).then(|| wire::MAX_DOORS.saturating_sub(others)),
            };
            let present: Vec<Key> = devices.iter().map(|(key, _)| *key).collect();
            let closed = settle_keychain_doors(
                &mut contents,
                &present,
                hold.as_deref().map(|id| (id, &me)),
                gone.as_ref(),
                most,
            )?;
            doors.retain(|(kind, id, ..)| *kind != wire::DOOR_KEYCHAIN || !closed.contains(id));
            // A device the roster listed and the account no longer has (taken out now, or by the old path) took the
            // vault key with it: a new one, whatever the change asked.
            let dropped = roster.devices.iter().any(|d| !devices.iter().any(|(key, _)| *key == d.device_key));
            // A door closed too: what it opened is the vault of before.
            let dropped = dropped || !closed.is_empty();
            // The storage read under the key of now before a new one, as for `new_key` above: one left unread would
            // stay sealed under a key no device holds any more.
            if dropped && !change.new_key && !self.state.storage_fetched {
                self.sync_storage_quietly()?;
                continue;
            }
            let replaced = key;
            let key = if change.new_key || dropped { identity::random() } else { key };
            self.note_storage_keys(&mut contents, &replaced, state.vault.serial, replaced != key);
            let mut mailboxes = Vec::new();
            let mut roster_devices = Vec::new();
            for (device, slot) in devices {
                let public = if device == me {
                    Some(self.mailbox_key().public())
                } else if let Some(m) = state.mailboxes.iter().find(|m| m.kind == 0 && m.id.as_slice() == device) {
                    Some(m.public_key.as_slice().to_vec())
                } else {
                    // A sibling the roster lists without a mailbox, or one this device let in just now (`welcome`).
                    state.pending.iter().find(|p| p.device_key == device).and_then(|p| self.welcome(&roster, &user, p))
                };
                match public {
                    Some(public) => {
                        mailboxes.push(self.mailbox_for(&user, wire::MAILBOX_DEVICE, &device, &public, &[], &key)?);
                        roster_devices.push(RosterDevice { device_key: device, slot, mailbox: sha256(&public) });
                    }
                    None => roster_devices.push(RosterDevice { device_key: device, slot, mailbox: [0; 32] }),
                }
            }
            let mut roster_doors = Vec::new();
            for (kind, id, public, verifier, binding) in &doors {
                mailboxes.push(self.mailbox_for(&user, *kind, id, public, verifier, &key)?);
                let id: [u8; wire::DOOR_ID_LEN] = id.as_slice().try_into().map_err(|_| Error::Protocol("vault"))?;
                roster_doors.push(RosterDoor { kind: *kind, id, mailbox: sha256(public), binding: *binding });
            }
            let serial = state.vault.serial + 1;
            let vault = seal::seal_vault(&key, &user, serial, &contents, identity::random()).map_err(vault_error)?;
            // The one truth of the account: the vault key and the vault committed to, after the roster it replaces.
            let roster = Roster {
                format: seal::ROSTER_FORMAT,
                user_id: user,
                serial,
                identity: sha256(&identity.public()),
                previous: sha256(state.roster.roster.as_slice()),
                vault_commit: seal::vault_commit(&key),
                vault_hash: sha256(vault.data.as_slice()),
                devices: roster_devices,
                doors: roster_doors,
            };
            let write = VaultWrite {
                replaces: state.vault.serial,
                vault,
                roster: sign_roster(&identity, &roster),
                identity: None,
                mailboxes,
                remove,
            };
            // By its key at the hub too (one of before looks at the number alone).
            let path = match gone.filter(|_| remove.is_some()) {
                Some(key) => format!("{}?key={}", wire::VAULT, oyip::b64(&key)),
                None => wire::VAULT.to_owned(),
            };
            let response = self.signed("PUT", &path, &encode(&write))?;
            match response.status {
                status::NO_CONTENT => {
                    let admitting = self.state.vault.as_ref().map(|held| held.admitting.clone()).unwrap_or_default();
                    let rekeyed = self.state.vault.as_ref().is_none_or(|held| held.key != key);
                    // The key replaced, which a sibling may have made since this device's, still opens what is under it
                    // (as this device's own of before: `hold_vault`).
                    if replaced != key {
                        self.remember_storage_key(seal::storage_key(&replaced));
                    }
                    self.state.vault_profile_due = false;
                    self.hold_vault(Held { key, serial, contents, admitting });
                    self.state.vault_join_due = false;
                    self.state.vault_join_door = None;
                    self.state.vault_siblings_due = false;
                    self.state.roster_serial = serial;
                    self.state.roster_devices = roster.devices.iter().map(|d| (d.device_key, d.slot)).collect();
                    // Noted with the vault that has them no more: listed again (by an older answer, say) they get
                    // nothing.
                    self.forget_siblings(&out)?;
                    self.persist()?;
                    // The storage under the new vault key at once: the old key opens nothing new.
                    if rekeyed {
                        let _ = self.sync_storage_quietly();
                    }
                    return Ok(change);
                }
                // Another device wrote first, or a device came or went meanwhile: read again.
                status::CONFLICT => continue,
                // The hub no longer has the device to take out (it signed out, an app of before was first), its number
                // nobody's or another's: the roster has it still, and it the vault key. Read again, it goes from there.
                status::NOT_FOUND if remove.is_some() => continue,
                _ => return Err(refused(&response)),
            }
        }
        Err(Error::Refused(status::CONFLICT))
    }

    /// The vault key sealed to one mailbox.
    pub(crate) fn mailbox_for(
        &self,
        user: &UserId,
        kind: u8,
        id: &[u8],
        public: &[u8],
        verifier: &[u8],
        key: &[u8; 32],
    ) -> Result<Mailbox> {
        let sealed =
            seal::seal_key(public, user, id, key, identity::random(), identity::random()).map_err(vault_error)?;
        Ok(Mailbox {
            kind,
            id: id.to_vec().into(),
            public_key: public.to_vec().into(),
            sealed_key: sealed.into(),
            verifier: verifier.to_vec().into(),
        })
    }

    /// This device's mailbox key, made (and saved with the next persist) the first time.
    pub(crate) fn mailbox_key(&mut self) -> MailboxKey {
        let seed = self.state.mailbox_seed.get_or_insert_with(|| identity::random::<64>().to_vec());
        MailboxKey::from_seed(seed.as_slice().try_into().expect("64 bytes"))
    }

    /// Offers this device's mailbox key at the hub, for a device that holds the vault.
    pub(crate) fn offer_mailbox(&mut self) -> Result<()> {
        let public = self.mailbox_key().public();
        let user = user_bytes(&self.state.user_id)?;
        let account = identity::account_pair(&self.state.account_secret)?;
        // For the vault of now and the admit token this device came in with: a holder takes no other (`welcome`).
        let serial = match self.vault_get()? {
            Some(Some(state)) => self.check_state(&state)?.serial,
            _ => 0,
        };
        let admit = self.state.admit_hash.unwrap_or_default();
        let message = seal::mailbox_to_be_signed(&user, &self.state.device_key, serial, &admit, &public);
        if self.did_in_step(&message) {
            return Ok(());
        }
        let offered = seal::OfferedMailbox {
            public_key: public.into(),
            serial,
            admit,
            by_account_key: identity::sign(&account, &message).to_vec().into(),
        };
        self.persist()?;
        let response = self.signed("PUT", wire::VAULT_MAILBOX, &encode(&offered))?;
        expect(response, status::NO_CONTENT)?;
        self.done_in_step(&message);
        Ok(())
    }

    /// A new hub password, set at the hub first and kept here only once it took it.
    pub(crate) fn set_hub_password(&mut self) -> Result<()> {
        let password: [u8; 32] = identity::random();
        let response = self.signed("PUT", wire::VAULT_PASSWORD, &password)?;
        expect(response, status::NO_CONTENT)?;
        self.state.hub_password = Some(password);
        Ok(())
    }

    /// The account's device keys as the hub lists them now (a lookup of the own account key).
    pub(crate) fn account_devices(&mut self) -> Result<Vec<Key>> {
        Ok(self.account_slots()?.into_iter().map(|(key, _)| key).collect())
    }

    /// The devices a vault write lists (spec 2.6), each with its number, without `gone`. In the dry run the account's
    /// as the hub lists them (`listed`): they come and go by the old path too. Once enforced: the signed roster's (those the hub
    /// still has: one it no longer lists is out, and takes the vault key with it), this device, and a device this one
    /// lets in now (`welcome`); a device the hub lists beyond those is not taken in, and the hub's lookup names none. The
    /// first write after it went off is still one of the dry run: a device linked by the old path until then, which no
    /// write has listed yet, would never come in (`State::vault_siblings_due`).
    fn members(
        &mut self,
        roster: &Roster,
        user: &oyip::UserId,
        pending: &[wire::PendingMailbox],
        listed: Vec<(Key, u8)>,
        gone: Option<Key>,
    ) -> Vec<(Key, u8)> {
        let kept = |key: &Key| Some(*key) != gone;
        if !self.state.vault_enforced || self.state.vault_siblings_due {
            return listed.into_iter().filter(|(key, _)| kept(key)).collect();
        }
        let has = |key: &Key| listed.iter().any(|(k, _)| k == key);
        let me = self.state.device_key;
        let mut members: Vec<(Key, u8)> = roster
            .devices
            .iter()
            .filter(|d| kept(&d.device_key) && (d.device_key == me || has(&d.device_key)))
            .map(|d| (d.device_key, d.slot))
            .collect();
        if !members.iter().any(|(key, _)| *key == me) {
            members.push((me, self.state.device_number));
        }
        for (key, slot) in &listed {
            let new = kept(key) && !members.iter().any(|(k, _)| k == key);
            if new && pending.iter().any(|p| p.device_key == *key && self.welcome(roster, user, p).is_some()) {
                members.push((*key, *slot));
            }
        }
        members
    }

    /// The account's devices as the hub lists them now, each with its number.
    pub(crate) fn account_slots(&mut self) -> Result<Vec<(Key, u8)>> {
        let mine = Handle::account_key(&self.my_account_key());
        let (found, _) = self.lookup(&mine, 0, Vec::new())?;
        Ok(found.devices.iter().map(|d| (d.key, d.id)).collect())
    }
}

/// Trims whitespace and caps a vault label at 32 characters.
fn trim_name(name: &str) -> String {
    name.trim().chars().take(32).collect()
}

/// The device a removal takes out: its key (none: no device has that number) and its number for the hub (none: it does
/// not have it, or no longer). The signed roster says which device a number is and which number a device has, never
/// the hub (`listed`), as long as the account has that device. One the roster does not list goes by the hub's number:
/// registered and not in it yet, as each device linked in the dry run is until the next vault write, or left by a
/// removal half done. The write must not list it either, or the hub refuses it (`409`) however often it is made anew.
/// Where the hub's number says another device than the roster's nothing is written: said to be gone, the device would
/// keep its place and get the new key.
fn device_going(roster: &Roster, listed: &[(Key, u8)], device: Going) -> Result<(Option<Key>, Option<u8>)> {
    let signed: Vec<(Key, u8)> = roster.devices.iter().map(|d| (d.device_key, d.slot)).collect();
    let by_key = |devices: &[(Key, u8)], key: Key| devices.iter().find(|(k, _)| *k == key).copied();
    let by_number = |devices: &[(Key, u8)], number: u8| devices.iter().find(|(_, n)| *n == number).copied();
    let there = |key: Key| by_key(listed, key).is_some();
    let (in_roster, at_hub) = match device {
        Going::Number(number) => (by_number(&signed, number), by_number(listed, number)),
        Going::Key(key) => (by_key(&signed, key), by_key(listed, key)),
    };
    match (in_roster, at_hub) {
        (Some((key, number)), _) if there(key) => Ok((Some(key), Some(number))),
        (_, Some((key, number))) => {
            let others = by_number(&signed, number).is_some_and(|(k, _)| there(k)) || by_key(&signed, key).is_some();
            match others {
                true => Err(Error::Protocol("device number")),
                false => Ok((Some(key), Some(number))),
            }
        }
        (Some((key, _)), None) => Ok((Some(key), None)),
        (None, None) => match device {
            Going::Key(key) => Ok((Some(key), None)),
            Going::Number(_) => Ok((None, None)),
        },
    }
}

/// A door's mailbox as a write carries it again: kind, id, public key, verifier, its binding (K3a).
type DoorParts = (u8, Vec<u8>, Vec<u8>, Vec<u8>, [u8; 32]);

/// A roster signed by the identity.
pub(crate) fn sign_roster(identity: &Identity, roster: &Roster) -> wire::SignedRoster {
    let bytes = encode(roster);
    let signature = identity.sign(&seal::roster_to_be_signed(&bytes));
    wire::SignedRoster { roster: bytes.into(), signature: signature.into() }
}

/// In the vault's contents once `enforced` holds for every page of the storage too (`State::storage_moved`): a build
/// of before said `enforced` as soon as the record was under the vault's key, its pages still under the account's.
const STORAGE_MOVED: &str = "storage_moved";

/// The least between two vault steps within syncs (`vault_step_quietly`).
const VAULT_STEP_MS: u64 = 60_000;

/// In the vault's contents while the storage may not all be under this vault key: the storage keys of those before.
const STORAGE_KEYS_BEFORE: &str = "storage_keys_before";

fn storage_moved(contents: &Contents) -> bool {
    contents.other.get(STORAGE_MOVED).is_some_and(|moved| *moved == true)
}

/// Which devices have each keychain door's secret (`KEYCHAIN_DEVICES`): device keys by door id, all hex. A door a build
/// of before made is in none.
fn keychain_devices(contents: &Contents) -> BTreeMap<String, Vec<String>> {
    let noted = contents.other.get(KEYCHAIN_DEVICES).cloned().unwrap_or_default();
    serde_json::from_value(noted).unwrap_or_default()
}

fn set_keychain_devices(contents: &mut Contents, noted: &BTreeMap<String, Vec<String>>) {
    match noted.is_empty() {
        true => contents.other.remove(KEYCHAIN_DEVICES),
        false => contents.other.insert(KEYCHAIN_DEVICES.to_owned(), serde_json::json!(noted)),
    };
}

/// The one keychain door of a vault made here, `device`'s.
pub(crate) fn first_keychain_door(contents: &mut Contents, id: &[u8], device: &Key) {
    set_keychain_devices(contents, &BTreeMap::from([(hex(id), vec![hex(device)])]));
}

/// Whose keychain doors these are after a write (spec 2.6), on the vault just read: `present` its devices, `hold` the
/// door that is this device's, `gone` the device the person takes out, `most` the doors there may be as one is made.
/// The doors that go with it are out of the notes, and returned.
fn settle_keychain_doors(
    contents: &mut Contents,
    present: &[Key],
    hold: Option<(&[u8], &Key)>,
    gone: Option<&Key>,
    most: Option<usize>,
) -> Result<Vec<Vec<u8>>> {
    let mut open: Vec<(u64, String)> =
        contents.doors.iter().filter(|d| d.kind == wire::DOOR_KEYCHAIN).map(|d| (d.created_ms, hex(&d.id))).collect();
    let mut noted = keychain_devices(contents);
    // A device gone from the account leaves its door, a way back that is nobody's now, and no key behind.
    let (present, gone): (Vec<String>, _) = (present.iter().map(|key| hex(key)).collect(), gone.map(|key| hex(key)));
    noted.retain(|id, _| open.iter().any(|(_, door)| door == id));
    noted.values_mut().for_each(|keys| keys.retain(|key| present.contains(key) || gone.as_ref() == Some(key)));
    let mut closed: Vec<String> = Vec::new();
    // Out of `device`'s hands: a door only it had goes, for it keeps the secret.
    let mut let_go = |noted: &mut BTreeMap<String, Vec<String>>, device: &String, but: Option<&String>| {
        for (id, keys) in noted.iter_mut().filter(|(id, keys)| Some(*id) != but && keys.contains(device)) {
            keys.retain(|key| key != device);
            if keys.is_empty() {
                closed.push(id.clone());
            }
        }
    };
    if let Some((id, me)) = hold {
        let (id, me) = (hex(id), hex(me));
        let_go(&mut noted, &me, Some(&id));
        let keys = noted.entry(id).or_default();
        if !keys.contains(&me) {
            keys.push(me);
        }
    }
    if let Some(gone) = &gone {
        let known = noted.values().any(|keys| keys.contains(gone));
        let_go(&mut noted, gone, None);
        // A build of before noted no device: a door no device is noted for may be this one's.
        if !known {
            let nobodys = |id: &String| noted.get(id).is_none_or(|keys| keys.is_empty());
            closed.extend(open.iter().filter(|(_, id)| nobodys(id)).map(|(_, id)| id.clone()));
        }
    }
    open.retain(|(_, id)| !closed.contains(id));
    // Full: the oldest door no device of the account has any more goes; never another.
    open.sort();
    while most.is_some_and(|most| open.len() > most) {
        let unused = open.iter().position(|(_, id)| noted.get(id).is_some_and(|keys| keys.is_empty()));
        closed.push(open.remove(unused.ok_or(Error::Protocol("keychain doors"))?).1);
    }
    noted.retain(|id, _| !closed.contains(id));
    set_keychain_devices(contents, &noted);
    let (out, left) = std::mem::take(&mut contents.doors)
        .into_iter()
        .partition(|d| d.kind == wire::DOOR_KEYCHAIN && closed.contains(&hex(&d.id)));
    contents.doors = left;
    Ok(out.into_iter().map(|d: DoorNote| d.id).collect())
}

/// A recovery key an older build kept in the vault (issue #20, K1): out of the contents (its door stays, bound in the
/// roster). Whether there was one.
pub(crate) fn drop_legacy_recovery_key(contents: &mut Contents) -> bool {
    contents.recovery_key.take().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoNetwork;
    impl Transport for NoNetwork {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            Err("offline".into())
        }
    }

    fn phone() -> Client<crate::demo::Demo> {
        let mut state = crate::state::State::<crate::demo::Demo>::default();
        state.user_id = hex(&[1; 16]);
        state.account_secret = [1; 32];
        let records = Records::new(&Default::default(), &state.account_secret, 100).unwrap();
        let mut c = Client::with(Arc::new(NoNetwork), records, state);
        c.set_vault_scope(VaultScope::new(NETWORK, "yo").unwrap());
        c
    }

    const NETWORK: &str = "test.example";

    /// A door a build of before made, noted since for a device that is gone too, is nobody's: it goes with a device no
    /// door is noted for, which may have made it.
    #[test]
    fn a_door_noted_for_nobody_goes_with_a_device_of_a_build_of_before() {
        let door = |n: u8| DoorNote { kind: wire::DOOR_KEYCHAIN, id: vec![n; 16], created_ms: 1, confirmed: false };
        let (old, b, c) = ([1; 32], [2; 32], [3; 32]);
        let mut contents = Contents::default();
        contents.doors = vec![door(1), door(2)];
        let noted = BTreeMap::from([(hex(&[1; 16]), vec![hex(&c)]), (hex(&[2; 16]), vec![hex(&b)])]);
        set_keychain_devices(&mut contents, &noted);
        assert_eq!(settle_keychain_doors(&mut contents, &[old, b], None, None, None).unwrap(), Vec::<Vec<u8>>::new());
        let closed = settle_keychain_doors(&mut contents, &[b], None, Some(&old), None).unwrap();
        assert_eq!(closed, [vec![1; 16]]);
    }

    /// The vault with storage keys of before in it, as another device wrote it.
    fn noting(serial: u64, keys: &[[u8; 32]]) -> Held {
        let mut contents = Contents::default();
        contents.enforced = true;
        contents.other.insert(STORAGE_MOVED.to_owned(), true.into());
        if !keys.is_empty() {
            contents.other.insert(STORAGE_KEYS_BEFORE.to_owned(), serde_json::json!(keys));
        }
        Held { key: [7; 32], serial, contents, admitting: vec![] }
    }

    /// A device that is given the vault and has read none of the storage takes no key out of it, whatever the vault says
    /// of the storage; nor one that has read all of it before the vault named the key.
    #[test]
    fn a_storage_key_of_before_goes_only_after_the_storage_was_read_with_it() {
        let mut c = phone();
        (c.state.vault_enforced, c.state.storage_moved) = (true, true);
        c.state.vault = Some(noting(1, &[[1; 32]]));
        assert!(!c.storage_keys_done(), "nothing read yet");
        (c.state.storage_fetched, c.state.storage_scanned) = (true, true);
        assert!(c.storage_keys_done());
        // Named at the hub since the vault held here was written.
        let mut contents = noting(2, &[[2; 32]]).contents.clone();
        c.note_storage_keys(&mut contents, &[7; 32], 2, false);
        assert!(contents.other.contains_key(STORAGE_KEYS_BEFORE), "not looked for yet");
        c.hold_vault(noting(2, &[[2; 32]]));
        assert!(!c.storage_keys_done() && !c.state.storage_fetched, "read again first");
    }

    /// The list of keys of before full, and one more named: a page that does not open is read again all the same.
    #[test]
    fn a_storage_key_named_to_a_full_list_is_tried_too() {
        let mut c = phone();
        (c.state.vault_enforced, c.state.storage_moved) = (true, true);
        (c.state.storage_fetched, c.state.storage_scanned) = (true, true);
        c.state.storage_keys_before = (10..10 + crate::storage::MAX_KEYS_BEFORE as u8).map(|n| [n; 32]).collect();
        c.state.storage_unread.insert(3, (1, 1));
        c.state.vault = Some(noting(1, &[]));
        c.hold_vault(noting(2, &[[2; 32]]));
        assert!(c.state.storage_keys_before.contains(&[2; 32]) && !c.state.storage_fetched);
    }

    /// A device the account dropped, listed again by the hub: nothing is queued for it (nobody named would be all).
    #[test]
    fn a_device_dropped_before_is_told_nothing_as_it_is_listed_again() {
        let mut c = phone();
        let device = |n: u8| crate::state::Slot { key: [n; 32], slot: n };
        c.state.siblings = vec![device(2), device(3)];
        c.state.siblings_retired = vec![[3; 32]];
        c.state.storage_saved_at = wall_ms();
        c.catch_up_with(vec![[3; 32]]).unwrap();
        assert!(c.state.outbox.is_empty());
        c.catch_up_with(vec![[2; 32], [3; 32]]).unwrap();
        assert_eq!(c.state.outbox.back().unwrap().audience, [[2; 32]]);
    }

    /// A waiting mailbox gets the vault key only as this account's key offered it for the vault of now: a sibling the
    /// roster lists without a mailbox; a device it does not list, in the dry run, or once enforced only with the hash of
    /// a token this device handed out and still keeps. Never an offer for an older vault (a removed device's, kept by
    /// the hub), nor a key the hub put in.
    #[test]
    fn a_mailbox_offer_is_welcome_only_for_the_vault_of_now() {
        let mut c = phone();
        let (user, token) = ([1; 16], [7; 32]);
        let contents = Contents::default();
        c.state.vault = Some(Held { key: [0; 32], serial: 5, contents, admitting: vec![(token, 0)] });
        c.state.vault_enforced = true;
        let account = identity::account_pair(&c.state.account_secret).unwrap();
        let public = MailboxKey::from_seed(&[3; 64]).public();
        let offer = |device: Key, serial: u64, admit: [u8; 32], public: &[u8]| {
            let message = seal::mailbox_to_be_signed(&user, &device, serial, &admit, public);
            let by_account_key = identity::sign(&account, &message).to_vec().into();
            let offered = seal::OfferedMailbox { public_key: public.to_vec().into(), serial, admit, by_account_key };
            wire::PendingMailbox { device_key: device, public_key: encode(&offered).into() }
        };
        let devices = vec![
            RosterDevice { device_key: [2; 32], slot: 2, mailbox: [0; 32] },
            RosterDevice { device_key: [3; 32], slot: 3, mailbox: [9; 32] },
        ];
        let roster = test_roster(user, 5, devices, &[0; 32]);
        let welcome = |c: &Client<crate::demo::Demo>, p: &wire::PendingMailbox| c.welcome(&roster, &user, p).is_some();
        assert!(welcome(&c, &offer([2; 32], 5, [0; 32], &public)), "a sibling listed without a mailbox");
        assert!(!welcome(&c, &offer([2; 32], 4, [0; 32], &public)), "its offer for an older vault");
        assert!(!welcome(&c, &offer([3; 32], 5, [0; 32], &public)), "a device that has its mailbox");
        assert!(!welcome(&c, &offer([4; 32], 5, token, &public)), "the token expired");
        let until = wall_ms() + 60_000;
        c.state.vault.as_mut().unwrap().admitting = vec![(token, until), ([8; 32], until)];
        assert!(welcome(&c, &offer([4; 32], 5, token, &public)), "the device let in");
        assert!(welcome(&c, &offer([5; 32], 5, [8; 32], &public)), "and one let in after it, each with its token");
        assert!(!welcome(&c, &offer([4; 32], 5, [0; 32], &public)), "unlisted without a token: a removed one");
        assert!(!welcome(&c, &offer([4; 32], 4, token, &public)), "an offer for an older vault");
        c.state.vault_enforced = false;
        assert!(welcome(&c, &offer([6; 32], 5, [0; 32], &public)), "the dry run: the account key lets devices in");
        assert!(!welcome(&c, &offer([6; 32], 3, [0; 32], &public)), "but only for the vault of now");
        let mut forged = offer([2; 32], 5, [0; 32], &public);
        let mut offered: seal::OfferedMailbox = decode(forged.public_key.as_slice()).unwrap();
        offered.public_key = MailboxKey::from_seed(&[4; 64]).public().into();
        forged.public_key = encode(&offered).into();
        assert!(!welcome(&c, &forged), "a key the hub put in");
    }

    /// Another account's identity proof: its binding by `secret` and `seed`, a roster at `serial` of `devices`.
    /// A device's name (and so the device a removal picks) goes by the number the signed roster gives it, not by the
    /// numbers the hub lists the siblings with.
    #[test]
    fn device_names_go_by_the_rosters_numbers() {
        let mut c = phone();
        let mut contents = Contents::default();
        contents.device_names.insert(hex(&[2; 32]), "B".into());
        contents.device_names.insert(hex(&[3; 32]), "C".into());
        c.state.vault = Some(Held { key: [0; 32], serial: 1, contents, admitting: vec![] });
        c.state.siblings = vec![Slot { key: [2; 32], slot: 3 }, Slot { key: [3; 32], slot: 2 }];
        assert_eq!(c.device_name(2).as_deref(), Some("C"), "before the vault: as the hub lists them");
        c.state.roster_devices = vec![([2; 32], 2), ([3; 32], 3)];
        assert_eq!(c.device_name(2).as_deref(), Some("B"));
        assert_eq!(c.signed_device(3), Some([3; 32]));
    }

    /// A roster of format 1 (no device numbers) or 2 (no commitments, no door bindings) is read no more, signed or not;
    /// one of format 3 names each number, and the identity that signs it.
    #[test]
    fn a_roster_names_each_devices_number() {
        let identity = Identity::from_seed(&[5; 32]);
        let devices = vec![RosterDevice { device_key: [2; 32], slot: 3, mailbox: [0; 32] }];
        let roster = test_roster([1; 16], 2, devices, &identity.public());
        let signed = sign_roster(&identity, &roster);
        assert_eq!(seal::verify_roster(&identity.public(), &signed).unwrap(), roster);
        for format in [1, 2] {
            let old = sign_roster(&identity, &Roster { format, ..roster.clone() });
            assert!(matches!(seal::verify_roster(&identity.public(), &old), Err(oyip::Error::Unsupported)));
        }
        let other = sign_roster(&identity, &Roster { identity: [7; 32], ..roster.clone() });
        assert!(seal::verify_roster(&identity.public(), &other).is_err(), "it names the identity that signs it");
        let mut moved = roster.clone();
        moved.devices[0].slot = 4;
        let tampered = wire::SignedRoster { roster: encode(&moved).into(), ..signed };
        assert!(seal::verify_roster(&identity.public(), &tampered).is_err(), "a number is signed with its device");
    }

    /// A roster without a vault or doors, for the identity `identity_key`.
    fn test_roster(user: UserId, serial: u64, devices: Vec<RosterDevice>, identity_key: &[u8]) -> Roster {
        Roster {
            format: seal::ROSTER_FORMAT,
            user_id: user,
            serial,
            identity: sha256(identity_key),
            previous: [0; 32],
            vault_commit: [0; 32],
            vault_hash: [0; 32],
            devices,
            doors: vec![],
        }
    }

    fn proof(user: UserId, secret: &[u8; 32], seed: u8, serial: u64, devices: &[Key]) -> api::IdentityProof {
        proof_in(NETWORK, user, secret, seed, serial, devices)
    }

    fn proof_in(
        network: &str,
        user: UserId,
        secret: &[u8; 32],
        seed: u8,
        serial: u64,
        devices: &[Key],
    ) -> api::IdentityProof {
        let identity = Identity::from_seed(&[seed; 32]);
        let account = identity::account_pair(secret).unwrap();
        let binding = encode(&seal::Binding {
            format: seal::BINDING_FORMAT,
            network: network.as_bytes().to_vec().into(),
            app: b"yo".to_vec().into(),
            user_id: user,
            account_key: identity::account_key(&account),
            identity_key: identity.public().into(),
            created_ms: 1,
        });
        let message = seal::binding_to_be_signed(&binding);
        let devices = devices.iter().map(|k| RosterDevice { device_key: *k, slot: k[0], mailbox: [0; 32] }).collect();
        let roster = test_roster(user, serial, devices, &identity.public());
        api::IdentityProof {
            identity: wire::BoundIdentity {
                binding: binding.into(),
                by_account_key: identity::sign(&account, &message).to_vec().into(),
                by_identity: identity.sign(&message).into(),
            },
            roster: sign_roster(&identity, &roster),
        }
    }

    fn found(user: UserId, secret: &[u8; 32]) -> api::LookupResult {
        let account_key = identity::account_key(&identity::account_pair(secret).unwrap());
        api::LookupResult { user_id: user, account_key, devices: vec![], bundles: vec![] }
    }

    /// A contact's identity: pinned on first sight, its roster's devices vouched for, a newer roster taken; a
    /// changed identity, an older roster, one withheld, or one bound to another account refused.
    #[test]
    fn a_contacts_identity_is_pinned_and_vouches_for_its_devices() {
        let mut c = phone();
        let (them, secret) = ([2; 16], [2; 32]);
        let user = hex(&them);
        assert!(c.vouched(&user, &[9; 32]), "an account without an identity: every device");
        c.check_identity(&found(them, &secret), None).unwrap();
        c.check_identity(&found(them, &secret), Some(&proof(them, &secret, 5, 2, &[[7; 32]]))).unwrap();
        assert!(c.vouched(&user, &[7; 32]));
        assert!(!c.vouched(&user, &[9; 32]), "a device the roster does not list");
        c.check_identity(&found(them, &secret), Some(&proof(them, &secret, 5, 3, &[[7; 32], [9; 32]]))).unwrap();
        assert!(c.vouched(&user, &[9; 32]), "a newer roster");
        let older = proof(them, &secret, 5, 2, &[[7; 32]]);
        let error = c.check_identity(&found(them, &secret), Some(&older)).unwrap_err();
        assert!(error == Error::Network(ROSTER_OLDER.into()) && retryable(&error), "asked again, nothing dropped");
        let changed = proof(them, &secret, 6, 4, &[[7; 32]]);
        assert!(matches!(
            c.check_identity(&found(them, &secret), Some(&changed)),
            Err(Error::Protocol("identity changed"))
        ));
        assert!(matches!(c.check_identity(&found(them, &secret), None), Err(Error::Protocol("identity withheld"))));
        let other = proof([3; 16], &[3; 32], 7, 1, &[]);
        assert!(c.check_identity(&found(them, &secret), Some(&other)).is_err(), "bound to another account");
        // An identity bound on another network is none here; without a scope pinned, none is taken.
        let (stranger, secret3) = ([4; 16], [4; 32]);
        let elsewhere = proof_in("dev.example", stranger, &secret3, 8, 1, &[]);
        assert!(matches!(c.check_identity(&found(stranger, &secret3), Some(&elsewhere)), Err(Error::Protocol(_))));
        assert!(!c.state.identities.contains_key(&hex(&stranger)), "nothing pinned");
        c.vault_scope = None;
        let here = proof(stranger, &secret3, 8, 1, &[]);
        assert!(matches!(
            c.check_identity(&found(stranger, &secret3), Some(&here)),
            Err(Error::Protocol("vault scope"))
        ));
        c.set_vault_scope(VaultScope::new(NETWORK, "yo").unwrap());
        assert!(VaultScope::new("Hub", "yo").is_err() && VaultScope::new(NETWORK, "").is_err());
        assert!(c.vouched(&hex(&[1; 16]), &[9; 32]), "this account's own, before the vault: the account key's");
        // Once enforced, this account's own are the devices its signed roster lists: not one the hub adds.
        let contents = Contents::default();
        c.state.vault = Some(Held { key: [0; 32], serial: 1, contents, admitting: vec![] });
        c.state.vault_enforced = true;
        c.state.roster_devices = vec![([7; 32], 2)];
        assert!(c.vouched(&hex(&[1; 16]), &[7; 32]));
        assert!(c.vouched(&hex(&[1; 16]), &c.state.device_key.clone()), "this device itself");
        assert!(!c.vouched(&hex(&[1; 16]), &[9; 32]), "a device of the hub's");
    }

    /// The device a number names as it is taken out: the roster's while the account has it, else the hub's.
    #[test]
    fn the_device_going_is_the_rosters_and_one_it_does_not_list_the_hubs() {
        let device = |n: u8, slot| RosterDevice { device_key: [n; 32], slot, mailbox: [0; 32] };
        let roster = Roster {
            format: seal::ROSTER_FORMAT,
            user_id: [0; 16],
            serial: 1,
            identity: [0; 32],
            previous: [0; 32],
            vault_commit: [0; 32],
            vault_hash: [0; 32],
            devices: vec![device(1, 1), device(2, 2)],
            doors: vec![],
        };
        let hub = |devices: &[(u8, u8)]| devices.iter().map(|(n, slot)| ([*n; 32], *slot)).collect::<Vec<_>>();
        let going = |listed: &[(u8, u8)], device| {
            device_going(&roster, &hub(listed), device).map(|(k, n)| (k.map(|k| k[0]), n))
        };
        let number = |listed: &[(u8, u8)], n| going(listed, Going::Number(n));
        let key = |listed: &[(u8, u8)], n: u8| going(listed, Going::Key([n; 32]));
        let odd = |went| matches!(went, Err(Error::Protocol("device number")));
        assert_eq!(number(&[(1, 1), (2, 2)], 2).unwrap(), (Some(2), Some(2)));
        assert_eq!(key(&[(1, 1), (2, 2)], 2).unwrap(), (Some(2), Some(2)));
        assert_eq!(number(&[(1, 1), (2, 2), (3, 3)], 3).unwrap(), (Some(3), Some(3)), "not in the roster yet");
        assert_eq!(key(&[(1, 1), (2, 2), (3, 3)], 3).unwrap(), (Some(3), Some(3)));
        // The number given again after the old path took 2 out.
        assert_eq!(number(&[(1, 1), (4, 2)], 2).unwrap(), (Some(4), Some(2)));
        assert_eq!(key(&[(1, 1), (4, 2)], 4).unwrap(), (Some(4), Some(2)));
        assert_eq!(
            key(&[(1, 1), (4, 2)], 2).unwrap(),
            (Some(2), None),
            "out of the roster, and not the other at the hub"
        );
        assert_eq!(number(&[(1, 1)], 2).unwrap(), (Some(2), None), "only the roster has it still");
        // A hub that names other numbers than the roster.
        assert_eq!(number(&[(1, 1), (2, 3), (4, 2)], 2).unwrap(), (Some(2), Some(2)));
        assert_eq!(key(&[(1, 1), (2, 9)], 2).unwrap(), (Some(2), Some(2)));
        assert!(odd(number(&[(1, 1), (2, 9)], 9)) && odd(number(&[(1, 2)], 2)));
        assert!(odd(key(&[(1, 1), (2, 3), (4, 2)], 4)), "the roster's 2 is there");
        assert_eq!(number(&[(1, 1)], 5).unwrap(), (None, None));
        assert_eq!(key(&[(1, 1)], 5).unwrap(), (Some(5), None), "out, whether or not it was in");
    }

    #[test]
    fn the_identity_signs_what_the_protocol_verifies() {
        let identity = Identity::from_seed(&[5; 32]);
        let public = identity.public();
        assert_eq!(public.len(), seal::IDENTITY_KEY_LEN);
        let signature = identity.sign(b"message");
        assert_eq!(signature.len(), seal::IDENTITY_SIGNATURE_LEN);
        assert!(seal::identity_verify(&public, b"message", &signature));
        assert!(!seal::identity_verify(&public, b"another", &signature));
        assert_ne!(identity.sign(b"message"), signature, "hedged: each signature anew");
        assert_eq!(Identity::from_seed(&[5; 32]).public(), public, "the seed is the key");
    }

    /// The identity's key, a signature and its check on a thread with an iOS worker thread's stack (512 KiB), in the
    /// tests' profile (this crate unoptimized, its dependencies at opt-level 2): with ML-DSA-87's matrices on the stack
    /// (ml-dsa without "alloc") the vault's migration overflowed it on iOS.
    #[test]
    fn the_identity_fits_a_small_thread_stack() {
        let signed = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let identity = Identity::from_seed(&[5; 32]);
                let signature = identity.sign(b"message");
                seal::identity_verify(&identity.public(), b"message", &signature)
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(signed);
    }
}
