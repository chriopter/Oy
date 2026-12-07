//! The account's vault, its mailboxes and its signed roster at the hub (spec 2.6): routes and bodies. What they hold
//! and how a device opens them: `seal::vault`. Behind the app's `vault` setting: a hub without it answers `404`.

use crate::{UserId, USER_ID_LEN};
use tls_codec::{TlsDeserializeBytes, TlsSerialize, TlsSize, VLBytes};

/// `GET`, signed: the account's `VaultState` (`200`), `204` the hub keeps vaults for this app but the account has
/// none yet, `404` it keeps none (a hub without the setting, or one from before it). `PUT`, signed, `VaultWrite`:
/// `204`; `409` + the current `VaultState` when `replaces` is not the stored serial.
pub const VAULT: &str = "/v1/vault";
/// `PUT`, signed, `seal::vault::OfferedMailbox`: the device's mailbox key signed by the account key, for a device that
/// holds the vault to seal the vault key to (`204`). The hub keeps it as `PendingMailbox::public_key` for the signing
/// device; a holder checks the signature before it seals to it.
pub const VAULT_MAILBOX: &str = "/v1/vault/mailbox";
/// `POST`, signed, 32 bytes: SHA-256 of a one-time admit token (`ADMIT_MS`), which lets one new device register
/// (`HEADER_ADMIT`): what a signed-in device hands the device it links (`204`).
pub const VAULT_ADMIT: &str = "/v1/vault/admit";
/// `PUT`, signed, 32 bytes: the signing device's hub password (`HEADER_PASSWORD`), kept as its hash (`204`).
pub const VAULT_PASSWORD: &str = "/v1/vault/password";
/// `GET {DOOR}/{id}` with `HEADER_DOOR_TOKEN`, anonymous: the `DoorOpen` of the door with that id (`200`); a wrong
/// token or no such door `404`, and a failed try spends the address's expensive limit (spec 4.1).
pub const DOOR: &str = "/v1/door";
/// `POST`, signed: how this device's migration went, `REPORT_*` then for a failure its reason (`[a-z0-9-]`, at most
/// `MAX_REPORT_REASON` bytes). Counted by the hub and shown to the operator; measured, never acted on (`204`).
pub const VAULT_REPORT: &str = "/v1/vault/report";
/// The migration made the vault and it opened through the keychain door.
pub const REPORT_MIGRATED: u8 = 0;
/// The migration failed; the reason follows.
pub const REPORT_FAILED: u8 = 1;
pub const MAX_REPORT_REASON: usize = 32;
/// On `GET /v1/vault`: `1` once the old path is off (the app's `vault_enforce`); without it a dry run, where the
/// account's key and backup of before stay its way back and nothing of them is deleted.
pub const HEADER_ENFORCE: &str = "yo-vault-enforce";

/// The token that opens a door's mailbox at the hub: base64url of `TOKEN_LEN` bytes.
pub const HEADER_DOOR_TOKEN: &str = "yo-door-token";
/// On `POST /v1/register` for an account with a vault: `ID.TOKEN` (base64url each) of one of its doors ...
pub const HEADER_DOOR: &str = "yo-door";
/// ... or an open admit token (base64url), consumed by the registration it lets in.
pub const HEADER_ADMIT: &str = "yo-admit";
/// The device's hub password (base64url of `PASSWORD_LEN` bytes): on `POST /v1/register` to set it, and instead of
/// `Yo-Signature` on a signed request inside OHTTP (spec 4.1).
pub const HEADER_PASSWORD: &str = "yo-password";

pub const TOKEN_LEN: usize = 32;
pub const PASSWORD_LEN: usize = 32;
pub const DOOR_ID_LEN: usize = 16;
/// How long an admit token stays open.
pub const ADMIT_MS: u64 = 10 * 60 * 1000;
/// The largest vault write a hub takes (16 devices and 16 doors with their keys, the roster, the identity, the
/// sealed vault): a route of its own size, like a delivery.
pub const MAX_VAULT_BODY: usize = 256 * 1024;
/// The largest sealed vault.
pub const MAX_VAULT_DATA: usize = 16 * 1024;
/// Doors an account may have at once.
pub const MAX_DOORS: usize = 16;

/// Mailbox kinds: a signed-in device's (id: its 32-byte device key), and the doors (id: `DOOR_ID_LEN` bytes from
/// the door's secret).
pub const MAILBOX_DEVICE: u8 = 0;
pub const DOOR_RECOVERY_KEY: u8 = 1;
pub const DOOR_PASSKEY: u8 = 2;
pub const DOOR_KEYCHAIN: u8 = 3;

/// The path of door `id`.
pub fn door_path(id: &[u8]) -> String {
    format!("{DOOR}/{}", crate::b64(id))
}

/// One mailbox: an ML-KEM-1024 public key and the vault key sealed to it (`seal::vault::seal_key`). A door's carries
/// the SHA-256 of its token (`verifier`); a device's none (it signs in by itself).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct Mailbox {
    pub kind: u8,
    pub id: VLBytes,
    pub public_key: VLBytes,
    pub sealed_key: VLBytes,
    pub verifier: VLBytes,
}

/// The sealed vault: ChaCha20-Poly1305 under the vault key, its serial in the aad (`seal::vault`).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct Vault {
    pub serial: u64,
    pub data: VLBytes,
}

/// The roster of an account (`seal::vault::Roster`, TLS-encoded) and the account identity's ML-DSA-87 signature.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct SignedRoster {
    pub roster: VLBytes,
    pub signature: VLBytes,
}

/// The account identity bound to the libsignal account key (`seal::vault::Binding`, TLS-encoded), signed by both.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct BoundIdentity {
    pub binding: VLBytes,
    pub by_account_key: VLBytes,
    pub by_identity: VLBytes,
}

/// A device's mailbox key, waiting for a device that holds the vault (`VAULT_MAILBOX`).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct PendingMailbox {
    pub device_key: [u8; 32],
    pub public_key: VLBytes,
}

/// What the hub holds of an account's vault.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct VaultState {
    pub user_id: UserId,
    pub vault: Vault,
    pub roster: SignedRoster,
    pub identity: BoundIdentity,
    pub mailboxes: Vec<Mailbox>,
    pub pending: Vec<PendingMailbox>,
}

/// `GET /v1/door/{id}`: the account behind the door, and its vault.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct DoorOpen {
    pub username: VLBytes,
    pub state: VaultState,
}

/// `PUT /v1/vault`: the whole vault anew, when the stored serial is `replaces` (0: none yet). Every mailbox goes with
/// it (the set replaces the one before), `identity` with the first only, and `remove` takes a device out in the same
/// write (its mailbox and its roster entry gone, the vault key new).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct VaultWrite {
    pub replaces: u64,
    pub vault: Vault,
    pub roster: SignedRoster,
    pub identity: Option<BoundIdentity>,
    pub mailboxes: Vec<Mailbox>,
    pub remove: Option<u8>,
}

/// A user id of `USER_ID_LEN` bytes from a slice.
pub fn user_id(bytes: &[u8]) -> Option<UserId> {
    <[u8; USER_ID_LEN]>::try_from(bytes).ok()
}
