//! The one-time migration of an account from before the vault (backup v3) into the vault (spec 2.6), and the deletion
//! of its backup v3 record afterwards. Kept permanently: migrates local data (the account secret, the recovery key
//! this device holds) of an install from before the vault, whenever it updates.

use crate::vault::{first_keychain_door, sign_roster, vault_error, Held, Identity};
use crate::*;
use oyip::net::vault::{self as wire, VaultState, VaultWrite};
use oyip::seal::vault::{self as seal, Contents, DoorNote, DoorSecret, Roster, RosterDevice, RosterDoor};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// A migration begun on this device (spec 2.6), kept before its vault goes to the hub: an interrupted one is taken up
/// with the same secrets, so a vault the hub holds already is opened, never lost or made anew.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Migrating {
    pub(crate) held: Held,
    pub(crate) keychain: [u8; 32],
    /// A vault made again (`remake_vault`): the devices of the last roster this device checked, with their numbers.
    /// Empty: a first migration, which takes the account's devices as the hub lists them.
    #[serde(default)]
    pub(crate) roster: Vec<(Key, u8)>,
    /// The recovery key's door as the first write needs it, its public parts only: the recovery key itself is kept
    /// nowhere (issue #20, K1). A migration an older build saved kept the key in the contents instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovery_door: Option<PreparedDoor>,
}

/// A door's public parts, made from its secret once: what a vault write needs of it, and its binding (K3a).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PreparedDoor {
    kind: u8,
    id: [u8; 16],
    public: Vec<u8>,
    verifier: [u8; 32],
    binding: [u8; 32],
}

impl PreparedDoor {
    fn new(door: &DoorSecret, user: &UserId, identity_key: &[u8]) -> Self {
        PreparedDoor {
            kind: door.kind,
            id: door.id(),
            public: door.mailbox().public(),
            verifier: door.verifier(),
            binding: door.binding(user, identity_key),
        }
    }
}

/// How far above the highest roster serial this device saw a vault made again begins: above any a sibling or a
/// contact may have seen meanwhile (contacts refuse an older roster than they saw, `check_identity`).
const REMADE_SERIAL_GAP: u64 = 1000;

impl Drop for Migrating {
    fn drop(&mut self) {
        self.keychain.zeroize();
    }
}

impl std::fmt::Debug for Migrating {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Migrating").finish_non_exhaustive()
    }
}

/// What the migration did (`Client::migrate_to_vault`).
#[derive(Debug, PartialEq, Eq)]
pub enum Migrated {
    /// The hub keeps no vaults for this app: nothing changed; asked again later.
    NotOffered,
    /// This device made the account's vault. The app writes the keychain door's secret into the synced keychain
    /// item (`keychain::Item::door`) in place of the account key, then calls `keychain_door_saved`; until then every
    /// start hands it out again.
    Made { keychain: [u8; 32] },
    /// Another device of the account made it first: this device's mailbox waits for it (`vault_sync`).
    Waiting,
    /// This device holds the vault already.
    Done,
}

impl<C: AppContent> Client<C> {
    // ---- the migration (one time, from an account of before) ----

    /// The one-time step from before the vault (spec 2.6): this device makes the vault (a new identity bound to the
    /// account key, a random vault key, the keychain door, the recovery key's door when it is given), writes it,
    /// checks at the hub that it is there and opens through the keychain door, and sets its hub password. Fails:
    /// nothing changed here, the next start tries again. Another device was first: this one waits for it.
    ///
    /// Resumable: the vault's secrets (and this device's mailbox) are saved here before the write, so a start cut off
    /// after it opens the vault the hub took. The keychain door's secret is handed out (`Made`) at every start until
    /// the app says it is in the synced keychain (`keychain_door_saved`); only then does the backup v3 record go.
    pub fn migrate_to_vault(&mut self, recovery_key: Option<&str>) -> Result<Migrated> {
        let made = self.migration_step(recovery_key);
        self.report_migration();
        made
    }

    /// `migrate_to_vault` without its word to the operator (`report_migration`). It may run again from its beginning
    /// after each of its requests, as at a next start (`shared::migrate_to_vault`).
    pub(crate) fn migration_step(&mut self, recovery_key: Option<&str>) -> Result<Migrated> {
        // A vault made again (`remake_vault`) goes the migration's way while the one before is still held.
        let remaking = self.state.vault_migrating.as_ref().is_some_and(|m| !m.roster.is_empty());
        if self.state.vault.is_some() && !remaking {
            if let Some(keychain) = self.state.keychain_door_due {
                // Only while its door is the vault's at the hub: one whose write never got there (`keychain_door`), or
                // a build of before took out as it made its own, opens nothing, and the app would write a dead secret
                // over the working one. Not known now: the next start asks again.
                self.follow_vault(false)?;
                if self.keychain_door_current(&keychain) && self.keychain_door_at_hub(&keychain)? {
                    return Ok(Migrated::Made { keychain });
                }
                // Dead (or not in the vault a sibling made again): never handed out again.
                if self.state.keychain_door_due.is_some() {
                    self.set_keychain_door_due(None);
                    self.persist()?;
                }
            }
            self.drop_backup_v3_quietly();
            return Ok(Migrated::Done);
        }
        let Some(found) = self.vault_get()? else { return Ok(Migrated::NotOffered) };
        let made = self.migrate_offered(found, recovery_key);
        match &made {
            Err(error) if !crate::line::is_closed(error) => {
                self.migration_ended = Some((wire::REPORT_FAILED, reason(error)));
            }
            _ => {}
        }
        made
    }

    /// Measured, never acted on (spec 2.6): how a migration that ended went, for the operator. Whether it made a vault.
    pub(crate) fn report_migration(&mut self) -> bool {
        let Some((outcome, reason)) = self.migration_ended.take() else { return false };
        self.report_quietly(outcome, &reason);
        outcome == wire::REPORT_MIGRATED
    }

    /// `migrate_to_vault` once the hub offered the vault: `found` its vault, `None` none yet.
    fn migrate_offered(&mut self, found: Option<VaultState>, recovery_key: Option<&str>) -> Result<Migrated> {
        if let Some(state) = found {
            return self.made_elsewhere_or_here(&state);
        }
        let migrating = match self.state.vault_migrating.clone() {
            Some(migrating) => migrating,
            None => {
                let migrating = self.new_migration(recovery_key)?;
                self.state.vault_migrating = Some(migrating.clone());
                // This device's mailbox is made now too: it is saved with the rest before anything goes out. Not
                // saved: nothing goes out, and the next try begins anew (a write with secrets kept nowhere could be
                // taken by the hub and lost here).
                let _ = self.mailbox_key();
                if let Err(error) = self.persist() {
                    self.state.vault_migrating = None;
                    return Err(error);
                }
                migrating
            }
        };
        let first = self.first_write(&migrating)?;
        let response = self.signed("PUT", wire::VAULT, &encode(&first))?;
        match response.status {
            status::NO_CONTENT => {
                // The first roster as this device signed it: its devices and numbers, gone by from now on (spec 2.6).
                let roster: Roster = decode(first.roster.roster.as_slice())?;
                self.state.roster_devices = roster.devices.iter().map(|d| (d.device_key, d.slot)).collect();
                self.finish_migration(migrating)
            }
            // Another write was first: its vault is the account's, unless it is this device's own from before.
            status::CONFLICT => match decode::<VaultState>(&response.body) {
                Ok(state) => self.made_elsewhere_or_here(&state),
                Err(_) => {
                    self.offer_mailbox()?;
                    Ok(Migrated::Waiting)
                }
            },
            _ => Err(refused(&response)),
        }
    }

    /// The hub holds a vault: this device's own from an interrupted start (opened with the saved key, finished), or
    /// another device's (this one waits for it, and what it had begun goes).
    fn made_elsewhere_or_here(&mut self, state: &VaultState) -> Result<Migrated> {
        self.check_state(state)?;
        if let Some(migrating) = self.state.vault_migrating.clone() {
            let user = user_bytes(&self.state.user_id)?;
            if seal::open_vault(&migrating.held.key, &user, &state.vault).is_ok() {
                return self.finish_migration(migrating);
            }
            // Its vault under a newer key (another device came in through a door, or changed it, before this one
            // heard the answer): still this device's where the keychain door made here opens it to the identity made
            // here. Taken as it is now.
            let door = DoorSecret::keychain(&migrating.keychain);
            match self.look_through_door(&door) {
                Ok(opened)
                    if opened.user_id == user
                        && opened.contents.identity_seed == migrating.held.contents.identity_seed =>
                {
                    let held = Held {
                        key: opened.key,
                        serial: opened.serial,
                        contents: opened.contents.clone(),
                        admitting: Vec::new(),
                    };
                    let keychain = migrating.keychain;
                    return self.finish_migration(Migrating {
                        held,
                        keychain,
                        roster: Vec::new(),
                        recovery_door: None,
                    });
                }
                // Another device's vault, or this door gone from it: what this device had begun goes.
                Ok(_) | Err(Error::NoSuchAccount) => {}
                // Not known now (no connection, asked too often): kept for the next start.
                Err(error) => return Err(error),
            }
            self.state.vault_migrating = None;
            self.persist()?;
        }
        // A vault made again given up (the hub has one again: a sibling's, or the one before): the one held stays, as
        // at any start (its keychain door handed out while due); a sibling's lists this device without a mailbox, and
        // its next `vault_sync` offers one.
        if self.state.vault.is_some() {
            return self.migration_step(None);
        }
        self.offer_mailbox()?;
        Ok(Migrated::Waiting)
    }

    /// A new migration's secrets: the identity, the vault key, the keychain door's secret, the recovery key's door.
    fn new_migration(&mut self, recovery_key: Option<&str>) -> Result<Migrating> {
        let pool = match recovery_key {
            Some(text) => Some(oyip::seal::backup::parse_recovery_key(text).ok_or(Error::Protocol("recovery key"))?),
            None => None,
        };
        let username = self.state.username.clone().unwrap_or_default();
        let identity_seed: [u8; 32] = identity::random();
        let keychain: [u8; 32] = identity::random();
        let mut contents = Contents::new(&self.state.account_secret, &identity_seed, &username);
        contents.profile_key = self.state.profile_key.map(|key| key.to_vec());
        contents.profile_key_gen = self.state.profile_key_gen;
        // Migrated after day X with the storage under a vault's key already (a vault made again): said from the
        // first write (spec 2.6).
        contents.enforced = self.state.vault_enforced && self.state.storage_moved;
        let now = wall_ms();
        // Each door bound to the new identity by its own secret in the roster (issue #20, K3a); of the recovery key's
        // only its public parts are kept (K1).
        let (user, identity_key) = (user_bytes(&self.state.user_id)?, Identity::from_seed(&identity_seed).public());
        let keychain_door = PreparedDoor::new(&DoorSecret::keychain(&keychain), &user, &identity_key);
        let recovery_door =
            pool.as_ref().map(|p| PreparedDoor::new(&DoorSecret::recovery_key(p), &user, &identity_key));
        for door in std::iter::once(&keychain_door).chain(recovery_door.as_ref()) {
            contents.doors.push(DoorNote { kind: door.kind, id: door.id.to_vec(), created_ms: now, confirmed: false });
        }
        first_keychain_door(&mut contents, &keychain_door.id, &self.state.device_key);
        let held = Held { key: identity::random(), serial: 1, contents, admitting: Vec::new() };
        Ok(Migrating { held, keychain, roster: Vec::new(), recovery_door })
    }

    /// The hub keeps no vault for this account, and this device holds one: on a test network's build
    /// (`allow_vault_remake`) the operator reset the app's vaults (`oy vault reset`, for a new binding or roster
    /// format); on any other the hub withholds it, and nothing changes. The vault is made again by the migration (its
    /// next `migrate_to_vault`, which hands out the new keychain door): the same identity, account secret and contents,
    /// so contacts keep their pin of it; a new vault key and keychain door; a passkey's door goes (its secret is the
    /// passkey's: added again), and the recovery key's too (no device keeps the key, issue #20: a new one is made)
    /// unless a vault of an older build still kept it; the devices are the last checked roster's, never the hub's alone; the
    /// serial above the highest seen. The storage is read under the key of now first; the vault held stays until the
    /// new one is (its storage key, its devices by the roster). A sibling that does the same and comes second waits.
    pub(crate) fn remake_vault(&mut self) -> Result<()> {
        if !self.vault_remake || self.state.vault_migrating.is_some() {
            return Ok(());
        }
        let Some(held) = self.state.vault.clone() else { return Ok(()) };
        // What the storage holds now (a sibling's newer one too), merged under the vault key of now: the new key seals
        // it from the migration on. Not read (no connection): the next sync tries again.
        self.state.storage_fetched = false;
        self.beside.storage_read = false;
        self.sync_storage_quietly()?;
        if !self.beside.storage_read || self.state.storage_locked {
            return Ok(()); // not read, refused, or not opened (under a key this device lacks): nothing is made again
        }
        let keychain: [u8; 32] = identity::random();
        let mut contents = held.contents.clone();
        contents.enforced |= self.state.vault_enforced && self.state.storage_moved;
        contents.passkeys.clear();
        // The recovery key's door comes again only where a vault of before still kept the key (issue #20, K1: no
        // longer); else it goes with the passkeys', and a new recovery key is made.
        let recovery_key = contents.recovery_key.take();
        contents.doors.retain(|d| d.kind == wire::DOOR_RECOVERY_KEY && recovery_key.is_some());
        let seed: [u8; 32] = contents.identity_seed.as_slice().try_into().map_err(|_| Error::Protocol("vault"))?;
        let (user, identity_key) = (user_bytes(&self.state.user_id)?, Identity::from_seed(&seed).public());
        // A recovery key's door kept: bound to the identity in the roster, as every door (issue #20, K3a); only its
        // public parts kept (K1).
        let recovery_door = recovery_key
            .as_deref()
            .and_then(oyip::seal::backup::parse_recovery_key)
            .map(|pool| PreparedDoor::new(&DoorSecret::recovery_key(&pool), &user, &identity_key));
        contents.doors.retain(|n| n.kind != wire::DOOR_RECOVERY_KEY || recovery_door.is_some());
        let door = DoorSecret::keychain(&keychain);
        contents.doors.push(DoorNote {
            kind: wire::DOOR_KEYCHAIN,
            id: door.id().to_vec(),
            created_ms: wall_ms(),
            confirmed: false,
        });
        first_keychain_door(&mut contents, &door.id(), &self.state.device_key);
        let serial = self.state.roster_serial.max(held.serial).saturating_add(REMADE_SERIAL_GAP);
        let held = Held { key: identity::random(), serial, contents, admitting: Vec::new() };
        let roster = self.state.roster_devices.clone();
        // A keychain door still handed out (`keychain_door_due`) stays until the vault made again replaces it.
        self.state.vault_migrating = Some(Migrating { held, keychain, roster, recovery_door });
        let _ = self.mailbox_key();
        self.persist()?;
        self.note("vault: the hub has none, made again with the next migration".to_owned());
        Ok(())
    }

    /// For tests: the keychain door's secret of a migration (or a vault made again) not finished yet.
    #[cfg(any(test, feature = "test-support"))]
    pub fn migrating_keychain_for_tests(&self) -> Option<[u8; 32]> {
        self.state.vault_migrating.as_ref().map(|m| m.keychain)
    }

    /// What a migration writes: its contents without a recovery key (K1), each door bound (K3a), and its doors' public
    /// parts. A migration an older build saved kept the recovery key in its contents and no bindings: made up here.
    fn migration_written(&self, migrating: &Migrating) -> Result<(Contents, Vec<PreparedDoor>)> {
        let user = user_bytes(&self.state.user_id)?;
        let mut contents = migrating.held.contents.clone();
        let seed: [u8; 32] = contents.identity_seed.as_slice().try_into().map_err(|_| Error::Protocol("vault"))?;
        let identity_key = Identity::from_seed(&seed).public();
        let legacy = contents.recovery_key.take();
        let recovery = match (&migrating.recovery_door, legacy) {
            (Some(door), _) => Some(door.clone()),
            (None, Some(text)) => {
                let pool = oyip::seal::backup::parse_recovery_key(&text).ok_or(Error::Protocol("recovery key"))?;
                Some(PreparedDoor::new(&DoorSecret::recovery_key(&pool), &user, &identity_key))
            }
            (None, None) => None,
        };
        let doors: Vec<PreparedDoor> =
            std::iter::once(PreparedDoor::new(&DoorSecret::keychain(&migrating.keychain), &user, &identity_key))
                .chain(recovery)
                .collect();
        Ok((contents, doors))
    }

    /// For tests: the vault key of a migration not finished yet.
    #[cfg(any(test, feature = "test-support"))]
    pub fn migrating_vault_key_for_tests(&self) -> Option<[u8; 32]> {
        self.state.vault_migrating.as_ref().map(|m| m.held.key)
    }

    /// A migration's first vault write: the binding, the mailboxes of this device and of the doors, the roster.
    fn first_write(&mut self, migrating: &Migrating) -> Result<VaultWrite> {
        let user = user_bytes(&self.state.user_id)?;
        let held = &migrating.held;
        let seed: [u8; 32] = held.contents.identity_seed.as_slice().try_into().map_err(|_| Error::Protocol("vault"))?;
        let identity = Identity::from_seed(&seed);
        let (contents, doors) = self.migration_written(migrating)?;
        let now = wall_ms();
        // The binding: the account key and the new identity vouch for each other.
        let scope = self.scope()?;
        let binding = encode(&seal::Binding {
            format: seal::BINDING_FORMAT,
            network: scope.network.as_bytes().to_vec().into(),
            app: scope.app.as_bytes().to_vec().into(),
            user_id: user,
            account_key: self.my_account_key(),
            identity_key: identity.public().into(),
            created_ms: now,
        });
        let message = seal::binding_to_be_signed(&binding);
        let account = identity::account_pair(&self.state.account_secret)?;
        let bound = wire::BoundIdentity {
            binding: binding.into(),
            by_account_key: identity::sign(&account, &message).to_vec().into(),
            by_identity: identity.sign(&message).into(),
        };
        let mine = self.mailbox_key();
        // The account's devices as the hub lists them, with their numbers: the vault's first roster takes them as they
        // are (the account key let each in); from then on the roster decides (`members`). A vault made again takes
        // the last checked roster's that the hub still has (one it no longer lists drops out, as in `members`).
        let mut devices = self.account_slots()?;
        if !migrating.roster.is_empty() {
            devices.retain(|d| migrating.roster.contains(d));
        }
        let mut mailboxes = Vec::new();
        let mut roster_devices = Vec::new();
        for (key, slot) in devices {
            match key == self.state.device_key {
                true => {
                    mailboxes.push(self.mailbox_for(
                        &user,
                        wire::MAILBOX_DEVICE,
                        &key,
                        &mine.public(),
                        &[],
                        &held.key,
                    )?);
                    roster_devices.push(RosterDevice { device_key: key, slot, mailbox: sha256(&mine.public()) });
                }
                // A sibling from before: listed, its mailbox comes when it offers one (`vault_sync`).
                false => roster_devices.push(RosterDevice { device_key: key, slot, mailbox: [0; 32] }),
            }
        }
        let mut roster_doors = Vec::new();
        for door in &doors {
            mailboxes.push(self.mailbox_for(&user, door.kind, &door.id, &door.public, &door.verifier, &held.key)?);
            roster_doors.push(RosterDoor {
                kind: door.kind,
                id: door.id,
                mailbox: sha256(&door.public),
                binding: door.binding,
            });
        }
        let vault =
            seal::seal_vault(&held.key, &user, held.serial, &contents, identity::random()).map_err(vault_error)?;
        // The first roster: the vault key and the vault committed to, after none (a vault made again starts a chain).
        let roster = Roster {
            format: seal::ROSTER_FORMAT,
            user_id: user,
            serial: held.serial,
            identity: sha256(&identity.public()),
            previous: [0; 32],
            vault_commit: seal::vault_commit(&held.key),
            vault_hash: sha256(vault.data.as_slice()),
            devices: roster_devices,
            doors: roster_doors,
        };
        Ok(VaultWrite {
            replaces: 0,
            vault,
            roster: sign_roster(&identity, &roster),
            identity: Some(bound),
            mailboxes,
            remove: None,
        })
    }

    /// The migration's vault is at the hub: checked (it opens through the keychain door alone, what a new phone
    /// has), the hub password set, held here; the keychain door's secret kept for the app until it saved it.
    fn finish_migration(&mut self, migrating: Migrating) -> Result<Migrated> {
        let user = user_bytes(&self.state.user_id)?;
        let door = DoorSecret::keychain(&migrating.keychain);
        let opened = self.look_through_door(&door)?;
        let mut held = migrating.held.clone();
        // As written: no recovery key (a migration an older build saved kept it in the contents).
        held.contents = self.migration_written(&migrating)?.0;
        if opened.key != held.key || opened.contents != held.contents || opened.user_id != user {
            return Err(Error::Protocol("vault"));
        }
        // Not below the newest roster this device saw (a hub replaying the door's answer of before, after a vault
        // under a newer key was checked here): the high-water mark never goes back (spec 2.6).
        if opened.serial < self.state.roster_serial {
            return Err(Error::Protocol("vault roster"));
        }
        // A day X the vault says (a vault under a newer key taken up): latched here from now (spec 2.6).
        self.latch_enforced(&held.contents);
        // A vault held before under another key (one made again, taken up after an interruption too): its storage key
        // stays until the storage is written under the new one (a sibling may have written it under the old key).
        let before = self.state.vault.as_ref().map(|before| before.key).filter(|before| *before != held.key);
        if let Some(before) = before {
            self.remember_storage_key(seal::storage_key(&before));
        }
        self.set_hub_password()?;
        held.serial = opened.serial;
        self.state.roster_serial = self.state.roster_serial.max(held.serial);
        self.state.vault = Some(held);
        self.state.vault_migrating = None;
        self.set_keychain_door_due(Some(migrating.keychain));
        // The backup of before goes once the keychain door is saved (`keychain_door_saved`), retried until done.
        self.state.backup_v3_due = true;
        // Read again: once the old path is off it goes under the vault's key with the next write, its pages too; and one
        // this device could not open before (a sibling or a phone in through the keychain door sealed it under this
        // vault's key while the migration waited) opens now.
        self.storage_rekeyed();
        self.persist()?;
        self.migration_ended = Some((wire::REPORT_MIGRATED, String::new()));
        // In rounds after them (`shared::migrate_to_vault`): this one stands as it is.
        if self.line.is_none() {
            let _ = self.sync_storage_quietly();
        }
        Ok(Migrated::Made { keychain: migrating.keychain })
    }

    /// Whether the hub's vault of now names this keychain door (its checked roster): a vault a sibling made again does
    /// not, though the one held here still does. None at the hub to tell by: the vault held decides.
    fn keychain_door_at_hub(&mut self, secret: &[u8; 32]) -> Result<bool> {
        let id = DoorSecret::keychain(secret).id();
        match self.vault_get()? {
            Some(Some(state)) => {
                Ok(self.check_state(&state)?.doors.iter().any(|d| d.kind == wire::DOOR_KEYCHAIN && d.id == id))
            }
            _ => Ok(true),
        }
    }

    /// How the migration went, to the hub's counters (`POST /v1/vault/report`); a failure to tell is only noted.
    fn report_quietly(&mut self, outcome: u8, reason: &str) {
        let body = [&[outcome][..], reason.as_bytes()].concat();
        match self.signed("POST", wire::VAULT_REPORT, &body) {
            Ok(response) if response.status == status::NO_CONTENT => {}
            Ok(response) => self.note(format!("vault report: {}", response.status)),
            Err(error) => self.note(format!("vault report: {error}")),
        }
    }

    /// The app saved the keychain door's secret (`Made`, `keychain_door`) in the synced keychain (a device without one:
    /// it keeps no copy):
    /// it is not handed out again, and the backup v3 record goes once the hub has the old path off (spec 2.6).
    pub fn keychain_door_saved(&mut self) -> Result<()> {
        if self.state.keychain_door_due.is_some() {
            self.set_keychain_door_due(None);
            self.persist()?;
        }
        self.drop_backup_v3_quietly();
        Ok(())
    }

    // ---- the backup of before ----

    /// Deletes the account's backup v3 record at the hub once the vault holds (spec 2.6), retried until done.
    fn drop_backup_v3_quietly(&mut self) {
        // In the dry run the record of before is the account's way back: it goes only once the hub has the old path off.
        if !self.state.backup_v3_due || !self.state.vault_enforced {
            return;
        }
        match self.signed("DELETE", api::BACKUP, &[]) {
            Ok(response) if matches!(response.status, status::NO_CONTENT | status::NOT_FOUND) => {
                self.state.backup_v3_due = false;
                let _ = self.persist();
            }
            Ok(response) => self.note(format!("backup v3: {}", response.status)),
            Err(error) => self.note(format!("backup v3: {error}")),
        }
    }
}

/// A failed migration's reason as the hub counts it: `[a-z0-9-]`, at most `MAX_REPORT_REASON` bytes.
fn reason(error: &Error) -> String {
    let text = match error {
        Error::Network(_) => "network".to_owned(),
        Error::Refused(status) => format!("refused-{status}"),
        Error::Limited(_) => "refused-429".to_owned(),
        Error::Protocol(what) => format!("protocol-{what}"),
        Error::Clock => "clock".to_owned(),
        Error::Save(_) => "save".to_owned(),
        _ => "other".to_owned(),
    };
    let slug: String =
        text.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    slug.chars().take(wire::MAX_REPORT_REASON).collect()
}
