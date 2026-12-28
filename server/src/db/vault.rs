//! The account's vault at the hub (spec 2.6): the sealed vault, its mailboxes (devices' and doors'), the signed
//! roster, the bound identity (first write wins, never replaced), devices' mailbox keys waiting for a vault holder,
//! one-time admit tokens and the devices' hub passwords (their hashes). Only ciphertext, public keys and hashes.
//!
//! A write replaces the vault and its whole mailbox set at once, when the stored serial is the one it names; two
//! devices writing at once (two migrating) make one vault, the other gets `409` and the current state. The same
//! statements run in a standalone store's transaction and in one Murmur batch; the serial's guard fails the whole.

use super::{row, Db};
use crate::murmur::params;
use crate::murmur::statement;
use oyip::net::vault::{self as wire, Mailbox, PendingMailbox, VaultState};
use oyip::{decode, encode, DeviceId, UserId};
use rusqlite::types::Value;

/// The tables in a standalone store (`schema::upgrade`); on a mesh they come with db/synced.sql.
/// An open admit token of `user` (`?2`) by its hash (`?1`) at `now` (`?3`).
pub(super) const ADMIT_OPEN: &str =
    "SELECT EXISTS(SELECT 1 FROM account_admit WHERE hash=?1 AND user_id=?2 AND expires>?3)";
/// In the leader's register batch (`Store::register`): fails the batch (`ADMIT_GONE`) unless the token (hash `?1`) of
/// the account of key `?2` is open at `?3`; then `ADMIT_TAKE` consumes it with the device (`?2`) the batch wrote.
pub(super) const ADMIT_GUARD: &str = "INSERT INTO account_admit(hash,user_id,expires) SELECT ?1,NULL,0 WHERE NOT EXISTS(
    SELECT 1 FROM account_admit WHERE hash=?1 AND user_id=(SELECT id FROM account WHERE account_key=?2) AND expires>?3)";
pub(super) const ADMIT_TAKE: &str =
    "DELETE FROM account_admit WHERE hash=?1 AND EXISTS(SELECT 1 FROM account_device WHERE id=?2)";
/// A new device's hub password hash (`?2`), in its registration's write (`?1` its id).
pub(super) const PASSWORD_WITH_DEVICE: &str = "INSERT INTO account_password(device_id,hash) VALUES(?1,?2)";
/// What a batch failed by `ADMIT_GUARD` says (`NOT NULL constraint failed: account_admit.user_id`).
pub(super) const ADMIT_GONE: &str = "account_admit.user_id";

pub(super) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS account_vault (
    user_id BLOB PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    serial INTEGER NOT NULL,
    data BLOB NOT NULL,
    roster BLOB NOT NULL,
    identity BLOB NOT NULL,
    identity_key BLOB NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;
-- The last roster an account signed with a device in it that a later one leaves out, and when that one came
-- (`LOOKUP_LATE`, spec 3.2): written with the later one (`put_vault`), the first time counts. A hub from before writes
-- none: what the device sent is dropped then by who never saw it listed. 30 days, 16 an account, gone with it.
CREATE TABLE IF NOT EXISTS account_device_proof (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    device_key BLOB NOT NULL,
    roster BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, device_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_mailbox (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    app TEXT NOT NULL,
    kind INTEGER NOT NULL,
    id BLOB NOT NULL,
    public_key BLOB NOT NULL,
    sealed_key BLOB NOT NULL,
    verifier BLOB NOT NULL,
    PRIMARY KEY (user_id, kind, id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS account_mailbox_by_id ON account_mailbox(app, id);
CREATE TABLE IF NOT EXISTS account_mailbox_pending (
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    device_key BLOB NOT NULL,
    public_key BLOB NOT NULL,
    PRIMARY KEY (user_id, device_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_admit (
    hash BLOB PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_password (
    device_id BLOB PRIMARY KEY REFERENCES account_device(id) ON DELETE CASCADE,
    hash BLOB NOT NULL
) WITHOUT ROWID;";

/// Fails the write unless the stored serial is `?2` (none: 0): `NOT NULL constraint failed: account_vault.serial`.
const GUARD: &str = "INSERT INTO account_vault(user_id,serial,data,roster,identity,identity_key,updated_at)
    SELECT ?1,NULL,x'',x'',x'',x'',0 WHERE coalesce((SELECT serial FROM account_vault WHERE user_id=?1),0)!=?2";
/// What a write failed by `GUARD` says.
const STALE: &str = "account_vault.serial";
/// What a write whose door id another account has says.
const DOOR_TAKEN: &str = "account_mailbox.app";

/// A stored vault: serial, sealed data, signed roster, bound identity.
type StoredVault = (u64, Vec<u8>, Vec<u8>, Vec<u8>);

/// What a vault write finds.
#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    Done,
    /// The stored serial is another (`409` with the current state).
    Stale,
    /// A door id another account's door has (`409`).
    DoorTaken,
}

/// A vault write, checked by the route (`vault::put_vault`).
pub struct NewVault<'a> {
    pub user: UserId,
    pub app: &'a str,
    pub replaces: u64,
    pub vault: &'a wire::Vault,
    pub roster: &'a wire::SignedRoster,
    /// The first write's identity: the bound identity and its ML-DSA key.
    pub identity: Option<(&'a wire::BoundIdentity, &'a [u8])>,
    pub mailboxes: &'a [Mailbox],
    pub now: u64,
    /// The number and key of the device this write takes out.
    pub remove: Option<(u8, [u8; 32])>,
    /// The devices the roster it replaces lists and this one does not (`account_device_proof`).
    pub left: Vec<[u8; 32]>,
}

fn blob(bytes: &[u8]) -> Value {
    Value::Blob(bytes.to_vec())
}

fn int(n: u64) -> Value {
    Value::Integer(n as i64)
}

impl Db {
    /// Runs `statements` as one write: a Murmur batch, or a standalone transaction. Each statement's changes.
    async fn write_all(&self, statements: Vec<(&str, Vec<Value>)>) -> rusqlite::Result<Vec<u64>> {
        if let Some(murm) = &self.murm {
            let batch = statements
                .iter()
                .map(|(sql, args)| {
                    statement(sql, &args.iter().map(|v| v as &dyn crate::murmur::Arg).collect::<Vec<_>>())
                })
                .collect::<rusqlite::Result<Vec<_>>>()?;
            return Ok(murm.batch(batch).await?.iter().map(|r| r.changes).collect());
        }
        self.write(|tx| {
            statements
                .iter()
                .map(|(sql, args)| tx.execute(sql, rusqlite::params_from_iter(args.iter())).map(|n| n as u64))
                .collect()
        })
    }

    /// The account's vault as the hub holds it, `None` before its first write.
    pub fn vault_state(&self, user: &UserId) -> rusqlite::Result<Option<VaultState>> {
        let conn = self.conn();
        let found: Option<StoredVault> =
            row(&conn, "SELECT serial, data, roster, identity FROM account_vault WHERE user_id = ?1", [user], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
        let Some((serial, data, roster, identity)) = found else { return Ok(None) };
        let undecodable = |_| rusqlite::Error::InvalidQuery;
        let mailboxes = conn
            .prepare_cached(
                "SELECT kind, id, public_key, sealed_key, verifier FROM account_mailbox WHERE user_id = ?1
                 ORDER BY kind, id",
            )?
            .query_map([user], |r| {
                Ok(Mailbox {
                    kind: r.get(0)?,
                    id: r.get::<_, Vec<u8>>(1)?.into(),
                    public_key: r.get::<_, Vec<u8>>(2)?.into(),
                    sealed_key: r.get::<_, Vec<u8>>(3)?.into(),
                    verifier: r.get::<_, Vec<u8>>(4)?.into(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let pending = conn
            .prepare_cached(
                "SELECT device_key, public_key FROM account_mailbox_pending WHERE user_id = ?1 ORDER BY device_key",
            )?
            .query_map([user], |r| {
                Ok(PendingMailbox { device_key: super::array(r.get(0)?)?, public_key: r.get::<_, Vec<u8>>(1)?.into() })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(VaultState {
            user_id: *user,
            vault: wire::Vault { serial, data: data.into() },
            roster: decode(&roster).map_err(undecodable)?,
            identity: decode(&identity).map_err(undecodable)?,
            mailboxes,
            pending,
        }))
    }

    /// The bound identity and the signed roster of an account with a vault (`LOOKUP_IDENTITY`).
    pub fn identity_proof(&self, user: &UserId) -> rusqlite::Result<Option<oyip::net::api::IdentityProof>> {
        let found: Option<(Vec<u8>, Vec<u8>)> =
            row(&self.conn(), "SELECT identity, roster FROM account_vault WHERE user_id = ?1", [user], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let undecodable = |_| rusqlite::Error::InvalidQuery;
        found
            .map(|(identity, roster)| {
                Ok(oyip::net::api::IdentityProof {
                    identity: decode(&identity).map_err(undecodable)?,
                    roster: decode(&roster).map_err(undecodable)?,
                })
            })
            .transpose()
    }

    /// For those of `removed`, the first few: the last roster of `user` that lists each (`LOOKUP_LATE`). One gone from
    /// the hub alone (it left by itself, or was dormant) may be in the present one still.
    pub fn late_proof(
        &self,
        user: &UserId,
        removed: &[oyip::net::api::RemovedDevice],
    ) -> rusqlite::Result<Option<oyip::net::api::LateProof>> {
        let Some(present) = self.identity_proof(user)?.filter(|_| !removed.is_empty()) else { return Ok(None) };
        let since = crate::now_ms().saturating_sub(super::LATE_MS);
        let conn = self.conn();
        let mut rosters = Vec::new();
        for gone in removed.iter().take(oyip::net::api::MAX_LATE_ROSTERS) {
            let kept: Option<(Vec<u8>, i64)> = row(
                &conn,
                "SELECT roster, at FROM account_device_proof WHERE user_id = ?1 AND device_key = ?2 AND at >= ?3",
                params![user, gone.key, since],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let (roster, until_ms) = match kept {
                Some((roster, at)) => {
                    (decode(&roster).map_err(|_| rusqlite::Error::InvalidQuery)?, gone.at_ms.min(at as u64))
                }
                None => (present.roster.clone(), gone.at_ms),
            };
            rosters.push(oyip::net::api::LateRoster { key: gone.key, until_ms, roster });
        }
        Ok(Some(oyip::net::api::LateProof { identity: present.identity, rosters }))
    }

    /// The identity key (ML-DSA-87) of an account with a vault.
    pub fn identity_key(&self, user: &UserId) -> rusqlite::Result<Option<Vec<u8>>> {
        row(&self.conn(), "SELECT identity_key FROM account_vault WHERE user_id = ?1", [user], |r| r.get(0))
    }

    /// Whether the account has a vault: then a device registers only through a door or an admit token.
    pub fn has_vault(&self, user: &UserId) -> rusqlite::Result<bool> {
        self.conn().prepare_cached("SELECT 1 FROM account_vault WHERE user_id = ?1")?.exists([user])
    }

    /// The account and the door's verifier behind a door id of `app`.
    pub fn door(&self, app: &str, id: &[u8]) -> rusqlite::Result<Option<(UserId, Vec<u8>)>> {
        row(
            &self.conn(),
            "SELECT user_id, verifier FROM account_mailbox WHERE app = ?1 AND id = ?2 AND kind > 0",
            params![app, id],
            |r| Ok((super::array(r.get(0)?)?, r.get(1)?)),
        )
    }

    /// Writes the vault anew (`NewVault`), its mailboxes replacing the ones before; pending mailbox keys now in it go.
    pub async fn put_vault(&self, new: &NewVault<'_>) -> rusqlite::Result<Put> {
        let user = blob(&new.user);
        // The handler checked it: the next after `replaces`, or the first write's own.
        let serial = new.vault.serial;
        let mut statements: Vec<(&str, Vec<Value>)> = vec![(GUARD, vec![user.clone(), int(new.replaces)])];
        // The roster still there is the last one with them in it.
        for key in &new.left {
            statements.push((
                "INSERT OR IGNORE INTO account_device_proof(user_id,device_key,roster,at)
                 SELECT user_id,?2,roster,?3 FROM account_vault WHERE user_id=?1",
                vec![user.clone(), blob(key), int(new.now)],
            ));
        }
        statements.push((
            "DELETE FROM account_device_proof WHERE user_id=?1 AND (at<?2 OR device_key NOT IN
             (SELECT device_key FROM account_device_proof WHERE user_id=?1 ORDER BY at DESC,device_key LIMIT ?3))",
            vec![user.clone(), int(new.now.saturating_sub(super::LATE_MS)), int(oyip::net::limits::MAX_DEVICES as u64)],
        ));
        let roster = blob(&encode(new.roster));
        let data = blob(new.vault.data.as_slice());
        match new.identity {
            Some((bound, key)) => statements.push((
                "INSERT INTO account_vault(user_id,serial,data,roster,identity,identity_key,updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                vec![user.clone(), int(serial), data, roster, blob(&encode(bound)), blob(key), int(new.now)],
            )),
            None => statements.push((
                "UPDATE account_vault SET serial=?2,data=?3,roster=?4,updated_at=?5 WHERE user_id=?1",
                vec![user.clone(), int(serial), data, roster, int(new.now)],
            )),
        }
        statements.push(("DELETE FROM account_mailbox WHERE user_id=?1", vec![user.clone()]));
        for m in new.mailboxes {
            statements.push((
                "INSERT INTO account_mailbox(user_id,app,kind,id,public_key,sealed_key,verifier) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                vec![
                    user.clone(),
                    Value::Text(new.app.to_owned()),
                    Value::Integer(m.kind.into()),
                    blob(m.id.as_slice()),
                    blob(m.public_key.as_slice()),
                    blob(m.sealed_key.as_slice()),
                    blob(m.verifier.as_slice()),
                ],
            ));
        }
        statements.push((
            "DELETE FROM account_mailbox_pending WHERE user_id=?1
             AND device_key IN (SELECT id FROM account_mailbox WHERE user_id=?1 AND kind=0)",
            vec![user],
        ));
        // With the roster that leaves it out, not when it goes after (`remove_own_device`, which may fail and come later).
        // By its key too: its number may be another device's by now, which goes nowhere.
        if let Some((number, key)) = new.remove {
            statements.push((
                "INSERT OR IGNORE INTO account_device_removed(user_id,device_key,at)
                 SELECT user_id,device_key,?3 FROM account_device
                 WHERE user_id=?1 AND number=?2 AND device_key=?4",
                vec![blob(&new.user), Value::Integer(number.into()), int(new.now), blob(&key)],
            ));
        }
        match self.write_all(statements).await {
            Ok(_) => Ok(Put::Done),
            Err(error) if error.to_string().contains(STALE) => Ok(Put::Stale),
            Err(error) if error.to_string().contains(DOOR_TAKEN) => Ok(Put::DoorTaken),
            Err(error) => Err(error),
        }
    }

    /// The account's backup v3 record gone (its vault's doors replace it).
    pub async fn delete_backup(&self, user: &UserId) -> rusqlite::Result<()> {
        self.write_all(vec![("DELETE FROM account_backup WHERE user_id=?1", vec![blob(user)])]).await.map(drop)
    }

    /// Every vault of `app` gone, in one write (`oy vault reset`, a test network's app only): the vaults with their
    /// bound identities and rosters, the mailboxes, the waiting mailbox keys and the admit tokens. The accounts, their
    /// devices and hub passwords stay; each device makes its vault again (spec 2.6). How many vaults went.
    pub async fn reset_vaults(&self, app: &str) -> rusqlite::Result<u64> {
        const ITS: &str = "user_id IN (SELECT id FROM account WHERE app=?1)";
        let app = || vec![Value::Text(app.to_owned())];
        let changes = self
            .write_all(vec![
                (&format!("DELETE FROM account_mailbox_pending WHERE {ITS}"), app()),
                (&format!("DELETE FROM account_admit WHERE {ITS}"), app()),
                ("DELETE FROM account_mailbox WHERE app=?1", app()),
                (&format!("DELETE FROM account_device_proof WHERE {ITS}"), app()),
                (&format!("DELETE FROM account_vault WHERE {ITS}"), app()),
            ])
            .await?;
        Ok(changes.last().copied().unwrap_or(0))
    }

    /// A device's mailbox key, waiting for a device that holds the vault; a newer one replaces it.
    pub async fn put_pending_mailbox(&self, user: &UserId, device_key: &[u8; 32], key: &[u8]) -> rusqlite::Result<()> {
        let sql = "INSERT INTO account_mailbox_pending(user_id,device_key,public_key) VALUES(?1,?2,?3)
            ON CONFLICT(user_id,device_key) DO UPDATE SET public_key=excluded.public_key";
        self.write_all(vec![(sql, vec![blob(user), blob(device_key), blob(key)])]).await.map(drop)
    }

    /// An admit token's hash, open until `expires`; the expired of the account go with it.
    pub async fn add_admit(&self, user: &UserId, hash: &[u8; 32], now: u64) -> rusqlite::Result<()> {
        self.write_all(vec![
            ("DELETE FROM account_admit WHERE user_id=?1 AND expires<=?2", vec![blob(user), int(now)]),
            (
                "INSERT OR REPLACE INTO account_admit(hash,user_id,expires) VALUES(?1,?2,?3)",
                vec![blob(hash), blob(user), int(now + wire::ADMIT_MS)],
            ),
        ])
        .await
        .map(drop)
    }

    /// Whether an admit token of `user` is open, by its hash. It is consumed with the device it lets in, in the
    /// registration's own write (`register_within`): a registration refused (`409 device_limit`) keeps it.
    pub fn admit_open(&self, user: &UserId, hash: &[u8; 32], now: u64) -> rusqlite::Result<bool> {
        self.conn().prepare_cached(ADMIT_OPEN)?.query_row(params![hash, user, now], |r| r.get(0))
    }

    /// Sets a device's hub password (its hash).
    pub async fn set_password(&self, device: &DeviceId, hash: &[u8; 32]) -> rusqlite::Result<()> {
        let sql = "INSERT INTO account_password(device_id,hash) SELECT ?1,?2 WHERE EXISTS(SELECT 1 FROM account_device WHERE id=?1)
            ON CONFLICT(device_id) DO UPDATE SET hash=excluded.hash";
        self.write_all(vec![(sql, vec![blob(device), blob(hash)])]).await.map(drop)
    }

    /// A device's hub password hash, if it has one.
    pub fn password(&self, device: &DeviceId) -> rusqlite::Result<Option<[u8; 32]>> {
        row(&self.conn(), "SELECT hash FROM account_password WHERE device_id = ?1", [device], |r| {
            super::array(r.get(0)?)
        })
    }

    /// The account's username as its owner writes it.
    pub fn username(&self, user: &UserId) -> rusqlite::Result<Option<String>> {
        super::username_of(&self.conn(), user)
    }

    /// The device keys of an account and their numbers, as the roster must list them.
    pub fn device_slots(&self, user: &UserId) -> rusqlite::Result<Vec<([u8; 32], u8)>> {
        self.conn()
            .prepare_cached("SELECT device_key, number FROM account_device WHERE user_id = ?1 ORDER BY device_key")?
            .query_map([user], |r| Ok((super::array(r.get(0)?)?, r.get(1)?)))?
            .collect()
    }

    /// The device key of the account's device `number`.
    pub fn device_key_of(&self, user: &UserId, number: u8) -> rusqlite::Result<Option<[u8; 32]>> {
        row(
            &self.conn(),
            "SELECT device_key FROM account_device WHERE user_id = ?1 AND number = ?2",
            params![user, number],
            |r| super::array(r.get(0)?),
        )
    }

    /// The device key of a device.
    pub fn own_device_key(&self, device: &DeviceId) -> rusqlite::Result<Option<[u8; 32]>> {
        row(&self.conn(), "SELECT device_key FROM account_device WHERE id = ?1", [device], |r| super::array(r.get(0)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewDevice, Write};
    use crate::murmur::Store;
    use oyip::net::api;

    const NOW: u64 = 1_800_000_000_000;

    fn run<F: std::future::Future + Send>(db: &Db, f: F) -> F::Output
    where
        F::Output: Send,
    {
        match &db.murm {
            Some(store) => store.wait(f),
            None => futures_executor::block_on(f),
        }
    }

    fn mesh(dir: &std::path::Path) -> Db {
        let mut cfg: toml::Table = toml::from_str(include_str!("../../tests/fixtures/node.toml")).unwrap();
        let node = cfg["node"].as_table_mut().unwrap();
        node.insert("id".into(), "hub-0".into());
        node.insert("listen".into(), "127.0.0.1:0".into());
        node.insert("data_dir".into(), dir.join("data").to_str().unwrap().into());
        let config = murmur::Config::from_parts(crate::murmur::TABLES, &toml::to_string(&cfg).unwrap()).unwrap();
        let store = Store::start(config, None, true).unwrap();
        crate::db::initialize(&store).unwrap();
        let conn = store.read().unwrap();
        Db { murm: Some(store), conn: std::sync::Mutex::new(conn), add_devices: false, linking: Default::default() }
    }

    /// An account `n` with one device `n`.
    fn account(db: &Db, n: u8) -> UserId {
        let device = NewDevice {
            device_id: [n; 16],
            device_key: [n; 32],
            auth_key: [n; 32],
            registration_id: 1,
            push_platform: 0,
            push_token: vec![],
            app: None,
            version: None,
        };
        let signed = |id| api::SignedPrekey { id, key: vec![1; 32].into(), signature: vec![2; 64].into() };
        let keys =
            api::Prekeys { signed: Some(signed(1)), last_resort: Some(signed(2)), one_time: vec![], kyber: vec![] };
        let (name, fresh, key) = (format!("name{n}"), [n; 16], [n; 32]);
        let written = db.register_within(
            "yo",
            name.as_bytes(),
            &name,
            &fresh,
            &key,
            &device,
            &keys,
            10,
            None,
            NOW,
            None,
            None,
            None,
            None,
        );
        match run(db, written).unwrap() {
            Write::Done((user, _, _)) => user,
            Write::Refused(conflict) => panic!("{conflict:?}"),
        }
    }

    fn door(id: u8) -> Mailbox {
        Mailbox {
            kind: wire::DOOR_KEYCHAIN,
            id: vec![id; 16].into(),
            public_key: vec![3; 4].into(),
            sealed_key: vec![4; 4].into(),
            verifier: vec![5; 32].into(),
        }
    }

    fn put(db: &Db, user: UserId, replaces: u64, mailboxes: &[Mailbox]) -> Put {
        put_new(db, user, replaces, mailboxes, None, &[], NOW)
    }

    fn put_without(db: &Db, user: UserId, replaces: u64, mailboxes: &[Mailbox], left: &[[u8; 32]], now: u64) -> Put {
        put_new(db, user, replaces, mailboxes, None, left, now)
    }

    fn put_removing(db: &Db, user: UserId, replaces: u64, remove: (u8, [u8; 32])) -> Put {
        put_new(db, user, replaces, &[], Some(remove), &[], NOW)
    }

    fn put_new(
        db: &Db,
        user: UserId,
        replaces: u64,
        mailboxes: &[Mailbox],
        remove: Option<(u8, [u8; 32])>,
        left: &[[u8; 32]],
        now: u64,
    ) -> Put {
        let vault = wire::Vault { serial: replaces + 1, data: vec![replaces as u8; 8].into() };
        let roster = wire::SignedRoster { roster: vec![replaces as u8 + 1].into(), signature: vec![2].into() };
        let bound =
            wire::BoundIdentity { binding: vec![].into(), by_account_key: vec![].into(), by_identity: vec![].into() };
        let new = NewVault {
            user,
            app: "yo",
            replaces,
            vault: &vault,
            roster: &roster,
            identity: (replaces == 0).then_some((&bound, &[7u8; 4][..])),
            mailboxes,
            now,
            remove,
            left: left.to_vec(),
        };
        run(db, db.put_vault(&new)).unwrap()
    }

    fn fresh(db: &Db) {
        if let Some(store) = &db.murm {
            store.wait(store.fresh()).unwrap();
        }
    }

    /// The last roster with a device in it stays when a later one leaves it out, from the first time that happens; a
    /// write that is stale leaves none, 16 stay an account, for 30 days.
    fn the_last_roster_with_a_device_stays(db: &Db) {
        let now = crate::now_ms();
        let user = account(db, 7);
        let told = |key: u8, at_ms: u64| {
            fresh(db);
            let gone = [oyip::net::api::RemovedDevice { key: [key; 32], at_ms }];
            let proof = db.late_proof(&user, &gone).unwrap().unwrap();
            (proof.rosters[0].roster.roster.as_slice().to_vec(), proof.rosters[0].until_ms)
        };
        assert_eq!(put_without(db, user, 0, &[], &[], now), Put::Done);
        assert_eq!(told(1, now + 9), (vec![1], now + 9), "none kept: the present one");
        assert_eq!(put_without(db, user, 1, &[], &[[1; 32]], now + 1), Put::Done);
        assert_eq!(put_without(db, user, 1, &[], &[[2; 32]], now + 1), Put::Stale);
        assert_eq!(told(1, now + 9), (vec![1], now + 1), "left out before it went");
        assert_eq!(told(1, now), (vec![1], now), "gone before it was left out");
        assert_eq!(told(2, now + 9), (vec![2], now + 9), "a stale write keeps none");
        assert_eq!(put_without(db, user, 2, &[], &[[1; 32]], now + 5), Put::Done);
        assert_eq!(told(1, now + 9), (vec![1], now + 1), "the first time counts");
        let many: Vec<[u8; 32]> = (10..26).map(|n| [n; 32]).collect();
        assert_eq!(put_without(db, user, 3, &[], &many, now + 6), Put::Done);
        assert_eq!(told(1, now + 9), (vec![4], now + 9), "past 16 the oldest go");
        assert_eq!(told(25, now + 9), (vec![3], now + 6));
        assert_eq!(put_without(db, user, 4, &[], &[], now + 7 + super::super::LATE_MS), Put::Done);
        assert_eq!(told(25, now + 9), (vec![5], now + 9), "30 days");
    }

    #[test]
    fn the_last_roster_with_a_device_stays_standalone() {
        the_last_roster_with_a_device_stays(&Db::open(":memory:").unwrap());
    }

    #[test]
    fn the_last_roster_with_a_device_stays_through_the_leader() {
        let dir = tempfile::tempdir().unwrap();
        the_last_roster_with_a_device_stays(&mesh(dir.path()));
    }

    /// One vault per account: a write at a serial not stored is stale and writes nothing; a door id belongs to one
    /// account; the vault goes with the account. Alike on a standalone hub and through a mesh's leader.
    fn one_vault_per_account(db: &Db) {
        let (alice, bob) = (account(db, 1), account(db, 2));
        assert_eq!(put(db, alice, 0, &[door(1)]), Put::Done);
        assert_eq!(put(db, alice, 0, &[door(9)]), Put::Stale, "a second first write");
        assert_eq!(put(db, alice, 5, &[door(9)]), Put::Stale, "a serial not stored");
        fresh(db);
        let state = db.vault_state(&alice).unwrap().unwrap();
        assert_eq!((state.vault.serial, state.mailboxes.len()), (1, 1));
        assert_eq!(db.door("yo", &[1; 16]).unwrap().map(|(user, _)| user), Some(alice));
        assert_eq!(db.door("yo", &[9; 16]).unwrap(), None, "nothing of a stale write");
        assert_eq!(put(db, bob, 0, &[door(1)]), Put::DoorTaken, "another account's door id");
        assert_eq!(put(db, alice, 1, &[door(2)]), Put::Done, "the set replaced");
        fresh(db);
        assert_eq!(db.door("yo", &[1; 16]).unwrap(), None);
        assert_eq!(db.identity_key(&alice).unwrap(), Some(vec![7; 4]), "the first write's identity stays");
        run(db, db.set_password(&[1; 16], &[6; 32])).unwrap();
        run(db, db.add_admit(&alice, &[8; 32], NOW)).unwrap();
        fresh(db);
        assert!(!db.admit_open(&bob, &[8; 32], NOW).unwrap(), "another account's token");
        assert!(db.admit_open(&alice, &[8; 32], NOW).unwrap());
        assert!(!db.admit_open(&alice, &[8; 32], NOW + wire::ADMIT_MS).unwrap(), "expired");
        assert_eq!(db.password(&[1; 16]).unwrap(), Some([6; 32]));
        assert!(run(db, db.admin_delete_user(&alice, NOW)).unwrap().is_some());
        fresh(db);
        assert!(db.vault_state(&alice).unwrap().is_none(), "gone with the account");
        assert_eq!(db.door("yo", &[2; 16]).unwrap(), None);
        assert_eq!(db.password(&[1; 16]).unwrap(), None);
    }

    #[test]
    fn one_vault_per_account_standalone() {
        one_vault_per_account(&Db::open(":memory:").unwrap());
    }

    #[test]
    fn one_vault_per_account_through_the_leader() {
        let dir = tempfile::tempdir().unwrap();
        one_vault_per_account(&mesh(dir.path()));
    }

    /// The record of a device that holds the vault is not replaced from a build before it; one without the vault, and the
    /// same device on a build of the vault's, replace it.
    fn a_build_before_the_vault_replaces_no_storage(db: &Db) {
        let (alice, bob) = (account(db, 1), account(db, 2));
        let write = |n: u8, replaces: u64, data: &[u8], before: bool| match run(
            db,
            db.put_storage(&[n; 16], replaces, data, before, NOW),
        )
        .unwrap()
        {
            Write::Done(stored) => stored,
            Write::Refused(conflict) => panic!("{conflict:?}"),
        };
        let mailbox = |n: u8| Mailbox { kind: wire::MAILBOX_DEVICE, id: vec![n; 32].into(), ..door(n) };
        assert_eq!(write(1, 0, b"one", true), Ok(()), "no vault yet");
        assert_eq!(put(db, alice, 0, &[mailbox(1), door(3)]), Put::Done);
        assert_eq!(write(1, 1, b"two", true), Err(None), "holds the vault");
        assert_eq!(write(1, 0, b"two", true), Err(None));
        assert_eq!(write(1, 1, b"two", false), Ok(()), "on a build of the vault's");
        assert_eq!(write(1, 1, b"three", false), Err(Some((2, b"two".to_vec()))), "came second");
        assert_eq!(put(db, bob, 0, &[mailbox(9)]), Put::Done);
        assert_eq!(write(2, 0, b"bob", true), Ok(()), "another device holds the vault, this one does not");
        assert_eq!(write(2, 0, b"eve", true), Err(Some((1, b"bob".to_vec()))), "came second");
        fresh(db);
        assert_eq!(db.storage(&alice).unwrap(), Some((2, b"two".to_vec())));
        assert_eq!(db.storage(&bob).unwrap(), Some((1, b"bob".to_vec())));
    }

    #[test]
    fn a_build_before_the_vault_replaces_no_storage_standalone() {
        a_build_before_the_vault_replaces_no_storage(&Db::open(":memory:").unwrap());
    }

    #[test]
    fn a_build_before_the_vault_replaces_no_storage_through_the_leader() {
        let dir = tempfile::tempdir().unwrap();
        a_build_before_the_vault_replaces_no_storage(&mesh(dir.path()));
    }

    /// A vault written without a device notes that one as removed, by its key.
    fn only_the_device_meant_is_noted_as_removed(db: &Db) {
        let user = account(db, 1);
        let device = NewDevice {
            device_id: [2; 16],
            device_key: [2; 32],
            auth_key: [2; 32],
            registration_id: 1,
            push_platform: 0,
            push_token: vec![],
            app: None,
            version: None,
        };
        let keys = api::Prekeys { signed: None, last_resort: None, one_time: vec![], kyber: vec![] };
        let written = db.register("yo", b"name1", "name1", &[2; 16], &[1; 32], &device, &keys, 100, None, NOW);
        assert!(matches!(run(db, written).unwrap(), Write::Done((_, _, 2))));
        fresh(db);
        let noted = || -> Vec<Vec<u8>> {
            fresh(db);
            let conn = db.conn();
            let mut stmt = conn.prepare("SELECT device_key FROM account_device_removed").unwrap();
            let keys = stmt.query_map([], |r| r.get(0)).unwrap();
            keys.collect::<rusqlite::Result<_>>().unwrap()
        };
        assert_eq!(put(db, user, 0, &[]), Put::Done);
        assert_eq!(put_removing(db, user, 1, (2, [9; 32])), Put::Done, "the one before it was meant");
        assert_eq!(noted(), Vec::<Vec<u8>>::new());
        assert_eq!(put_removing(db, user, 2, (2, [2; 32])), Put::Done);
        assert_eq!(noted(), [vec![2; 32]]);
    }

    #[test]
    fn only_the_device_meant_is_noted_as_removed_standalone() {
        let mut db = Db::open(":memory:").unwrap();
        db.add_devices = true;
        only_the_device_meant_is_noted_as_removed(&db);
    }

    #[test]
    fn only_the_device_meant_is_noted_as_removed_through_the_leader() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = mesh(dir.path());
        db.add_devices = true;
        only_the_device_meant_is_noted_as_removed(&db);
    }

    /// A device's number is not given again for 25 h, whichever way it went, but before none is given at all.
    fn a_number_rests_before_it_is_given_again(db: &Db) {
        const MINUTE: u64 = 60_000;
        let user = account(db, 1);
        let register = |n: u8, replace: Option<u8>, now: u64| {
            let device = NewDevice {
                device_id: [n; 16],
                device_key: [n; 32],
                auth_key: [n; 32],
                registration_id: 1,
                push_platform: 0,
                push_token: vec![],
                app: None,
                version: None,
            };
            let keys = api::Prekeys { signed: None, last_resort: None, one_time: vec![], kyber: vec![] };
            let (id, key) = ([n; 16], [1; 32]);
            let written = db.register("yo", b"name1", "name1", &id, &key, &device, &keys, 100, replace, now);
            let written = run(db, written).unwrap();
            fresh(db);
            match written {
                Write::Done((_, _, number)) => number,
                Write::Refused(c) => panic!("{n}: {c:?}"),
            }
        };
        assert_eq!(register(2, None, NOW), 2);
        assert!(matches!(run(db, db.remove_own_device(&[1; 16], 2, None, NOW)), Ok(Write::Done(Some(true)))));
        assert_eq!(register(3, None, NOW + 11 * MINUTE), 3, "2 was removed");
        assert_eq!(register(4, Some(3), NOW + 12 * MINUTE), 4, "3 went for this one");
        assert_eq!(register(5, None, NOW + 24 * 60 * MINUTE), 5);
        assert_eq!(register(6, None, NOW + 25 * 60 * MINUTE + MINUTE), 2, "rested");
        // More devices in a day than there are numbers: the one that rested longest.
        let (mut held, mut now, mut given) = (5, NOW + 100 * 60 * MINUTE, Vec::new());
        for n in 10..150 {
            now += 7 * MINUTE;
            held = register(n, Some(held), now);
            given.push(held);
        }
        assert_eq!(given.iter().max(), Some(&127));
        assert!(given.windows(100).all(|w| w[1..].iter().all(|n| *n != w[0])), "{given:?}");
        assert_eq!(db.devices_of_user(&user).unwrap().len(), 4);
        // And nothing of it is left once the account is gone.
        let numbers =
            || -> i64 { db.conn().query_row("SELECT count(*) FROM account_slot_gone", [], |r| r.get(0)).unwrap() };
        assert!(numbers() > 100);
        assert!(run(db, db.admin_delete_user(&user, now)).unwrap().is_some());
        fresh(db);
        assert_eq!(numbers(), 0);
    }

    /// A node of before (v0.8.0 to v0.9.1) beside this one registers in its own words: at 16 devices it replaces one,
    /// and adds none, though a number up to 16 is free.
    #[test]
    fn a_node_of_before_replaces_at_the_limit_and_never_passes_it() {
        use crate::murmur::statement;
        let dir = tempfile::tempdir().unwrap();
        let mut db = mesh(dir.path());
        db.add_devices = true;
        let user = account(&db, 1);
        let store = db.murm.as_ref().unwrap();
        let before = |id: u8, replace: Option<u8>, now: u64| {
            let retiring = "FROM account_device WHERE user_id=?1 AND number=?2";
            let batch = vec![
                statement(&format!("INSERT INTO account_device_gone SELECT id,?3 {retiring}"), params![user, replace, now])
                    .unwrap(),
                statement(&format!("DELETE {retiring}"), params![user, replace]).unwrap(),
                statement(
                    "INSERT INTO account_device(id,user_id,device_key,auth_key,push_platform,push_token,created_at,last_seen_at,registration_id,home_node,number)
                     SELECT ?1,id,?1||?1,?1||?1,0,x'',?3,?3,1,'hub-0',(
                        WITH RECURSIVE slots(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM slots WHERE n<16)
                        SELECT min(n) FROM slots WHERE n NOT IN (SELECT number FROM account_device WHERE user_id=a.id)
                        AND n NOT IN (SELECT number FROM account_slot_gone WHERE user_id=a.id AND at>?4)
                     ) FROM account a WHERE id=?2 RETURNING number",
                    params![[id; 16], user, now, now - 600_000],
                )
                .unwrap(),
            ];
            let written = store.wait(store.batch(batch)).map(|r| r[2].rows.len()).map_err(|e| e.to_string());
            fresh(&db);
            written
        };
        for id in 2..=16 {
            assert_eq!(before(id, None, NOW), Ok(1), "{id}");
        }
        assert_eq!(before(40, Some(5), NOW + 1), Ok(1), "one in place of another");
        // 1 is free for it and rests here: this node's own gets 17.
        let gone = run(&db, db.remove_own_device(&[2; 16], 1, None, NOW));
        assert!(matches!(gone, Ok(Write::Done(Some(true)))));
        let device = NewDevice {
            device_id: [50; 16],
            device_key: [50; 32],
            auth_key: [50; 32],
            registration_id: 1,
            push_platform: 0,
            push_token: vec![],
            app: None,
            version: None,
        };
        let keys = api::Prekeys { signed: None, last_resort: None, one_time: vec![], kyber: vec![] };
        let now = NOW + 3_600_000;
        let ours = db.register("yo", b"name1", "name1", &[50; 16], &[1; 32], &device, &keys, 100, None, now);
        assert!(matches!(run(&db, ours).unwrap(), Write::Done((_, _, 17))));
        let refused = before(60, None, now + 1).unwrap_err();
        assert!(refused.contains("account_device.number"), "as it knows the limit: {refused}");
        assert_eq!(db.devices_of_user(&user).unwrap().len(), 16);
    }

    #[test]
    fn a_number_rests_standalone() {
        let mut db = Db::open(":memory:").unwrap();
        db.add_devices = true;
        a_number_rests_before_it_is_given_again(&db);
    }

    #[test]
    fn a_number_rests_through_the_leader() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = mesh(dir.path());
        db.add_devices = true;
        a_number_rests_before_it_is_given_again(&db);
    }

    /// An admit token is consumed with the device it lets in, in the registration's write: one refused for the
    /// device limit keeps it, the one naming the device to go takes it, and then it lets nobody in.
    fn an_admit_token_goes_with_its_device(db: &Db) {
        let user = account(db, 1);
        let register = |n: u8, replace: Option<u8>, admit: Option<&[u8; 32]>| {
            let device = NewDevice {
                device_id: [n; 16],
                device_key: [n; 32],
                auth_key: [n; 32],
                registration_id: 1,
                push_platform: 0,
                push_token: vec![],
                app: None,
                version: None,
            };
            let keys = api::Prekeys { signed: None, last_resort: None, one_time: vec![], kyber: vec![] };
            let (fresh, password) = ([n + 100; 16], [n; 32]);
            let written = db.register_within(
                "yo",
                b"name1",
                "name1",
                &fresh,
                &[1; 32],
                &device,
                &keys,
                10,
                replace,
                NOW,
                None,
                None,
                admit,
                Some(&password),
            );
            run(db, written).unwrap()
        };
        for n in 2..=oyip::net::limits::MAX_DEVICES as u8 {
            match register(n, None, None) {
                Write::Done(_) => {}
                Write::Refused(c) => panic!("{n}: {c:?}"),
            }
        }
        run(db, db.add_admit(&user, &[8; 32], NOW)).unwrap();
        assert!(matches!(register(20, None, Some(&[8; 32])), Write::Refused(crate::db::Conflict::DeviceLimit)));
        fresh(db);
        assert!(db.admit_open(&user, &[8; 32], NOW).unwrap(), "kept for the try that names one to go");
        assert!(matches!(register(20, Some(2), Some(&[8; 32])), Write::Done(_)));
        fresh(db);
        assert!(!db.admit_open(&user, &[8; 32], NOW).unwrap(), "spent with its device");
        assert_eq!(db.password(&[20; 16]).unwrap(), Some([20; 32]), "its hub password written with it");
        assert_eq!(db.password(&[2; 16]).unwrap(), None, "the device that went, and its password");
        assert!(matches!(register(21, Some(3), Some(&[8; 32])), Write::Refused(crate::db::Conflict::AdmitGone)));
        // Another account's token, and one expired: refused in the write itself, which leaves everything as it was.
        let bob = account(db, 30);
        run(db, db.add_admit(&bob, &[7; 32], NOW)).unwrap();
        run(db, db.add_admit(&user, &[6; 32], NOW - wire::ADMIT_MS)).unwrap();
        for hash in [[7; 32], [6; 32]] {
            assert!(matches!(register(21, Some(3), Some(&hash)), Write::Refused(crate::db::Conflict::AdmitGone)));
        }
        fresh(db);
        assert!(!db.is_gone(&[3; 16]).unwrap(), "the device named to go is still there");
        assert!(db.own_device_key(&[21; 16]).unwrap().is_none(), "and none came in its place");
        assert!(db.admit_open(&bob, &[7; 32], NOW).unwrap(), "another account's token stays its own");
        assert!(
            matches!(register(22, Some(3), Some(&[9; 32])), Write::Refused(crate::db::Conflict::AdmitGone)),
            "never issued"
        );
    }

    #[test]
    fn an_admit_token_goes_with_its_device_standalone() {
        let mut db = Db::open(":memory:").unwrap();
        db.add_devices = true;
        an_admit_token_goes_with_its_device(&db);
    }

    #[test]
    fn an_admit_token_goes_with_its_device_through_the_leader() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = mesh(dir.path());
        db.add_devices = true;
        an_admit_token_goes_with_its_device(&db);
    }
}
