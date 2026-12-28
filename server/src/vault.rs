//! The account's vault, doors and roster (spec 2.6), for an app with `vault` on; `404` everywhere else, as on a hub
//! from before. The hub stores ciphertext, public keys and hashes, and checks what it can: the bound identity's two
//! signatures (first write only, never replaced), every roster's signature by that identity, that each device the
//! roster lists is the account's (with its number), exactly the mailboxes written, and a write's serial.

use crate::db::vault::{NewVault, Put};
use crate::error::{refuse, Refusal, Res};
use crate::request::{bad, header, path_id, Auth, Hubs, Peer};
use crate::{now_ms, Hub};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use oyip::net::vault::{self as wire, VaultWrite};
use oyip::seal::vault as seal;
use oyip::{decode, encode, sha256, unb64, UserId};
use subtle::ConstantTimeEq;

/// The vault shown to this request (spec 2.6): on for the app, and the request's build (`Yo-App`) not before the
/// app's `vault_min_build` for its platform. A request that names no build sees it only where no first build is set.
pub(crate) fn seen(app: &crate::apps::App, headers: &HeaderMap) -> bool {
    let config = &app.config;
    if !config.vault {
        return false;
    }
    // Once the old path is off every build let in is the vault's (`check_vault`), and one that names none too.
    if config.vault_min_app.is_empty() || config.vault_enforce {
        return true;
    }
    match crate::request::named_app(headers).and_then(|(_, named, _)| crate::config::app(named)) {
        Some((platform, build)) => config.vault_min_app.iter().all(|(p, first)| *p != platform || build >= *first),
        None => false,
    }
}

/// Whether the request names a build from before the vault's first one (`vault_min_build`) while the old path is still
/// the account's (the dry run). Only one it names: no `Yo-App`, or a platform not listed, is none.
pub(crate) fn before(app: &crate::apps::App, headers: &HeaderMap) -> bool {
    is_before(&app.config, crate::request::named_app(headers).map(|(_, named, _)| named))
}

fn is_before(config: &crate::config::AppConfig, named: Option<&str>) -> bool {
    let named = named.and_then(crate::config::app).filter(|_| config.vault && !config.vault_enforce);
    named
        .is_some_and(|(platform, build)| config.vault_min_app.iter().any(|(p, first)| *p == platform && build < *first))
}

/// The vault shown to this request (`seen`), else `404` (spec 2.6: nothing of it shows where it is off).
fn on(app: &crate::apps::App, headers: &HeaderMap) -> Res<()> {
    match seen(app, headers) {
        true => Ok(()),
        false => Err(refuse(StatusCode::NOT_FOUND)),
    }
}

/// Base64url of exactly `N` bytes in a header.
fn header_bytes<const N: usize>(headers: &HeaderMap, name: &str) -> Option<[u8; N]> {
    header(headers, name).and_then(|text| unb64(text).ok()).and_then(|bytes| bytes.try_into().ok())
}

/// `GET /v1/vault`: the account's vault as the hub holds it; `204` none yet (a migration offered). `404` where the
/// vault is not shown to this build (counted, `vault-not-offered`), or, while new migrations are paused
/// (`vault_offer` off), for an account without one. `Yo-Vault-Enforce: 1` once the old path is off.
pub(crate) async fn get_vault(
    State(hub): Hubs,
    headers: HeaderMap,
    Auth(device, _): Auth,
) -> Res<axum::response::Response> {
    use axum::response::IntoResponse;
    if device.app.config.vault && !seen(&device.app, &headers) {
        hub.count(crate::Event::VaultNotOffered, 1);
    }
    on(&device.app, &headers)?;
    // A copy behind the others would hand out an older vault, or none for one just written.
    hub.db.fresh().await?;
    let mut response = match hub.db.vault_state(&device.user_id)? {
        Some(state) => encode(&state).into_response(),
        None if device.app.config.vault_offer => StatusCode::NO_CONTENT.into_response(),
        None => return Err(refuse(StatusCode::NOT_FOUND)),
    };
    if device.app.config.vault_enforce {
        response.headers_mut().insert(wire::HEADER_ENFORCE, axum::http::HeaderValue::from_static("1"));
    }
    Ok(response)
}

/// `PUT /v1/vault`: the vault anew (`VaultWrite`). A first one only while migrations are offered. `?key=` the device
/// `remove` means: `404` if that number is another's by now.
pub(crate) async fn put_vault(
    State(hub): Hubs,
    headers: HeaderMap,
    uri: Uri,
    Auth(device, body): Auth,
) -> Res<StatusCode> {
    on(&device.app, &headers)?;
    let meant = crate::account::meant_key(&uri)?;
    let write: VaultWrite = decode(&body)?;
    if write.replaces == 0 && !device.app.config.vault_offer {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    let user = device.user_id;
    hub.db.fresh().await?;
    let identity_key = checked_identity(&hub, &user, device.app.name(), &write)?;
    let roster = seal::verify_roster(&identity_key, &write.roster).map_err(|_| bad())?;
    // A first write begins at the serial it names (a vault made again after a reset begins above the one before, so
    // contacts that saw that one take it, spec 2.6); every later one at the next.
    let serial = match write.replaces {
        0 => write.vault.serial,
        replaces => replaces.checked_add(1).ok_or_else(bad)?,
    };
    let data = write.vault.data.as_slice();
    if serial == 0
        || roster.user_id != user
        || roster.serial != serial
        || write.vault.serial != serial
        || data.is_empty()
        || data.len() > wire::MAX_VAULT_DATA
        || roster.doors.len() > wire::MAX_DOORS
        || write.mailboxes.len() > oyip::net::limits::MAX_DEVICES + wire::MAX_DOORS
        || !write
            .mailboxes
            .iter()
            .all(|m| seal::mailbox_well_formed(m) && seal::mailbox_key_usable(m.public_key.as_slice()))
        || !seal::mailboxes_match(&roster, &write.mailboxes)
        || roster.vault_hash != oyip::sha256(data)
    {
        return Err(bad());
    }
    // The chain of rosters (issue #20; what a transparency log takes, #9): a first one (or one made again) follows
    // none; every later one the roster it replaces. One that names another is refused; a vault moved on meanwhile is
    // the `409` below.
    let mut left = Vec::new();
    match write.replaces {
        0 if roster.previous != [0; 32] => return Err(bad()),
        0 => {}
        replaces => {
            if let Some(current) = hub.db.vault_state(&user)? {
                if current.vault.serial == replaces && roster.previous != oyip::sha256(current.roster.roster.as_slice())
                {
                    return Err(bad());
                }
                // Whom this one leaves out: the roster before says they were the account's (`LOOKUP_LATE`).
                if let Ok(before) = seal::verify_roster(&identity_key, &current.roster) {
                    let listed = |key: &[u8; 32]| roster.devices.iter().any(|d| d.device_key == *key);
                    left = before.devices.iter().map(|d| d.device_key).filter(|key| !listed(key)).collect();
                }
            }
        }
    }
    // Each device the roster names is the account's, with its number, and not the one this write takes out. The hub
    // may have more: a device registered and not let in yet (its offer to come), or one a removal left half done.
    let own = hub.db.own_device_key(&device.device_id)?.ok_or_else(|| refuse(StatusCode::GONE))?;
    let mut devices = hub.db.device_slots(&user)?;
    let mut going = None;
    if let Some(number) = write.remove {
        let gone = hub.db.device_key_of(&user, number)?.filter(|key| meant.is_none_or(|meant| meant == *key));
        let gone = gone.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
        if gone == own {
            return Err(bad());
        }
        devices.retain(|(key, _)| *key != gone);
        going = Some((number, gone));
    }
    if !roster.devices.iter().all(|d| devices.contains(&(d.device_key, d.slot))) {
        return Err(Refusal(StatusCode::CONFLICT, b"devices".to_vec()));
    }
    let bound = write.identity.as_ref().map(|bound| (bound, identity_key.as_slice()));
    let new = NewVault {
        user,
        app: device.app.name(),
        replaces: write.replaces,
        vault: &write.vault,
        roster: &write.roster,
        identity: bound,
        mailboxes: &write.mailboxes,
        now: now_ms(),
        remove: going,
        left,
    };
    match hub.db.put_vault(&new).await? {
        Put::Done => {}
        Put::DoorTaken => return Err(refuse(StatusCode::CONFLICT)),
        Put::Stale => {
            hub.db.fresh().await?;
            let current = hub.db.vault_state(&user)?.ok_or_else(|| refuse(StatusCode::CONFLICT))?;
            return Err(Refusal(StatusCode::CONFLICT, encode(&current)));
        }
    }
    // The vault key is new and the device no longer in the roster: now it goes at the hub too, that one and none
    // given its number since.
    if let Some((number, key)) = going {
        hub.db.remove_own_device(&device.device_id, number, Some(&key), now_ms()).await?.done()?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The identity key a write is checked against: the stored one; for the first write, the bound identity it brings,
/// both signatures checked, for this user, its libsignal account key and its app (the network's name is the clients'
/// to check: a hub has none of its own).
fn checked_identity(hub: &Hub, user: &UserId, app: &str, write: &VaultWrite) -> Res<Vec<u8>> {
    let stored = hub.db.identity_key(user)?;
    match (&write.identity, stored, write.replaces) {
        (None, Some(key), 1..) => Ok(key),
        (Some(bound), None, 0) => {
            let binding = seal::verify_binding(bound).map_err(|_| bad())?;
            let account_key = hub.db.account_key(user)?.ok_or_else(|| refuse(StatusCode::GONE))?;
            if binding.user_id != *user
                || binding.account_key != account_key
                || binding.app.as_slice() != app.as_bytes()
            {
                return Err(bad());
            }
            Ok(binding.identity_key.as_slice().to_vec())
        }
        // A first write where there is a vault (another device's came first), or a later one without it: the
        // serial tells which; `409` with the state where there is one.
        (_, Some(_), 0) | (_, None, 1..) => Err(stale(hub, user)),
        _ => Err(bad()),
    }
}

/// `409` with the vault as it is now, or bare where there is none.
fn stale(hub: &Hub, user: &UserId) -> Refusal {
    match hub.db.vault_state(user) {
        Ok(Some(state)) => Refusal(StatusCode::CONFLICT, encode(&state)),
        _ => refuse(StatusCode::CONFLICT),
    }
}

/// `DELETE /v1/backup` (spec 2.6): the backup v3 record of an account with a vault, whose doors replace it; `404`
/// unless the app has the vault on, `409` an account without one, or while the old path is the account's
/// (`vault_enforce` off: the dry run deletes nothing).
pub(crate) async fn delete_backup(State(hub): Hubs, headers: HeaderMap, Auth(device, _): Auth) -> Res<StatusCode> {
    on(&device.app, &headers)?;
    if !device.app.config.vault_enforce {
        return Err(refuse(StatusCode::CONFLICT));
    }
    hub.db.fresh().await?;
    if !hub.db.has_vault(&device.user_id)? {
        return Err(refuse(StatusCode::CONFLICT));
    }
    hub.db.delete_backup(&device.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/vault/report`: how the signing device's migration went (`REPORT_*`, a failure's reason after it):
/// counted (`vault-migrated`, `vault-failed`), a failure's reason into the diagnostics (domain `vault`, as an
/// attestation's). Measured only: nothing depends on it.
pub(crate) async fn post_report(State(hub): Hubs, headers: HeaderMap, Auth(device, body): Auth) -> Res<StatusCode> {
    on(&device.app, &headers)?;
    hub.limit_signed(&device, "vault-report", &device.device_id, 20, crate::request::HOUR)?;
    let (outcome, reason) = body.split_first().ok_or_else(bad)?;
    let reason = std::str::from_utf8(reason).map_err(|_| bad())?;
    let reason_ok = reason.len() <= wire::MAX_REPORT_REASON
        && reason.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    match (*outcome, reason_ok) {
        (wire::REPORT_MIGRATED, true) if reason.is_empty() => hub.count(crate::Event::VaultMigrated, 1),
        (wire::REPORT_FAILED, true) if !reason.is_empty() => {
            hub.count(crate::Event::VaultFailed, 1);
            let place = crate::request::named_app(&headers).map(|(_, named, _)| named.to_owned());
            let payload = serde_json::json!({"severity":"expected","domain":"vault","code":reason,
                "place":place.as_deref().unwrap_or("unknown"),"app":device.app.name()});
            hub.db.diagnostic("error", &payload, None, now_ms())?;
        }
        _ => return Err(bad()),
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/vault/mailbox`: the signing device's mailbox key, for a vault holder to seal the vault key to.
pub(crate) async fn put_mailbox(State(hub): Hubs, headers: HeaderMap, Auth(device, body): Auth) -> Res<StatusCode> {
    on(&device.app, &headers)?;
    let key = hub.db.own_device_key(&device.device_id)?.ok_or_else(|| refuse(StatusCode::GONE))?;
    // Signed by the account key for this device (the holder checks it too: the hub's check only keeps junk out).
    let account_key = hub.db.account_key(&device.user_id)?.ok_or_else(|| refuse(StatusCode::GONE))?;
    seal::verify_offered_mailbox(&account_key, &device.user_id, &key, &body).map_err(|_| bad())?;
    hub.db.put_pending_mailbox(&device.user_id, &key, &body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/vault/admit`: an admit token's hash, open `ADMIT_MS`, for an account with a vault.
pub(crate) async fn post_admit(State(hub): Hubs, headers: HeaderMap, Auth(device, body): Auth) -> Res<StatusCode> {
    on(&device.app, &headers)?;
    let hash: [u8; 32] = body.as_ref().try_into().map_err(|_| bad())?;
    hub.db.fresh().await?;
    if !hub.db.has_vault(&device.user_id)? {
        return Err(refuse(StatusCode::CONFLICT));
    }
    hub.db.add_admit(&device.user_id, &hash, hub.clock_ms()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/vault/password`: the signing device's hub password, kept as its SHA-256.
pub(crate) async fn put_password(State(hub): Hubs, headers: HeaderMap, Auth(device, body): Auth) -> Res<StatusCode> {
    on(&device.app, &headers)?;
    let password: [u8; wire::PASSWORD_LEN] = body.as_ref().try_into().map_err(|_| bad())?;
    hub.db.set_password(&device.device_id, &sha256(&password)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/door/{id}`: the vault behind a door, to whoever shows its token. A failure is `404` whatever failed, and
/// spends the address's expensive limit (a guesser gets 10 tries an hour).
pub(crate) async fn get_door(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Res<Vec<u8>> {
    let app = hub.request_app(&headers)?;
    on(&app, &headers)?;
    let not_found = || match hub.limit_expensive(peer, &headers) {
        Ok(_) => refuse(StatusCode::NOT_FOUND),
        Err(limited) => limited,
    };
    let id: [u8; wire::DOOR_ID_LEN] = path_id(&id).map_err(|_| not_found())?;
    let token: [u8; wire::TOKEN_LEN] = header_bytes(&headers, wire::HEADER_DOOR_TOKEN).ok_or_else(not_found)?;
    hub.db.fresh().await?;
    let (user, verifier) = hub.db.door(app.name(), &id)?.ok_or_else(not_found)?;
    if !bool::from(sha256(&token).ct_eq(verifier.as_slice())) {
        return Err(not_found());
    }
    let state = hub.db.vault_state(&user)?.ok_or_else(not_found)?;
    let username = hub.db.username(&user)?.unwrap_or_default();
    Ok(encode(&wire::DoorOpen { username: username.into_bytes().into(), state }))
}

/// For `POST /v1/register` to an account with a vault: a door of that account (`Yo-Door: ID.TOKEN`) or an open admit
/// token (`Yo-Admit`); else `403`. An account without a vault, or an app without it or in its dry run, registers as
/// before. The admit token's hash is returned: the registration's write consumes it with the device
/// (`Db::register_within`), so one refused for the device limit keeps it for the try that names the device to go. One
/// sent again after it was written finds the token spent (`403`): the app looks itself up before it sends a
/// registration again (`finish_registration`).
pub(crate) async fn admit_registration(
    hub: &Hub,
    app: &crate::apps::App,
    user: &UserId,
    headers: &HeaderMap,
) -> Res<Option<[u8; 32]>> {
    // In the dry run (`vault_enforce` off) the old path is the account's: its key alone still registers a device.
    if !app.config.vault || !app.config.vault_enforce || !hub.db.has_vault(user)? {
        return Ok(None);
    }
    let forbidden = || refuse(StatusCode::FORBIDDEN);
    if let Some((id, token)) = header(headers, wire::HEADER_DOOR).and_then(|v| v.split_once('.')) {
        let id = unb64(id).map_err(|_| forbidden())?;
        let token = unb64(token).map_err(|_| forbidden())?;
        let (owner, verifier) = hub.db.door(app.name(), &id)?.ok_or_else(forbidden)?;
        return match owner == *user && bool::from(sha256(&token).ct_eq(verifier.as_slice())) {
            true => Ok(None),
            false => Err(forbidden()),
        };
    }
    let token: [u8; wire::TOKEN_LEN] = header_bytes(headers, wire::HEADER_ADMIT).ok_or_else(forbidden)?;
    let hash = sha256(&token);
    match hub.db.admit_open(user, &hash, hub.clock_ms())? {
        true => Ok(Some(hash)),
        false => Err(forbidden()),
    }
}

/// For a registration to an app with the vault: the new device's hub password hash, if it sent one (`Yo-Password`),
/// written with the device in the registration's own write (`Db::register_within`).
pub(crate) fn registered_password(app: &crate::apps::App, headers: &HeaderMap) -> Option<[u8; 32]> {
    let password =
        header_bytes::<{ wire::PASSWORD_LEN }>(headers, wire::HEADER_PASSWORD).filter(|_| app.config.vault)?;
    Some(sha256(&password))
}

impl Hub {
    /// Deletes every vault of a test network's app (`oy vault reset`, spec 2.6): only where its `[apps.NAME]
    /// vault_reset` says so, never for an app of real people. Each device makes its vault again (the client's
    /// `remake_vault`). Answers how many went.
    pub async fn reset_vaults(&self, app: &str) -> std::io::Result<String> {
        use std::io::{Error, ErrorKind};
        let Some(found) = self.apps().get(app).cloned() else {
            return Err(Error::new(ErrorKind::InvalidInput, format!("no app {app} on this hub")));
        };
        if !found.config.vault_reset {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("[apps.{app}] vault_reset is off: vaults are reset only for a test network's app"),
            ));
        }
        let gone = self.db.reset_vaults(app).await.map_err(Error::other)?;
        Ok(format!("{gone} vaults of {app} deleted: each device makes its vault again with its next start"))
    }
}

#[cfg(test)]
mod tests {
    use super::is_before;
    use crate::config::AppConfig;

    /// Held back is only who names a build before the vault's first one, and only in the dry run.
    #[test]
    fn before_the_vault_is_only_a_build_that_says_so() {
        let mut config = AppConfig::for_tests("yo");
        config.vault = true;
        config.vault_min_app = vec![("ios".into(), 100), ("cli".into(), 100)];
        for old in ["ios/99", "ios/0", "cli/99"] {
            assert!(is_before(&config, Some(old)), "{old}");
        }
        for other in ["ios/100", "ios/101", "cli/100", "android/1", "watchos/1", "yogpt/0", "ios", ""] {
            assert!(!is_before(&config, Some(other)), "{other}");
        }
        assert!(!is_before(&config, None), "names none");
        config.vault_enforce = true;
        assert!(!is_before(&config, Some("ios/99")), "the old path off");
        (config.vault, config.vault_enforce) = (false, false);
        assert!(!is_before(&config, Some("ios/99")), "no vault");
        (config.vault, config.vault_min_app) = (true, vec![]);
        assert!(!is_before(&config, Some("ios/99")), "no first build");
    }
}
