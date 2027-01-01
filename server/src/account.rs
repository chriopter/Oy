//! An account and what its devices ask for themselves (spec 4.1, 4.2): registration, username, prekeys, lookup,
//! sender certificates, push token, access key, storage (4.3), backup (2.4), deletion.

use crate::db::{self, Key, NewDevice, Short, LIMITED_MIN, SHORT_NAMES_PER_DEVICE};
use crate::error::{failed, refuse, Refusal, Res};
use crate::request::{bad, named_app, path_id, signature_of, Auth, Hubs, Peer, DAY, DAY_MS};
use crate::{now_ms, Hub};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use bytes::Bytes;
use oyip::net::cert::DeviceCertificate;
use oyip::net::handle::{Handle, KIND_USERNAME};
use oyip::net::limits::{self, MAX_DEVICES, MAX_PREKEYS_PER_UPLOAD, PREKEY_TARGET};
use oyip::{decode, encode, net::api, sha256, UserId};

impl Hub {
    /// The fewest characters of a new name in `app` (spec 2.2): its `names.min` while `names.attest` is off; with it
    /// on, `YO_NAME_MIN_ATTESTED` for a client with a valid attestation, `YO_NAME_MIN_UNATTESTED` for everyone else (old
    /// apps, F-Droid, CLI, bots; old apps just see `400` as for any name too short).
    pub(crate) fn name_min(app: &crate::apps::App, attested: bool) -> usize {
        match (app.config.name_attest, attested) {
            (false, _) => app.config.name_min,
            (true, true) => app.config.name_min_attested,
            (true, false) => app.config.name_min_unattested,
        }
    }

    /// Whether the unsigned attestation challenge `challenge` of `app` is open (issued, unused, unexpired) anywhere
    /// in the mesh: this copy first, then after a read barrier (another node may have issued it just now).
    pub(crate) async fn challenge_open(&self, app: &crate::apps::App, challenge: &[u8]) -> Res<bool> {
        if challenge.len() != api::ATTEST_CHALLENGE_LEN {
            return Ok(false);
        }
        if self.db.challenge_open(app.name(), challenge, self.clock_ms())? {
            return Ok(true);
        }
        self.db.fresh().await?;
        Ok(self.db.challenge_open(app.name(), challenge, self.clock_ms())?)
    }

    /// Whether a new name is short (spec 2.2): below `LIMITED_MIN`.
    fn short(name: &[u8]) -> bool {
        oyip::net::handle::username_len(std::str::from_utf8(name).unwrap_or_default()) < LIMITED_MIN
    }

    /// Whether a device is past its short names for today (spec 2.2): `SHORT_NAMES_PER_DEVICE` of them taken by its
    /// App Attest key, its push token or its address, or a registration with its challenge refused for that. It then
    /// gets `LIMITED_MIN` for the rest of the UTC day.
    fn past_short_names(&self, app: &crate::apps::App, said: &[Option<Short<'_>>]) -> Res<bool> {
        let day = self.clock_ms() / DAY_MS;
        for what in said.iter().flatten() {
            if self.db.short_names(app.name(), *what, day)? >= SHORT_NAMES_PER_DEVICE {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The client's address as short names count it: its bucket of the day (`Db::account_ip_bucket`), in an app whose
    /// name minimum attestation decides (`names.attest`); none for the server's own services.
    fn address(
        &self,
        app: &crate::apps::App,
        peer: std::net::SocketAddr,
        headers: &HeaderMap,
    ) -> Option<Short<'static>> {
        let day = self.clock_ms() / DAY_MS;
        let counted = app.config.name_attest && !self.own_service(peer, headers);
        counted.then(|| Short::Address(db::Db::account_ip_bucket(app.name(), day, &self.ip(peer, headers))))
    }

    /// A username at least `least` long; shorter is `400`. Only new names are measured: a name someone has from
    /// before a higher least stays theirs.
    fn long_enough(name: &[u8], least: usize) -> Res<()> {
        let name = std::str::from_utf8(name).map_err(|_| bad())?;
        match oyip::net::handle::username_len(name) >= least {
            true => Ok(()),
            false => Err(bad()),
        }
    }

    /// `app`'s name rules (names.rs), as the table has them now.
    pub(crate) fn name_rules(&self, app: &str) -> rusqlite::Result<std::sync::Arc<crate::names::RuleSet>> {
        self.name_rules.get(app, self.db.name_rules_fingerprint(app)?, || self.db.name_rules(app))
    }

    /// A new name one of `app`'s rules refuses: `409` as for a reserved one, never saying which rule (bots too).
    fn allowed_name(&self, app: &str, name: &str) -> Res<()> {
        match self.name_rules(app)?.check(name) {
            Some(_) => Err(db::Conflict::UsernameTaken.into()),
            None => Ok(()),
        }
    }

    /// A handle's value as the hub keeps it: a username by its skeleton (spec 2.2), so LE0 finds LEO.
    fn stored_handle(&self, handle: &Handle) -> Vec<u8> {
        match handle.kind {
            KIND_USERNAME => std::str::from_utf8(handle.value.as_slice())
                .map(|name| oyip::net::handle::skeleton(name).into_bytes())
                .unwrap_or_default(),
            _ => handle.value.as_slice().to_vec(),
        }
    }

    /// An upload of prekeys (spec 4.1): their number and sizes; what they are, the devices that fetch them check.
    fn check_prekeys(prekeys: &api::Prekeys, first: bool) -> Res<()> {
        use limits::{MAX_PREKEY_LEN, MAX_PREKEY_SIGNATURE_LEN};
        if prekeys.one_time.len() > MAX_PREKEYS_PER_UPLOAD || prekeys.kyber.len() > MAX_PREKEYS_PER_UPLOAD {
            return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE));
        }
        if first && (prekeys.signed.is_none() || prekeys.last_resort.is_none()) {
            return Err(bad());
        }
        let key = |k: &oyip::VLBytes| (1..=MAX_PREKEY_LEN).contains(&k.as_slice().len());
        let signed = |p: &api::SignedPrekey| {
            key(&p.key) && (1..=MAX_PREKEY_SIGNATURE_LEN).contains(&p.signature.as_slice().len())
        };
        let signed_ok = prekeys.signed.iter().chain(&prekeys.last_resort).chain(&prekeys.kyber).all(signed);
        match signed_ok && prekeys.one_time.iter().all(|p| key(&p.key)) {
            true => Ok(()),
            false => Err(bad()),
        }
    }

    /// A registration id in libsignal's range (14 bits, not 0) and a canonical Curve25519 auth key (spec 3.1, 4.2).
    pub(crate) fn device_keys_usable(registration_id: u32, auth_key: &Key) -> bool {
        (1..=0x3fff).contains(&registration_id) && oyip::curve_key_usable(auth_key)
    }
}

/// `POST /v1/register` (spec 4.2): first come, first served, limited per address; the current account key
/// registers its user again.
pub(crate) async fn post_register(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Res<Vec<u8>> {
    // The app it registers with: the one its `Yo-App` names (`yo` for none).
    let app = hub.limit_expensive(peer, &headers)?;
    let (request, replace) = api::Register::decode_replacing(&body).map_err(|_| bad())?;
    let handle = Handle { kind: KIND_USERNAME, value: request.username.clone() };
    handle.check()?;
    let device = &request.device;
    if device.push.token.as_slice().len() > limits::MAX_PUSH_TOKEN_LEN
        || !Hub::device_keys_usable(device.registration_id, &device.auth_key)
    {
        return Err(bad());
    }
    // The account key's proof of possession over this handle and device.
    let account_key = DeviceCertificate::verify(device.certificate.as_slice(), &device.device_key)?.account_key;
    let signed = api::registration_to_be_signed(&handle, &device.device_id, &device.device_key, &device.auth_key);
    if !oyip::xeddsa_verify(&account_key, &signed, &device.proof) {
        return Err(bad());
    }
    let named = crate::attest::named_challenge(&headers);
    register(&hub, &app, peer, &headers, &request, replace, &account_key, named, now_ms()).await
}

/// `post_register` once the request is checked: its attestation, if any, judged and the account written.
#[allow(clippy::too_many_arguments)]
async fn register(
    hub: &Hub,
    app: &crate::apps::App,
    peer: std::net::SocketAddr,
    headers: &HeaderMap,
    request: &api::Register,
    replace: Option<u8>,
    account_key: &Key,
    mut named: Option<Vec<u8>>,
    now: u64,
) -> Res<Vec<u8>> {
    let device = &request.device;
    // Whether the account key has a user decides whether the name is measured and the address charged: a copy behind
    // the others would take a restore (or this registration sent again after a "later") for a new account. A read
    // barrier first, which also makes the devices of a `409 device_limit` below the current ones, and finds the
    // challenge another node issued.
    hub.db.fresh().await?;
    let existing = hub.db.user_of_account_key(account_key)?;
    let new_account = existing.is_none();
    // An account with a vault (spec 2.6) takes a device only through a door or a signed-in device, never on the
    // account key alone.
    let admit = match existing {
        Some(user) => crate::vault::admit_registration(hub, app, &user, headers).await?,
        None => None,
    };
    if new_account {
        // A push token the operator banned registers no account (spec 2.2).
        let token = device.push.token.as_slice();
        if !token.is_empty() && hub.db.push_banned(token)? {
            return Err(refuse(StatusCode::FORBIDDEN));
        }
        hub.limit_account_creation(app, peer, headers)?;
        hub.allowed_name(app.name(), std::str::from_utf8(request.username.as_slice()).map_err(|_| bad())?)?;
        // An app at its `totals.accounts`: no new account, whoever asks.
        // Asked early, so a full app spends nothing more; held where the account is written (`register_within`).
        if let Some(most) = app.config.total_accounts {
            if hub.db.accounts_of(app.name())? >= most {
                return Err(failed(StatusCode::INSUFFICIENT_STORAGE, "app-full"));
            }
        }
    }
    Hub::check_prekeys(&device.prekeys, true)?;
    loop {
        // The attestation, if any, over the unsigned challenge named in `Yo-Attest-Challenge`: judged while the
        // challenge is open (issued at any node, unused, unexpired), and consumed in the write of the account
        // (`register_within`), so it attests one account at most. A write that fails ("later") consumes nothing:
        // the app sends the registration again with the same challenge. One that was committed after all (an unknown
        // outcome) consumed it with the account, which the registration sent again then finds as its own.
        let open = match (&request.attest, named.take()) {
            (Some(_), Some(c)) if app.config.attest && hub.db.challenge_open(app.name(), &c, hub.clock_ms())? => {
                Some(c)
            }
            _ => None,
        };
        let checked = match &request.attest {
            Some(att) if app.config.attest => {
                let challenge = open.as_deref().and_then(|c| crate::attest::Challenge::try_from(c).ok());
                crate::attest::check(hub, app, att, challenge, hub.clock_ms())?
            }
            _ => None,
        };
        let attested = checked.as_ref().is_some_and(|c| c.result.is_ok());
        let name = request.username.as_slice();
        // A device's short names (spec 2.2): by its push token, and by its App Attest key where one held (Play
        // Integrity names no device). One without either is not counted.
        let key = checked.as_ref().and_then(|c| c.key.filter(|_| c.result.is_ok()));
        let token = Some(device.push.token.as_slice()).filter(|token| !token.is_empty());
        let short = new_account && Hub::short(name);
        let address = hub.address(app, peer, headers);
        if new_account {
            let least = Hub::name_min(app, attested);
            let said = [
                key.as_ref().map(Short::Device),
                token.map(Short::Token),
                address,
                open.as_deref().map(Short::Challenge),
            ];
            let past = short && hub.past_short_names(app, &said)?;
            if let Err(refused) = Hub::long_enough(name, if past { least.max(LIMITED_MIN) } else { least }) {
                // Refused for its short names alone: noted for the operator, and the challenge says so to the name
                // checks that name it.
                if past && Hub::long_enough(name, least).is_ok() {
                    hub.refused_registration(app, "short-names");
                    if let Some(challenge) = open.as_deref() {
                        let day = hub.clock_ms() / DAY_MS;
                        let what = Short::Challenge(challenge);
                        hub.db.count_short_names(app.name(), what, day, SHORT_NAMES_PER_DEVICE).await?;
                    }
                }
                return Err(refused);
            }
        }
        match write_account(hub, app, headers, request, replace, account_key, open.as_deref(), admit.as_ref(), now)
            .await?
        {
            // Another registration consumed the challenge meanwhile (or it expired): this one counts as unattested.
            db::Write::Refused(db::Conflict::ChallengeGone) => continue,
            registered => {
                if let (db::Write::Done(_), true) = (&registered, short) {
                    // Counted once the account is written; a count that fails costs no account.
                    let day = hub.clock_ms() / DAY_MS;
                    for what in
                        [key.as_ref().map(Short::Device), token.map(Short::Token), address].into_iter().flatten()
                    {
                        if let Err(error) = hub.db.count_short_names(app.name(), what, day, 1).await {
                            eprintln!("oy: short names per device: {error}");
                        }
                    }
                }
                let answer = answer_registered(hub, request, headers, account_key, registered, &checked, now).await?;
                return Ok(answer);
            }
        }
    }
}

/// The account's write (`Db::register_within`), consuming `challenge` with it.
#[allow(clippy::too_many_arguments)]
async fn write_account(
    hub: &Hub,
    app: &crate::apps::App,
    headers: &HeaderMap,
    request: &api::Register,
    replace: Option<u8>,
    account_key: &Key,
    challenge: Option<&[u8]>,
    admit: Option<&[u8; 32]>,
    now: u64,
) -> Res<db::Write<(UserId, Option<String>, u8)>> {
    let handle = Handle { kind: KIND_USERNAME, value: request.username.clone() };
    let device = &request.device;

    let new = NewDevice {
        device_id: device.device_id,
        device_key: device.device_key,
        auth_key: device.auth_key,
        registration_id: device.registration_id,
        push_platform: device.push.platform,
        push_token: device.push.token.as_slice().to_vec(),
        app: named_app(headers).map(|(_, build, _)| build.to_owned()),
        version: named_app(headers).and_then(|(_, _, version)| version).map(str::to_owned),
    };
    let mut fresh: UserId = [0; 16];
    getrandom::fill(&mut fresh).map_err(|_| failed(StatusCode::INTERNAL_SERVER_ERROR, "internal"))?;
    let spelling = std::str::from_utf8(handle.value.as_slice()).map_err(|_| bad())?;
    let skeleton = hub.stored_handle(&handle);
    let most = PREKEY_TARGET * 2;
    let registered = hub
        .db
        .register_within(
            app.name(),
            &skeleton,
            spelling,
            &fresh,
            account_key,
            &new,
            &device.prekeys,
            most,
            replace,
            now,
            app.config.total_accounts,
            challenge,
            admit,
            crate::vault::registered_password(app, headers).as_ref(),
        )
        .await?;
    Ok(registered)
}

/// The answer to a registration written (`write_account`), and its attestation recorded.
async fn answer_registered(
    hub: &Hub,
    request: &api::Register,
    headers: &HeaderMap,
    account_key: &Key,
    registered: db::Write<(UserId, Option<String>, u8)>,
    checked: &Option<crate::attest::Checked>,
    now: u64,
) -> Res<Vec<u8>> {
    // Past the account's devices (a hub that adds them): `409 device_limit` with the devices, for the owner to
    // choose the one that goes (`RegisterReplacing`). Only the account key's holder gets here (its proof above).
    if let db::Write::Refused(db::Conflict::DeviceLimit) = registered {
        let user = hub.db.user_of_account_key(account_key)?.ok_or_else(|| refuse(StatusCode::CONFLICT))?;
        let devices = hub.db.devices_of_user(&user)?;
        let body = [api::DEVICE_LIMIT, &encode(&api::OwnDevices { devices })].concat();
        return Err(Refusal(StatusCode::CONFLICT, body));
    }
    let (user_id, username, device_id) = registered.done()?;
    // Recorded as the account's attestation, as `POST /attest` would.
    if let Some(checked) = checked {
        let build = named_app(headers).map(|(_, build, _)| build);
        crate::attest::report(hub, checked, build, now)?;
        let device = &request.device.device_id;
        hub.db.record_attestation(device, checked.platform, checked.result.err(), checked.level, now).await?;
    }
    Ok(encode(&api::Registered { user_id, username: username.map(|name| name.into_bytes().into()), device_id }))
}

/// `GET /v1/username/{name}` (spec 2.2): `204` free, `409` taken, reserved or refused by a name rule (names.rs),
/// `400` no username or too short; by skeleton. Every answer carries `Yo-Name-Min`, the minimum for this caller:
/// with `YO_NAME_ATTEST` on, `YO_NAME_MIN_ATTESTED` (4) while the unsigned challenge it names in
/// `Yo-Attest-Challenge` is open anywhere in the mesh (the client attests over it and sends the result with
/// `Register`, which decides), else `YO_NAME_MIN_UNATTESTED` (8); at least `LIMITED_MIN` (12) once a registration with
/// that challenge was refused for its device's short names today.
pub(crate) async fn get_username(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let app = hub.request_app(&headers);
    let mut least = app.as_ref().map_or(crate::config::NAME_MIN, |app| Hub::name_min(app, false));
    let answer = async {
        let app = hub.request_app(&headers)?;
        // Looked for only where it decides the minimum: the challenge may be another node's, found after a read
        // barrier.
        if let Some(challenge) = crate::attest::named_challenge(&headers).filter(|_| app.config.name_attest) {
            if hub.challenge_open(&app, &challenge).await? {
                least = Hub::name_min(&app, true);
                if hub.past_short_names(&app, &[Some(Short::Challenge(&challenge))])? {
                    least = least.max(LIMITED_MIN);
                }
            }
        }
        // An address past its short names today: the same higher minimum (spec 2.2).
        if hub.past_short_names(&app, &[hub.address(&app, peer, &headers)])? {
            least = least.max(LIMITED_MIN);
        }
        oyip::net::handle::check_username_form(&name)?;
        // Taken before too short: a name someone has from before a higher least is found, not refused.
        if hub.db.username_taken(app.name(), oyip::net::handle::skeleton(&name).as_bytes())? {
            return Err(refuse(StatusCode::CONFLICT));
        }
        hub.allowed_name(app.name(), &name)?;
        Hub::long_enough(name.as_bytes(), least)?;
        Ok::<_, Refusal>(StatusCode::NO_CONTENT)
    }
    .await;
    let mut response = answer.into_response();
    response.headers_mut().insert(api::HEADER_NAME_MIN, least.into());
    response
}

/// `PUT /v1/prekeys` (spec 4.2).
pub(crate) async fn put_prekeys(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    let request: api::Prekeys = decode(&body)?;
    Hub::check_prekeys(&request, false)?;
    hub.db.add_prekeys(&device.device_id, &request, PREKEY_TARGET * 2).await?.done()?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lookups that hand out prekeys (starting sessions), by device a day: others' one-time keys are not used up.
const LOOKUPS_A_DAY: u32 = 5000;

/// `POST /v1/lookup` (spec 3.1): who a handle is.
pub(crate) async fn post_lookup(State(hub): Hubs, headers: HeaderMap, Auth(device, body): Auth) -> Res<Vec<u8>> {
    let request: api::Lookup = decode(&body)?;
    request.handle.check()?;
    if request.except.len() > MAX_DEVICES {
        return Err(bad());
    }
    let take = request.flags & api::LOOKUP_PREKEYS != 0;
    // The one device asked after (spec 3.2).
    let after = request.except.first().filter(|_| request.flags & api::LOOKUP_LATE != 0);
    // One without prekeys counts as any signed request.
    if take {
        hub.limit_signed(&device, "lookup", &device.device_id, LOOKUPS_A_DAY, DAY)?;
    }
    let found = hub
        .db
        .lookup_for(
            device.app.name(),
            request.handle.kind,
            &hub.stored_handle(&request.handle),
            take,
            &request.except,
            // Its own account's devices see all of them; anyone else not the dormant ones (db/dormant.rs).
            Some(&device.user_id),
            after,
        )
        .await?
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
    let result = api::LookupResult {
        user_id: found.user_id,
        account_key: found.account_key,
        devices: found.devices.into_iter().take(MAX_DEVICES).collect(),
        bundles: found.bundles.into_iter().take(MAX_DEVICES).collect(),
    };
    let named = |result| api::LookupNamed {
        found: result,
        username: found.username.clone().map(|name| name.into_bytes().into()),
    };
    let asked = |flag: u8| request.flags & flag != 0;
    let answer = match (asked(api::LOOKUP_USERNAME), asked(api::LOOKUP_BOT)) {
        (false, _) => encode(&result),
        (true, false) => encode(&named(result)),
        (true, true) if asked(api::LOOKUP_IDENTITY) => {
            // The identity and its signed roster (spec 2.6), where the account has a vault: contacts check its devices.
            let bot = api::LookupBot { named: named(result), bot: found.bot.into() };
            // Only once the old path is off (the dry run's devices come and go outside the roster: a contact holding
            // to it would skip them), and to a build the vault is shown to (an older one could not check it).
            let identity = match device.app.config.vault_enforce && crate::vault::seen(&device.app, &headers) {
                true => hub.db.identity_proof(&found.user_id)?,
                false => None,
            };
            let identity = api::LookupIdentity { bot, identity };
            match asked(api::LOOKUP_REMOVED) {
                true => {
                    let there: Vec<_> = identity.bot.named.found.devices.iter().map(|d| d.key).collect();
                    let gone: Vec<_> = request.except.iter().filter(|key| !there.contains(key)).copied().collect();
                    let removed = hub.db.removed_devices(&found.user_id, &gone).await?;
                    let told = api::LookupRemoved { identity, removed };
                    match asked(api::LOOKUP_LATE) {
                        true => {
                            // In the dry run too, to a build the vault is shown to.
                            let proof = match crate::vault::seen(&device.app, &headers) {
                                true => hub.db.late_proof(&found.user_id, &told.removed)?,
                                false => None,
                            };
                            encode(&api::LookupLate { told, proof })
                        }
                        false => encode(&told),
                    }
                }
                false => encode(&identity),
            }
        }
        (true, true) => encode(&api::LookupBot { named: named(result), bot: found.bot.into() }),
    };
    Ok(answer)
}

/// `GET /v1/certificate` (spec 4.1): a sender certificate for the signing device, good for a day.
pub(crate) async fn get_certificate(State(hub): Hubs, Auth(device, _): Auth) -> Res<Vec<u8>> {
    // Good for a day: not for a device retired meanwhile that a copy behind the others still lists. Read at the
    // hub's read point, at most READ_POINT_AGE old (a device retired within it is as if it asked that much sooner);
    // a device not there waits for a barrier and is read again.
    hub.db.fresh_within(crate::mail::READ_POINT_AGE).await?;
    let number = match hub.db.device_number(&device.device_id)? {
        Some(number) => number,
        None => {
            hub.db.fresh().await?;
            hub.db.device_number(&device.device_id)?.ok_or_else(|| refuse(StatusCode::UNAUTHORIZED))?
        }
    };
    let account_key = hub.db.account_key(&device.user_id)?.ok_or_else(|| refuse(StatusCode::UNAUTHORIZED))?;
    device.app.signer.issue(&device.user_id, number, &account_key, hub.clock_ms()).map_err(|error| {
        eprintln!("oy: sender certificate: {error}");
        failed(StatusCode::INTERNAL_SERVER_ERROR, "internal")
    })
}

/// `PUT /v1/push` (spec 4.2).
pub(crate) async fn put_push(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    let request: api::Push = decode(&body)?;
    if request.token.as_slice().len() > limits::MAX_PUSH_TOKEN_LEN {
        return Err(bad());
    }
    // UnifiedPush only where the app has it on, and only a token a wake can reach (endpoint, key, auth): refused,
    // the client keeps its own way to be woken (spec 4.2).
    if request.platform == api::PUSH_UNIFIEDPUSH {
        let token = std::str::from_utf8(request.token.as_slice()).ok();
        if !device.app.config.unifiedpush || token.and_then(crate::push::unifiedpush_token).is_none() {
            return Err(bad());
        }
    }
    hub.db.set_push(&device.device_id, request.platform, request.token.as_slice()).await?.done()?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/devices` (multi-device): the account's devices, for the owner to choose one to remove.
pub(crate) async fn get_devices(State(hub): Hubs, Auth(device, _): Auth) -> Res<(HeaderMap, Vec<u8>)> {
    // The owner removes one of them by its number: the list as it is, not as a copy behind the others has it.
    hub.db.fresh().await?;
    let devices = hub.db.own_devices(&device.device_id)?.done()?;
    let mut headers = HeaderMap::new();
    // Not before every node takes a first backup (`post_backup`): the save it leads to may reach any.
    if hub.db.first_backups_on()? {
        let backup = hub.db.has_backup(&device.user_id)? || hub.db.has_vault(&device.user_id)?;
        headers.insert(api::HEADER_BACKUP, HeaderValue::from_static(if backup { "1" } else { "0" }));
    }
    Ok((headers, encode(&api::OwnDevices { devices })))
}

/// The key of the device a removal means (`?key=`), beside its number, which is given again: none from a client of
/// before.
pub(crate) fn meant_key(uri: &Uri) -> Res<Option<Key>> {
    match uri.query().and_then(|q| q.split('&').find_map(|p| p.strip_prefix("key="))) {
        Some(key) => oyip::unb64(key).ok().and_then(|k| k.try_into().ok()).ok_or_else(bad).map(Some),
        None => Ok(None),
    }
}

/// `DELETE /v1/devices/{n}` (multi-device): removes another device of the account; it gets `410` from then on and
/// forgets what it held. Its own number is `400`, an unknown one `404`.
pub(crate) async fn delete_device(
    State(hub): Hubs,
    axum::extract::Path(number): axum::extract::Path<u8>,
    uri: Uri,
    Auth(device, _): Auth,
) -> Res<StatusCode> {
    // With a vault (spec 2.6) a device goes only with a new vault key: `PUT /v1/vault` with `remove`. In the dry
    // run the old path is the account's: a device goes as before.
    if device.app.config.vault && device.app.config.vault_enforce && hub.db.has_vault(&device.user_id)? {
        return Err(Refusal(StatusCode::CONFLICT, b"vault".to_vec()));
    }
    let key = meant_key(&uri)?;
    match hub.db.remove_own_device(&device.device_id, number, key.as_ref(), now_ms()).await?.done()? {
        Some(true) => Ok(StatusCode::NO_CONTENT),
        Some(false) => Err(bad()),
        None => Err(refuse(StatusCode::NOT_FOUND)),
    }
}

/// `DELETE /v1/devices/self` (a sign-out): the signing device leaves its account; `409 last` its only device, which
/// stays, `409 vault` as `delete_device`.
pub(crate) async fn delete_own_device(State(hub): Hubs, Auth(device, _): Auth) -> Res<StatusCode> {
    if device.app.config.vault && device.app.config.vault_enforce && hub.db.has_vault(&device.user_id)? {
        return Err(Refusal(StatusCode::CONFLICT, b"vault".to_vec()));
    }
    match hub.db.leave(&device.device_id, now_ms()).await?.done()? {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(Refusal(StatusCode::CONFLICT, b"last".to_vec())),
    }
}

/// `PUT /v1/bot` (spec 2.1, 4.1): marks the account a bot for everyone who looks it up; never cleared (`409`).
pub(crate) async fn put_bot(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    let bot = match body[..] {
        [0] => false,
        [1] => true,
        _ => return Err(bad()),
    };
    if !hub.db.set_bot(&device.device_id, bot).await?.done()? {
        return Err(refuse(StatusCode::CONFLICT));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/access-key` (spec 3.3): the profile key check, and its commitment for groups (3.4).
pub(crate) async fn put_access_key(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    let request: api::AccessKey = decode(&body)?;
    let commitment = request.commitment.as_slice();
    let committed = zkgroup::deserialize::<zkgroup::profiles::ProfileKeyCommitment>(commitment).is_ok();
    if request.requests_open > 1 || !committed {
        return Err(bad());
    }
    // `requests_open` is kept as told; the device drops strangers' requests itself.
    hub.db.set_access_key(&device.device_id, &request.check, request.requests_open == 1, commitment).await?.done()?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/access-key/earlier` (spec 3.3): the check of a key the account had before and never told of.
pub(crate) async fn put_earlier_key(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    let check: [u8; 32] = body.as_ref().try_into().map_err(|_| bad())?;
    hub.db.note_retired_key(&device.device_id, &check).await?.done()?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/account` (spec 4.2): everything the hub holds about the account; its other devices answer `410`.
pub(crate) async fn delete_account(State(hub): Hubs, Auth(device, _): Auth) -> Res<StatusCode> {
    let blobs = hub.db.blobs_of(&device.device_id)?;
    hub.db.delete_account(&device.device_id, now_ms()).await?.done()?;
    hub.count(crate::Event::AccountGone, 1);
    // Its photos and videos with it; one uploaded meanwhile goes with the sweep.
    for blob in &blobs {
        hub.blobs.remove(blob);
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- storage (spec 4.3) ----

/// A record sealed under no key.
const HELD_BACK: &[u8] = &[0; 64];

/// `GET /v1/storage`: `404` while there is none.
pub(crate) async fn get_storage(State(hub): Hubs, Auth(device, _): Auth) -> Res<Vec<u8>> {
    // "None yet" from a copy behind the others would start the account's storage anew.
    hub.db.fresh().await?;
    let (version, data) = hub.db.storage(&device.user_id)?.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
    Ok(encode(&api::Storage { version, data: data.into() }))
}

/// `PUT /v1/storage`: replaces it if the request names the version stored now; else `409` with that one.
///
/// In the dry run `409` also for a device that holds the vault but is back on a build from before it (Yo 1.0.3): that
/// build seals the record under the vault's key, which the account's devices without the vault cannot open, and which
/// tells the others that the old path is off. It gets a record it cannot open (`HELD_BACK`), not the one stored: with
/// that one it writes again at once and at every sync, for good; with this it leaves the storage alone, says nothing,
/// still reads what the others write, and goes on with its own changes once it is a build of the vault's again.
pub(crate) async fn put_storage(State(hub): Hubs, headers: HeaderMap, Auth(device, body): Auth) -> Res<StatusCode> {
    let request: api::Storage = decode(&body)?;
    if request.data.as_slice().len() > limits::MAX_STORAGE_LEN {
        return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE));
    }
    if request.data.as_slice().is_empty() {
        return Err(bad());
    }
    let (id, data, before) = (&device.device_id, request.data.as_slice(), crate::vault::before(&device.app, &headers));
    let stored = hub.db.put_storage(id, request.version, data, before, now_ms()).await?.done()?;
    if let Err(current) = stored {
        let Some((version, data)) = current else {
            let held = api::Storage { version: request.version, data: HELD_BACK.to_vec().into() };
            return Err(Refusal(StatusCode::CONFLICT, encode(&held)));
        };
        // This very write, stored by this request sent before (its answer lost, or "later" with the outcome unknown,
        // committed after all): done, not `409` (a client merging its own data into itself would write it again).
        if version == request.version.wrapping_add(1) && data == request.data.as_slice() {
            return Ok(StatusCode::NO_CONTENT);
        }
        return Err(Refusal(StatusCode::CONFLICT, encode(&api::Storage { version, data: data.into() })));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/storage/pages/{since}`: the pages written after the account's change number `since`.
pub(crate) async fn get_storage_pages(State(hub): Hubs, Path(since): Path<u64>, Auth(device, _): Auth) -> Res<Vec<u8>> {
    // Not before every node keeps pages (a rolling update): as a hub of before, none here.
    if !hub.db.pages_on()? {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    hub.db.fresh().await?;
    let (pages, more) = hub.db.storage_pages(&device.user_id, since)?;
    Ok(encode(&api::StoragePages { pages: pages.into_iter().map(page_out).collect(), more: u8::from(more) }))
}

fn page_out(page: crate::db::storage_pages::Page) -> api::StoragePage {
    api::StoragePage { page: page.page, version: page.version, change: page.change, data: page.data.into() }
}

/// `PUT /v1/storage/pages`: each page replaces the one at the version it names; the answer holds those that did not.
pub(crate) async fn put_storage_pages(State(hub): Hubs, Auth(device, body): Auth) -> Res<Vec<u8>> {
    use crate::db::storage_pages::{PagePut, PagesPut};
    // A page taken while a node of before is in the mesh would reach it without a table to keep it: none, as before.
    if !hub.db.pages_on()? {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    let request: api::StoragePages = decode(&body)?;
    let mut seen = std::collections::BTreeSet::new();
    let fine = |p: &api::StoragePage| {
        p.page < limits::STORAGE_PAGES
            && !p.data.as_slice().is_empty()
            && p.data.as_slice().len() <= limits::MAX_STORAGE_LEN
    };
    if request.pages.is_empty() || !request.pages.iter().all(|p| fine(p) && seen.insert(p.page)) {
        return Err(bad());
    }
    let puts: Vec<PagePut<'_>> =
        request.pages.iter().map(|p| PagePut { page: p.page, replaces: p.version, data: p.data.as_slice() }).collect();
    match hub.db.put_storage_pages(&device.device_id, &puts, now_ms()).await?.done()? {
        PagesPut::Done(refused) => {
            // Named with their version, not sent: the writer reads them (`GET`, an answer of bounded size).
            let refused =
                refused.into_iter().map(|page| api::StoragePage { data: Vec::new().into(), ..page_out(page) });
            Ok(encode(&api::StoragePages { pages: refused.collect(), more: 0 }))
        }
        PagesPut::Full => Err(failed(StatusCode::INSUFFICIENT_STORAGE, "pages-full")),
    }
}

// ---- backup (spec 2.4) ----

/// `PUT /v1/backup`: the account's backup record, replacing the one before.
pub(crate) async fn put_backup(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    store_backup(&hub, &device, &body, false).await
}

/// `POST /v1/backup`: the account's first backup record; `409` where it has another or a vault, nothing written. Its own
/// request, as a node of a release before refuses it (`405`) where it would take a condition it does not know for none.
pub(crate) async fn post_backup(State(hub): Hubs, Auth(device, body): Auth) -> Res<StatusCode> {
    store_backup(&hub, &device, &body, true).await
}

async fn store_backup(hub: &Hub, device: &crate::request::Signed, body: &Bytes, first: bool) -> Res<StatusCode> {
    let backup: api::Backup = decode(body)?;
    backup.check()?;
    // Once the old path is off (spec 2.6, `vault_enforce`) an account with a vault keeps no backup of before: its doors
    // are its way back, and a record written now would be one more way in.
    if device.app.config.vault && device.app.config.vault_enforce && hub.db.has_vault(&device.user_id)? {
        return Err(refuse(StatusCode::CONFLICT));
    }
    // Keys a signature can be checked against (Curve25519, canonical): any other is refused here, not at every fetch.
    let (passkey, code) = backup.auth_keys();
    if passkey.into_iter().chain(code).any(|key| !oyip::curve_key_usable(&key)) {
        return Err(bad());
    }
    let locator = backup.locator();
    let auth = db::BackupAuth { passkey, code };
    let locator = locator.as_ref().map(|l| &l[..]);
    match first {
        true => hub.db.put_first_backup(&device.device_id, locator, body, &auth, now_ms()).await?.done()?,
        false => hub.db.put_backup(&device.device_id, locator, body, &auth, now_ms()).await?.done()?,
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Checked where a record has no key: every fetch verifies twice, so its time tells nothing of a record or passkey.
static NO_KEY: std::sync::LazyLock<Key> = std::sync::LazyLock::new(|| {
    let mut key = [0; 32];
    key[0] = 9; // Curve25519's base point
    key
});

/// `GET /v1/backup/{id}`: the record, to a request signed by one of its doors' keys; anything else `404`, as for none.
pub(crate) async fn get_backup(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Res<Vec<u8>> {
    // Only failures spend the extra tokens and the hourly limit.
    let not_found = || match hub.limit_expensive(peer, &headers) {
        Ok(_) => refuse(StatusCode::NOT_FOUND),
        Err(limited) => limited,
    };
    let id: [u8; api::LOCATOR_LEN] = path_id(&id).map_err(|_| not_found())?;
    let now = now_ms();
    // This hub's word: never an older record, nor "none" for a new one, from a copy behind.
    hub.db.fresh().await?;
    // Only the app the request names, admitted (a disabled one `410`), finds its accounts' records: another app's
    // is none, as for no record.
    let app = hub.request_app(&headers)?;
    let found = match hub.db.backup_app(&id)? {
        Some(owner) if owner == app.name() => hub.db.backup(&id)?,
        _ => None,
    };
    let (time, signature) = signature_of(&headers, now).ok_or_else(not_found)?;
    let auth = found.as_ref().map(|(_, auth)| auth.clone()).unwrap_or_default();
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let empty = sha256(&[]);
    let signed_by = |key: Option<Key>| {
        let verified =
            oyip::net::request::verify_hash(&key.unwrap_or(*NO_KEY), method.as_str(), path, time, &empty, &signature);
        verified.is_ok() && key.is_some()
    };
    // Both doors are always checked.
    let by_passkey = signed_by(auth.passkey);
    let by_code = signed_by(auth.code);
    match found {
        Some((record, _)) if (by_passkey || by_code) && hub.first_time(&id, &signature, time, now) => Ok(record),
        _ => Err(not_found()),
    }
}

#[cfg(test)]
mod short_names {
    use super::*;
    use crate::attest::ios::testing;
    use crate::{config::Config, push};
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use libsignal_protocol::KeyPair;
    use std::sync::Arc;
    use tower::ServiceExt;

    const PRODUCTION: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";

    fn public(pair: &KeyPair) -> [u8; 32] {
        pair.public_key.public_key_bytes().try_into().unwrap()
    }

    /// A hub whose app `yo` decides the name minimum by attestation, with the test CA standing in for Apple's.
    fn hub() -> Arc<Hub> {
        crate::attest::test_ca();
        let mut config = Config::for_tests();
        let app = config.yo_mut();
        (app.attest, app.name_attest, app.apple_app_ids) = (true, true, vec!["test.app".into()]);
        Hub::new(config, Arc::new(push::Recorder::default())).unwrap()
    }

    /// Each call another client address (192.0.2.x), unless `from` names one.
    fn address(from: Option<u8>) -> std::net::SocketAddr {
        static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(100);
        let last = from.unwrap_or_else(|| NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        std::net::SocketAddr::from(([192, 0, 2, last], 1))
    }

    async fn send(
        hub: &Arc<Hub>,
        req: axum::http::request::Builder,
        body: Vec<u8>,
        from: Option<u8>,
    ) -> (u16, Option<String>, Vec<u8>) {
        let req = req
            .header(api::HEADER_APP, "ios/100")
            .extension(ConnectInfo(address(from)))
            .body(Body::from(body))
            .unwrap();
        let response = hub.inside().oneshot(req).await.unwrap();
        let min = response.headers().get(api::HEADER_NAME_MIN).map(|v| v.to_str().unwrap().to_owned());
        (response.status().as_u16(), min, to_bytes(response.into_body(), 1 << 16).await.unwrap().to_vec())
    }

    async fn challenge(hub: &Arc<Hub>) -> Vec<u8> {
        let (status, _, body) = send(hub, Request::get(api::ATTEST_CHALLENGE), vec![], None).await;
        assert_eq!(status, 200);
        decode::<api::AttestChallenge>(&body).unwrap().challenge.as_slice().to_vec()
    }

    /// The name check of `name` naming `challenge`: its status and `Yo-Name-Min`.
    async fn check(hub: &Arc<Hub>, name: &str, challenge: &[u8]) -> (u16, String) {
        check_from(hub, name, challenge, None).await
    }

    async fn check_from(hub: &Arc<Hub>, name: &str, challenge: &[u8], from: Option<u8>) -> (u16, String) {
        let req = Request::get(api::username_path(name)).header(api::HEADER_ATTEST_CHALLENGE, oyip::b64(challenge));
        let (status, min, _) = send(hub, req, vec![], from).await;
        (status, min.unwrap())
    }

    /// A new account named `name` with push token `token` (none: empty), attested by the App Attest key `key` over
    /// `challenge`: its status.
    async fn register(hub: &Arc<Hub>, name: &str, key: &rcgen::KeyPair, token: &[u8], challenge: &[u8]) -> u16 {
        register_from(hub, name, key, token, challenge, None).await
    }

    async fn register_from(
        hub: &Arc<Hub>,
        name: &str,
        key: &rcgen::KeyPair,
        token: &[u8],
        challenge: &[u8],
        from: Option<u8>,
    ) -> u16 {
        let payload = testing::attestation(crate::attest::test_ca(), key, "test.app", PRODUCTION, challenge);
        let (account, auth) = (KeyPair::generate(&mut rand::rng()), KeyPair::generate(&mut rand::rng()));
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let device_id: [u8; 16] = rand::random();
        let handle = Handle { kind: KIND_USERNAME, value: name.as_bytes().to_vec().into() };
        let sign =
            |m: &[u8]| (*account.private_key.calculate_signature(m, &mut rand::rng()).unwrap()).try_into().unwrap();
        let certificate = DeviceCertificate {
            account_key: public(&account),
            signature: sign(&oyip::net::cert::to_be_signed(&device_key)),
        };
        let prekey = |id| api::SignedPrekey { id, key: vec![5; 32].into(), signature: vec![0x5a; 64].into() };
        let body = encode(&api::Register {
            username: handle.value.clone(),
            attest: Some(api::Attest { platform: api::ATTEST_IOS, payload: payload.into() }),
            device: api::NewDevice {
                device_id,
                device_key,
                auth_key: public(&auth),
                certificate: certificate.to_bytes().into(),
                push: match token {
                    [] => api::Push::none(),
                    token => api::Push { platform: api::PUSH_APNS, token: token.to_vec().into() },
                },
                registration_id: 1,
                proof: sign(&api::registration_to_be_signed(&handle, &device_id, &device_key, &public(&auth))),
                prekeys: api::Prekeys {
                    signed: Some(prekey(1)),
                    last_resort: Some(prekey(2)),
                    one_time: Vec::new(),
                    kyber: Vec::new(),
                },
            },
        });
        let req = Request::post(api::REGISTER).header(api::HEADER_ATTEST_CHALLENGE, oyip::b64(challenge));
        send(hub, req, body, from).await.0
    }

    /// Spec 2.2: a device takes 3 short names (4 to 11) a UTC day, counted by its App Attest key and by its push token;
    /// then 12 for it until the day ends, which the name check naming the challenge of its refused registration says
    /// too. Long names (12 and more) never count; another device counts its own; one without a token and with a new
    /// key each time is not held (the limit's known gap). A banned token registers nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_device_takes_three_short_names_a_day() {
        let hub = hub();
        let (phone, other) = (testing::device_key(), testing::device_key());
        for name in ["Abcd", "Bcdefgh", "Cdefghijklmn", "Defg"] {
            let c = challenge(&hub).await;
            assert_eq!(check(&hub, name, &c).await, (204, "4".into()));
            assert_eq!(register(&hub, name, &phone, b"", &c).await, 200, "{name}: a long name does not count");
        }
        // The fourth short name of the key: refused, and the challenge it named shows 12 from now on.
        let c = challenge(&hub).await;
        assert_eq!(check(&hub, "Efgh", &c).await, (204, "4".into()), "the device is not known before Register");
        assert_eq!(register(&hub, "Efgh", &phone, b"", &c).await, 400);
        assert_eq!(check(&hub, "Efgh", &c).await, (400, "12".into()));
        assert_eq!(check(&hub, "Efghijklmno", &c).await, (400, "12".into()));
        assert_eq!(check(&hub, "Efghijklmnop", &c).await, (204, "12".into()));
        assert_eq!(register(&hub, "Efghijklmnop", &phone, b"", &c).await, 200, "12 and more: still free");
        // Even with another device's key, a challenge refused once stays at 12.
        let c = challenge(&hub).await;
        assert_eq!(register(&hub, "Fghi", &phone, b"", &c).await, 400);
        assert_eq!(register(&hub, "Fghij", &other, b"", &c).await, 400);
        // A new key for every account (as today's apps make), the same push token: the token holds it.
        for (i, name) in ["Gaaa", "Gbbb", "Gccc", "Gddd"].into_iter().enumerate() {
            let c = challenge(&hub).await;
            let want = if i < 3 { 200 } else { 400 };
            assert_eq!(register(&hub, name, &testing::device_key(), b"token-1", &c).await, want, "{name}");
        }
        // Without a token and with a new key each time: not held.
        for name in ["Haaa", "Hbbb", "Hccc", "Hddd"] {
            let c = challenge(&hub).await;
            assert_eq!(register(&hub, name, &testing::device_key(), b"", &c).await, 200, "{name}");
        }
        // Another device counts its own.
        let c = challenge(&hub).await;
        assert_eq!(register(&hub, "Ijkl", &other, b"token-2", &c).await, 200);
        // A banned token registers nothing, whatever the name; lifted, as before.
        hub.db.set_push_bans(&[oyip::sha256(b"token-2")], true, 1).await.unwrap();
        let c = challenge(&hub).await;
        assert_eq!(register(&hub, "Jklmnopqrstu", &testing::device_key(), b"token-2", &c).await, 403);
        hub.db.set_push_bans(&[oyip::sha256(b"token-2")], false, 1).await.unwrap();
        assert_eq!(register(&hub, "Jklmnopqrstu", &testing::device_key(), b"token-2", &c).await, 200);
        // One address, a new key and no token each time: the address holds it, its name check says 12, and the
        // refusal is noted, never the address; another address is free.
        let refused = || -> Vec<String> {
            let conn = hub.db.conn();
            let mut all = conn.prepare("SELECT * FROM registration_refused WHERE reason = 'short-names'").unwrap();
            let columns = all.column_count();
            let row = |r: &rusqlite::Row<'_>| {
                (0..columns)
                    .map(|i| Ok(format!("{:?} ", r.get::<_, rusqlite::types::Value>(i)?)))
                    .collect::<Result<String, _>>()
            };
            let rows = all.query_map([], row).unwrap().collect::<Result<_, _>>().unwrap();
            rows
        };
        let before = refused().len();
        for (i, name) in ["Laaa", "Lbbb", "Lccc", "Lddd"].into_iter().enumerate() {
            let c = challenge(&hub).await;
            let want = if i < 3 { 200 } else { 400 };
            assert_eq!(register_from(&hub, name, &testing::device_key(), b"", &c, Some(7)).await, want, "{name}");
        }
        let c = challenge(&hub).await;
        assert_eq!(check_from(&hub, "Lddd", &c, Some(7)).await, (400, "12".into()));
        assert_eq!(check_from(&hub, "Lddd", &c, Some(8)).await, (204, "4".into()));
        let noted = refused();
        assert_eq!(noted.len(), before + 1);
        assert!(!noted.iter().any(|row| row.contains("192.0.2.")), "{noted:?}");
        // The next UTC day: short names again.
        hub.shift_clock(DAY_MS as i64);
        let c = challenge(&hub).await;
        assert_eq!(check(&hub, "Kaaa", &c).await, (204, "4".into()));
        assert_eq!(register(&hub, "Kaaa", &phone, b"token-1", &c).await, 200);
        // Never the key id: only salted hashes of 16 bytes.
        let keys: Vec<Vec<u8>> = hub
            .db
            .conn()
            .prepare("SELECT key FROM name_short_day")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(!keys.is_empty() && keys.iter().all(|k| k.len() == 16));
    }

    /// Spec 2.2: names of 8 to 11 characters count toward the three short names; once a device has taken three,
    /// an 11-character name is refused (400, `Yo-Name-Min` 12) and a 12-character name succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn past_its_short_names_a_device_is_refused_eleven_and_allowed_twelve() {
        let hub = hub();
        let phone = testing::device_key();
        for name in ["Eightchr", "Tencharact", "Elevenchars"] {
            let c = challenge(&hub).await;
            assert_eq!(register(&hub, name, &phone, b"", &c).await, 200, "{name}");
        }
        let c = challenge(&hub).await;
        assert_eq!(register(&hub, "AnotherElev", &phone, b"", &c).await, 400, "11 characters: refused");
        assert_eq!(check(&hub, "AnotherElev", &c).await, (400, "12".into()));
        assert_eq!(check(&hub, "Twelvecharss", &c).await, (204, "12".into()));
        assert_eq!(register(&hub, "Twelvecharss", &phone, b"", &c).await, 200, "12 characters: succeeds");
    }
}
