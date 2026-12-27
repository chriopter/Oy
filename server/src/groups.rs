//! Groups at the hub (spec 3.4): Signal's Groups v2 with zkgroup; every request checked by proof, nothing learned.

use crate::apps::App;
use crate::error::{failed, refuse, Refusal, Res};
use crate::request::{bad, path_id, Auth, Hubs, Peer};
use crate::{now_ms, Hub};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use bytes::Bytes;
use libsignal_protocol::{Aci, Pni, ServiceId};
use oyip::net::api::{self, GroupAction, GroupAnswer, GroupMember, GroupState, NewGroup, NewMember};
use oyip::seal::control::{GROUP_SIZE, MAX_GROUP};
use oyip::{decode, encode, UserId, VLBytes};
use zkgroup::auth::{AnyAuthCredentialPresentation, AuthCredentialWithPniZkcResponse};
use zkgroup::groups::{GroupPublicParams, GroupSendDerivedKeyPair, GroupSendEndorsementsResponse, UuidCiphertext};
use zkgroup::profiles::{AnyProfileKeyCredentialPresentation, ProfileKeyCommitment, ProfileKeyCredentialRequest};
use zkgroup::{ServerSecretParams, Timestamp, SECONDS_PER_DAY};

/// The longest encrypted title the hub keeps (a 32-byte name, padded and sealed, is 65).
pub const MAX_TITLE: usize = 256;

/// The hub's zkgroup keys (`YO_ZK_PARAMS_FILE`, `oy zk new`): its `ServerSecretParams`, and their public half.
pub struct Zk {
    secret: ServerSecretParams,
    public: Vec<u8>,
}

impl Zk {
    pub fn from_bytes(bytes: &[u8]) -> Result<Zk, String> {
        let secret: ServerSecretParams = zkgroup::deserialize(bytes).map_err(|_| "not ServerSecretParams")?;
        let public = zkgroup::serialize(&secret.get_public_params());
        Ok(Zk { secret, public })
    }

    /// The public params, as apps pin them.
    pub fn public(&self) -> &[u8] {
        &self.public
    }
}

/// New `ServerSecretParams`, as the file the hub reads, and their public half: for the apps.
pub fn new_params() -> (Vec<u8>, Vec<u8>) {
    params_from(random())
}

/// The params from 32 bytes of randomness (`service_keys`: derived from the service seed): secret and public.
pub fn params_from(randomness: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let secret = ServerSecretParams::generate(randomness);
    (zkgroup::serialize(&secret), zkgroup::serialize(&secret.get_public_params()))
}

/// The test hubs' params (`api::TEST_ZK_SEED`).
pub fn test_params() -> Vec<u8> {
    zkgroup::serialize(&ServerSecretParams::generate(api::TEST_ZK_SEED))
}

/// The test hubs' public params, as test clients pin them.
#[cfg(test)]
fn test_public() -> zkgroup::ServerPublicParams {
    ServerSecretParams::generate(api::TEST_ZK_SEED).get_public_params()
}

fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("randomness");
    bytes
}

fn aci(user: &UserId) -> Aci {
    Aci::from_uuid_bytes(*user)
}

fn forbidden() -> Refusal {
    refuse(StatusCode::FORBIDDEN)
}

impl Hub {
    fn zk_now(&self) -> Timestamp {
        Timestamp::from_epoch_seconds(self.clock_ms() / 1000)
    }

    /// Today's auth credential for `user` (its ACI; Oy has no PNI: the same UUID as one), by its app's params.
    pub(crate) fn group_auth(&self, app: &App, user: &UserId) -> api::GroupAuthCredential {
        let now = self.zk_now().epoch_seconds();
        let day = now - now % SECONDS_PER_DAY;
        let response = AuthCredentialWithPniZkcResponse::issue_credential(
            aci(user),
            Pni::from_uuid_bytes(*user),
            Timestamp::from_epoch_seconds(day),
            &app.zk.secret,
            random(),
        );
        api::GroupAuthCredential { redemption_s: day, credential: zkgroup::serialize(&response).into() }
    }

    /// A profile key credential for `request.user_id`, an account of `app` (`404` none such, or no commitment;
    /// `403` the key not proved).
    pub(crate) fn profile_credential(&self, app: &App, request: &api::ProfileCredentialRequest) -> Res<Vec<u8>> {
        if self.db.app_of_user(&request.user_id)?.as_deref() != Some(app.name()) {
            return Err(refuse(StatusCode::NOT_FOUND));
        }
        let commitment = self.db.commitment(&request.user_id)?.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
        let commitment: ProfileKeyCommitment = zkgroup::deserialize(&commitment).map_err(|_| forbidden())?;
        let asked: ProfileKeyCredentialRequest = zkgroup::deserialize(request.request.as_slice()).map_err(|_| bad())?;
        let now = self.zk_now().epoch_seconds();
        let expiration = Timestamp::from_epoch_seconds(now - now % SECONDS_PER_DAY + 7 * SECONDS_PER_DAY);
        let response = app
            .zk
            .secret
            .issue_expiring_profile_key_credential(random(), &asked, aci(&request.user_id), commitment, expiration)
            .map_err(|_| forbidden())?;
        Ok(zkgroup::serialize(&response))
    }

    /// The member an auth presentation names, if it holds for these params now: its `UuidCiphertext`'s bytes. One
    /// that does not is `403` with `REFUSED_PROOF`: a bare `403` says "not a member", and the app takes the account
    /// for out of the group (one from before the body does so of either).
    fn presenter(&self, app: &App, params: &GroupPublicParams, auth: &[u8]) -> Res<Vec<u8>> {
        let presentation = AnyAuthCredentialPresentation::new(auth).map_err(|_| bad())?;
        app.zk
            .secret
            .verify_auth_credential_presentation(*params, &presentation, self.zk_now())
            .map_err(|_| Refusal(StatusCode::FORBIDDEN, api::REFUSED_PROOF.to_vec()))?;
        Ok(zkgroup::serialize(&presentation.get_aci_ciphertext()))
    }

    /// A member added: with a presentation, the user and profile key it proves; without, an invited user.
    fn new_member(&self, app: &App, params: &GroupPublicParams, member: &NewMember, by: &[u8]) -> Res<GroupMember> {
        let (user, profile_key) = if member.presentation.as_slice().is_empty() {
            let user: UuidCiphertext = zkgroup::deserialize(member.user.as_slice()).map_err(|_| bad())?;
            (zkgroup::serialize(&user), Vec::new())
        } else {
            let presentation =
                AnyProfileKeyCredentialPresentation::new(member.presentation.as_slice()).map_err(|_| bad())?;
            app.zk
                .secret
                .verify_profile_key_credential_presentation(*params, &presentation, self.zk_now())
                .map_err(|_| forbidden())?;
            (
                zkgroup::serialize(&presentation.get_uuid_ciphertext()),
                zkgroup::serialize(&presentation.get_profile_key_ciphertext()),
            )
        };
        Ok(GroupMember { user: user.into(), profile_key: profile_key.into(), added_by: by.to_vec().into() })
    }

    /// The group, and endorsements for its members with their profile key, today's, if `to` is one of them with its
    /// own (Signal's full members, spec 3.4). An invited member (no key in its entry: no yes yet) is endorsed for no
    /// one and to no one: a delivery to it is a request (3.3), so whoever adds anyone to a group reaches them no
    /// further than by writing to them.
    fn answer(&self, app: &App, state: GroupState, to: &[u8]) -> Res<GroupAnswer> {
        let keyed = |m: &&GroupMember| !m.profile_key.as_slice().is_empty();
        let endorsements = match state.members.iter().filter(keyed).any(|m| m.user.as_slice() == to) {
            true => {
                let users = state
                    .members
                    .iter()
                    .filter(keyed)
                    .map(|m| zkgroup::deserialize::<UuidCiphertext>(m.user.as_slice()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| failed(StatusCode::INTERNAL_SERVER_ERROR, "internal"))?;
                let expiration = GroupSendEndorsementsResponse::default_expiration(self.zk_now());
                let key = GroupSendDerivedKeyPair::for_expiration(expiration, &app.zk.secret);
                zkgroup::serialize(&GroupSendEndorsementsResponse::issue(users, &key, random()))
            }
            false => Vec::new(),
        };
        Ok(GroupAnswer { state, endorsements: endorsements.into() })
    }

    /// The most members this hub takes in a group of `app` now: its `group_size`, but no more than `GROUP_SIZE` while a
    /// node of the mesh is from before larger groups, and no more than `50` while one is from before 0.10 (each refuses
    /// changes past its own limit, and is asked as any other).
    pub(crate) fn group_size(&self, app: &App) -> Res<usize> {
        const BEFORE_010: usize = 50;
        let size = app.config.group_size.min(MAX_GROUP);
        if size <= GROUP_SIZE {
            return Ok(size);
        }
        if !self.db.larger_groups_on()? {
            return Ok(GROUP_SIZE);
        }
        Ok(if size <= BEFORE_010 || self.db.groups_to_100_on()? { size } else { BEFORE_010 })
    }

    /// Makes a group (`409` if its id is taken).
    pub(crate) async fn create_group(
        self: &std::sync::Arc<Self>,
        app: &std::sync::Arc<App>,
        id: &[u8; api::GROUP_ID_LEN],
        request: &NewGroup,
    ) -> Res<GroupAnswer> {
        let params: GroupPublicParams = zkgroup::deserialize(request.public_params.as_slice()).map_err(|_| bad())?;
        if params.get_group_identifier() != *id || request.title.as_slice().len() > MAX_TITLE {
            return Err(bad());
        }
        if request.members.is_empty() || request.members.len() > self.group_size(app)? {
            return Err(bad());
        }
        let maker = self.presenter(app, &params, request.auth.as_slice())?;
        let users = request.members.iter().map(user_of).collect::<Res<Vec<_>>>()?;
        if !users.contains(&maker) || duplicates(&users) {
            return Err(bad());
        }
        let (adding, of, by) = (request.members.clone(), app.clone(), maker.clone());
        let members = self
            .proving(move |hub| {
                adding.iter().map(|m| hub.new_member(&of, &params, m, &by)).collect::<Res<Vec<GroupMember>>>()
            })
            .await?;
        let state = GroupState { revision: 1, title: request.title.clone(), members };
        let made = encode(&state);
        if !self.db.create_group(app.name(), id, request.public_params.as_slice(), &made, now_ms()).await? {
            // Taken; or this very group, made by this request sent before (its answer lost, or "later" with the
            // outcome unknown, committed after all): that one is done.
            let ours = self
                .db
                .group(app.name(), id)?
                .is_some_and(|(params, stored)| params == request.public_params.as_slice() && stored == made);
            if !ours {
                return Err(refuse(StatusCode::CONFLICT));
            }
            return self.answer(app, state, &maker);
        }
        self.count(crate::Event::GroupCreate, 1);
        self.answer(app, state, &maker)
    }

    /// The group, or changed one revision on (`409` with the group as it is); the last member out ends it.
    pub(crate) async fn group_request(
        self: &std::sync::Arc<Self>,
        app: &std::sync::Arc<App>,
        id: &[u8; api::GROUP_ID_LEN],
        request: &api::GroupRequest,
    ) -> Res<GroupAnswer> {
        // No change needs more (every member out and others in, one title, one key): refused before any proof is checked.
        let count = |kind| request.actions.iter().filter(|a| a.kind == kind).count();
        if request.actions.len() > 2 * MAX_GROUP + 2
            || count(api::ACTION_TITLE) > 1
            || count(api::ACTION_PROFILE_KEY) > 1
        {
            return Err(bad());
        }
        let (params, mut state) = self.group(app, id)?;
        let me = self.presenter(app, &params, request.auth.as_slice())?;
        if !state.members.iter().any(|m| m.user.as_slice() == me) {
            return Err(forbidden());
        }
        if request.actions.is_empty() {
            return self.answer(app, state, &me);
        }
        // This request, byte for byte: sent again after a "later" whose change was committed after all, it finds its
        // own change as the group's last and is answered as done, not `409` (a client redoing it would add twice).
        let digest = oyip::sha256(&encode(request));
        let made_by_this = |revision: u32| -> Res<bool> {
            Ok(revision == request.revision && self.db.group_change(id)? == Some((request.revision, digest)))
        };
        if request.revision != state.revision.wrapping_add(1) {
            if made_by_this(state.revision)? {
                return self.answer(app, state, &me);
            }
            return Err(Refusal(StatusCode::CONFLICT, encode(&self.answer(app, state, &me)?)));
        }
        self.db_room()?;
        // Only growing is refused: a group larger already (made before the limit was lowered, or at a node that has the
        // higher one) can still be left, renamed and made smaller.
        check_change(&state.members, &request.actions, self.group_size(app)?.max(state.members.len()))?;
        let before = state.revision;
        let (actions, of, by) = (request.actions.clone(), app.clone(), me.clone());
        let mut state = self
            .proving(move |hub| {
                actions.iter().try_for_each(|action| hub.apply(&of, &params, &mut state, action, &by))?;
                Ok(state)
            })
            .await?;
        state.revision = request.revision;
        let stored = match state.members.is_empty() {
            true => self.db.end_group(id, before, now_ms()).await?,
            false => self.db.update_group(id, before, &encode(&state), &digest, now_ms()).await?,
        };
        if !stored {
            // Another change came in between: as if it had come first. Unless it was this one.
            let now = self.group(app, id)?.1;
            if made_by_this(now.revision)? {
                return self.answer(app, now, &me);
            }
            return Err(Refusal(StatusCode::CONFLICT, encode(&self.answer(app, now, &me)?)));
        }
        self.answer(app, state, &me)
    }

    /// Checks proofs on a blocking thread: about 0.7 ms each, 35 ms for a group of 50 all replaced, which would hold up
    /// every request of that worker. Standalone the whole handler is on one already (`off_workers`).
    async fn proving<T: Send + 'static>(
        self: &std::sync::Arc<Self>,
        check: impl FnOnce(&Hub) -> Res<T> + Send + 'static,
    ) -> Res<T> {
        match self.db.murm.is_some() {
            true => self.blocking(check).await?,
            false => check(self),
        }
    }

    /// A group of `app` as stored: its params and state (`404` none, or another app's).
    fn group(&self, app: &App, id: &[u8]) -> Res<(GroupPublicParams, GroupState)> {
        // A database that fails (some of its errors are a `404` elsewhere) is never "no such group".
        let found = self.db.group(app.name(), id).map_err(|error| match Refusal::from(error) {
            Refusal(StatusCode::NOT_FOUND, _) => failed(StatusCode::SERVICE_UNAVAILABLE, "mesh"),
            other => other,
        })?;
        let (params, state) = found.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
        let broken = || failed(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        Ok((zkgroup::deserialize(&params).map_err(|_| broken())?, decode(&state).map_err(|_| broken())?))
    }

    fn apply(
        &self,
        app: &App,
        params: &GroupPublicParams,
        state: &mut GroupState,
        action: &GroupAction,
        me: &[u8],
    ) -> Res<()> {
        let data = action.data.as_slice();
        match action.kind {
            api::ACTION_ADD => {
                let member = self.new_member(app, params, &decode::<NewMember>(data)?, me)?;
                state.members.push(member);
            }
            api::ACTION_REMOVE => {
                let at = state.members.iter().position(|m| m.user.as_slice() == data).ok_or_else(bad)?;
                state.members.remove(at);
            }
            api::ACTION_TITLE if data.len() <= MAX_TITLE => state.title = VLBytes::from(data.to_vec()),
            api::ACTION_PROFILE_KEY => {
                // Its own key only: from invited to a member with its key (a yes to a request).
                let member = self.new_member(
                    app,
                    params,
                    &NewMember { user: VLBytes::from(vec![]), presentation: data.to_vec().into() },
                    me,
                )?;
                if member.user.as_slice() != me {
                    return Err(forbidden());
                }
                let entry = state.members.iter_mut().find(|m| m.user.as_slice() == me).ok_or_else(forbidden)?;
                entry.profile_key = member.profile_key;
            }
            _ => return Err(bad()),
        }
        Ok(())
    }

    /// Whether a delivery to `user` carries a good group send token for them (spec 3.4), by `app`'s params: a
    /// contact's then.
    pub(crate) fn endorsed(&self, app: &App, user: &UserId, token: &str) -> bool {
        self.all_endorsed(app, std::slice::from_ref(user), token)
    }

    /// `endorsed` for a message to several accounts: the token is good for exactly these together, no fewer, no more.
    pub(crate) fn all_endorsed(&self, app: &App, users: &[UserId], token: &str) -> bool {
        let Some(token) = oyip::unb64(token)
            .ok()
            .and_then(|bytes| zkgroup::deserialize::<zkgroup::groups::GroupSendFullToken>(&bytes).ok())
        else {
            return false;
        };
        let now = self.zk_now();
        let expiration = token.expiration();
        // Never one longer than the hub issues them (`default_expiration`: two to three days).
        if !expiration.is_day_aligned() || expiration.epoch_seconds() > now.epoch_seconds() + 4 * SECONDS_PER_DAY {
            return false;
        }
        let key = GroupSendDerivedKeyPair::for_expiration(expiration, &app.zk.secret);
        token.verify(users.iter().map(|user| ServiceId::from(aci(user))), now, &key).is_ok()
    }
}

/// `GET /v1/group-auth`: today's auth credential for the signing device's account.
pub(crate) async fn get_group_auth(State(hub): Hubs, Auth(device, _): Auth) -> Res<Vec<u8>> {
    Ok(encode(&hub.group_auth(&device.app, &device.user_id)))
}

/// A group request as it came (spec 3.4): anonymous, on the connection that names no account, the zkgroup proof in
/// its body all that authorises it, limited by its address; or signed, as apps before 2026-11-24 send it (limited
/// by its device then). A signature that is there must hold.
pub(crate) struct GroupAsk {
    body: Bytes,
    /// Signed: its account's app; anonymous: the one it names.
    app: std::sync::Arc<App>,
}

impl axum::extract::FromRequest<std::sync::Arc<Hub>> for GroupAsk {
    type Rejection = Refusal;

    async fn from_request(request: axum::extract::Request, hub: &std::sync::Arc<Hub>) -> Res<Self> {
        let peer = request
            .extensions()
            .get::<Peer>()
            .map(|axum::extract::ConnectInfo(peer)| *peer)
            .ok_or_else(|| failed(StatusCode::INTERNAL_SERVER_ERROR, "internal"))?;
        let (parts, body) = request.into_parts();
        let most = crate::request::body_limit(&parts.method, parts.uri.path());
        let body = axum::body::to_bytes(body, most).await.map_err(|_| refuse(StatusCode::PAYLOAD_TOO_LARGE))?;
        // Every group request reads this hub's copy: the signing device, the group and its members, a user's profile
        // key commitment. A copy behind the others would answer "no such group" for a new one, show a member list
        // from before a change, or vouch for a device retired meanwhile. Read at the hub's read point, at most
        // READ_POINT_AGE old; what writes or issues (a new group, a change, a credential) and every "no such group" or
        // "not a member" waits for a read barrier ("later" without one): see the handlers.
        hub.db.fresh_within(crate::mail::READ_POINT_AGE).await?;
        let app = match parts.headers.contains_key(oyip::net::request::HEADER_DEVICE) {
            true => hub.signed(&parts.method, &parts.uri, &parts.headers, &body).await?.app,
            // Anonymous: limited by its address, as every unsigned request (spec 4.1).
            // An app this hub does not have: said so, a bare `404` is "no such group".
            false => hub.limit_anonymous(peer, &parts.headers).map_err(|refusal| match refusal {
                Refusal(StatusCode::NOT_FOUND, _) => Refusal(StatusCode::NOT_FOUND, api::REFUSED_APP.to_vec()),
                other => other,
            })?,
        };
        Ok(GroupAsk { body, app })
    }
}

/// `POST /v1/group-credential`: a profile key credential for a user whose key the asker holds.
pub(crate) async fn post_group_credential(State(hub): Hubs, ask: GroupAsk) -> Res<Vec<u8>> {
    hub.db.fresh().await?;
    hub.profile_credential(&ask.app, &decode(&ask.body)?)
}

/// `PUT /v1/groups/{id}`: a new group, while the database's disk has room.
pub(crate) async fn put_group(State(hub): Hubs, Path(id): Path<String>, ask: GroupAsk) -> Res<Vec<u8>> {
    hub.db_room()?;
    hub.db.fresh().await?;
    Ok(encode(&hub.create_group(&ask.app, &path_id(&id)?, &decode(&ask.body)?).await?))
}

/// `POST /v1/groups/{id}`: a member's request (`GroupRequest`).
/// A member's fetch (no actions) is answered at the read point; a change, and "no such group" or "not a member",
/// after a read barrier.
pub(crate) async fn post_group(State(hub): Hubs, Path(id): Path<String>, ask: GroupAsk) -> Res<Vec<u8>> {
    let (id, request): (_, api::GroupRequest) = (path_id(&id)?, decode(&ask.body)?);
    if !request.actions.is_empty() {
        hub.db.fresh().await?;
    }
    match hub.group_request(&ask.app, &id, &request).await {
        Err(Refusal(StatusCode::NOT_FOUND | StatusCode::FORBIDDEN, _)) if request.actions.is_empty() => {
            hub.db.fresh().await?;
            Ok(encode(&hub.group_request(&ask.app, &id, &request).await?))
        }
        answer => Ok(encode(&answer?)),
    }
}

/// What a change makes of the group's list, checked before any proof in it: each costs the hub about a millisecond, and
/// a refused request can be sent again and again. Its actions are at most every member out, others up to `limit` in, a
/// title and a key; whoever goes is in it; whoever comes is not, and there is room.
fn check_change(members: &[GroupMember], actions: &[GroupAction], limit: usize) -> Res<()> {
    if actions.len() > members.len() + limit + 2 {
        return Err(bad());
    }
    let mut users: Vec<Vec<u8>> = members.iter().map(|m| m.user.as_slice().to_vec()).collect();
    for action in actions {
        let data = action.data.as_slice();
        match action.kind {
            api::ACTION_ADD => users.push(user_of(&decode::<NewMember>(data)?)?),
            api::ACTION_REMOVE => {
                let at = users.iter().position(|user| user == data).ok_or_else(bad)?;
                users.remove(at);
            }
            api::ACTION_TITLE if data.len() <= MAX_TITLE => {}
            api::ACTION_PROFILE_KEY => {}
            _ => return Err(bad()),
        }
    }
    match users.len() > limit || duplicates(&users) {
        true => Err(bad()),
        false => Ok(()),
    }
}

/// The user a member to add says it is; its proof, if it has one, not checked yet.
fn user_of(member: &NewMember) -> Res<Vec<u8>> {
    let user = match member.presentation.as_slice() {
        [] => zkgroup::deserialize(member.user.as_slice()).map_err(|_| bad())?,
        proof => AnyProfileKeyCredentialPresentation::new(proof).map_err(|_| bad())?.get_uuid_ciphertext(),
    };
    Ok(zkgroup::serialize::<UuidCiphertext>(&user))
}

fn duplicates(users: &[Vec<u8>]) -> bool {
    users.iter().enumerate().any(|(i, user)| users[..i].contains(user))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::Config;
    use crate::TestWait;
    use std::sync::Arc;
    use zkgroup::auth::AuthCredentialWithPni;
    use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
    use zkgroup::profiles::{ExpiringProfileKeyCredentialResponse, ProfileKey};

    fn hub() -> Arc<Hub> {
        Hub::new(Config::for_tests(), Arc::new(crate::push::Recorder::default())).unwrap()
    }

    /// A member's auth presentation for the group, as a client makes it.
    fn auth(hub: &Hub, user: &UserId, secret: &GroupSecretParams) -> VLBytes {
        let public = test_public();
        let issued = hub.group_auth(&hub.app("yo").unwrap(), user);
        let response: AuthCredentialWithPniZkcResponse = zkgroup::deserialize(issued.credential.as_slice()).unwrap();
        let credential = response
            .receive(
                aci(user),
                Pni::from_uuid_bytes(*user),
                Timestamp::from_epoch_seconds(issued.redemption_s),
                &public,
            )
            .unwrap();
        zkgroup::serialize(&AuthCredentialWithPni::Zkc(credential).present(&public, secret, random())).into()
    }

    /// A member added with its profile key: the hub issues the credential against the commitment it told.
    fn keyed(hub: &Hub, user: &UserId, key: [u8; 32], secret: &GroupSecretParams) -> NewMember {
        let public = test_public();
        let commitment = ProfileKey::create(key).get_commitment(aci(user));
        hub.db.set_commitment_for_tests(user, &zkgroup::serialize(&commitment));
        let context =
            public.create_profile_key_credential_request_context(random(), aci(user), ProfileKey::create(key));
        let request = api::ProfileCredentialRequest {
            user_id: *user,
            request: zkgroup::serialize(&context.get_request()).into(),
        };
        let response: ExpiringProfileKeyCredentialResponse =
            zkgroup::deserialize(&hub.profile_credential(&hub.app("yo").unwrap(), &request).unwrap()).unwrap();
        let credential = public.receive_expiring_profile_key_credential(&context, &response, hub.zk_now()).unwrap();
        let presentation = public.create_expiring_profile_key_credential_presentation(random(), *secret, credential);
        NewMember { user: Vec::new().into(), presentation: zkgroup::serialize(&presentation).into() }
    }

    fn invited(user: &UserId, secret: &GroupSecretParams) -> NewMember {
        let user = zkgroup::serialize(&secret.encrypt_service_id(aci(user).into()));
        NewMember { user: user.into(), presentation: Vec::new().into() }
    }

    /// A group send token for `user` alone, of a group it is in with its key.
    pub(crate) fn token(hub: &Arc<Hub>, user: &UserId) -> String {
        let app = hub.app("yo").unwrap();
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([7; 32]));
        let new = NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(hub, user, &secret),
            title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
            members: vec![keyed(hub, user, [9; 32], &secret)],
        };
        let made = hub.create_group(&app, &secret.get_group_identifier(), &new).wait().unwrap();
        let response: GroupSendEndorsementsResponse = zkgroup::deserialize(made.endorsements.as_slice()).unwrap();
        let expiration = response.expiration();
        let received = response
            .receive_with_service_ids_single_threaded([aci(user).into()], hub.zk_now(), &secret, test_public())
            .unwrap();
        oyip::b64(&zkgroup::serialize(&received[0].decompressed.to_token(secret).into_full_token(expiration)))
    }

    /// A hub on a one-node Murmur mesh in `dir` (where a "later" may follow a change committed after all).
    pub(crate) fn murmur_hub(dir: &std::path::Path) -> Arc<Hub> {
        let mut cfg: toml::Table = toml::from_str(include_str!("../tests/fixtures/node.toml")).unwrap();
        let node = cfg["node"].as_table_mut().unwrap();
        node.insert("id".into(), "hub-0".into());
        node.insert("listen".into(), "127.0.0.1:0".into());
        node.insert("data_dir".into(), dir.join("data").to_str().unwrap().into());
        let path = dir.join("murmur.toml");
        std::fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
        let murmur = crate::config::MurmurConfig {
            config: path,
            join: None,
            new_mesh: true,
            number: None,
            collect_deletes: Default::default(),
        };
        let mut config = Config { murmur: Some(murmur), ..Config::for_tests() };
        config.blobs.dir = dir.join("blobs");
        tokio::task::block_in_place(|| Hub::new(config, Arc::new(crate::push::Recorder::default()))).unwrap()
    }

    /// Whether the many accounts of a group message have room is read by one thread, not by one for each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_rooms_of_many_accounts_are_read_by_one_thread() {
        let dir = tempfile::tempdir().unwrap();
        let hub = murmur_hub(dir.path());
        let threads = || std::fs::read_dir("/proc/self/task").unwrap().count();
        let before = threads();
        // Every read waits for the database here, as many do at a busy hub.
        let (held, holds) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let holder = hub.clone();
        let holder = std::thread::spawn(move || {
            let _conn = holder.db.conn();
            held.send(()).unwrap();
            wait.recv().unwrap();
        });
        holds.recv().unwrap();
        let rooms = (0..200u8).map(|n| ([n; 16], vec![1])).collect();
        let asked = tokio::spawn({
            let hub = hub.clone();
            async move { hub.db.ask_room(rooms, 1000, 1).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let most = threads();
        go.send(()).unwrap();
        holder.join().unwrap();
        asked.await.unwrap();
        // Other tests of this process have threads of their own.
        assert!(most < before + 100, "{before} threads before, {most} while 200 accounts were read");
    }

    /// A group made or changed by a request whose answer was lost, or that answered "later" with the outcome unknown
    /// and was committed after all: the same request sent again is answered as done, not `409` (a client redoing its
    /// change would add a member twice). Another request is still `409`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_group_request_sent_again_after_it_was_stored_is_answered_as_done() {
        let dir = tempfile::tempdir().unwrap();
        let hub = murmur_hub(dir.path());
        let (ann, ben, cleo) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([7; 32]));
        let id = secret.get_group_identifier();
        let new = NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(&hub, &ann, &secret),
            title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
            members: vec![keyed(&hub, &ann, [9; 32], &secret), invited(&ben, &secret)],
        };
        assert_eq!(hub.create_group(&hub.app("yo").unwrap(), &id, &new).await.unwrap().state.revision, 1);
        let again = hub.create_group(&hub.app("yo").unwrap(), &id, &new).await.expect("the same request: made");
        assert_eq!(again.state.revision, 1);
        let other = NewGroup { title: secret.encrypt_blob_with_padding(random(), b"U", 31).into(), ..new.clone() };
        assert_eq!(
            hub.create_group(&hub.app("yo").unwrap(), &id, &other).await.unwrap_err().0,
            StatusCode::CONFLICT,
            "another: taken"
        );
        let add = |who: &UserId| api::GroupRequest {
            auth: auth(&hub, &ann, &secret),
            revision: 2,
            actions: vec![GroupAction { kind: api::ACTION_ADD, data: oyip::encode(&invited(who, &secret)).into() }],
        };
        let change = add(&cleo);
        assert_eq!(hub.group_request(&hub.app("yo").unwrap(), &id, &change).await.unwrap().state.members.len(), 3);
        let again = hub.group_request(&hub.app("yo").unwrap(), &id, &change).await.expect("the same change: done");
        assert_eq!((again.state.revision, again.state.members.len()), (2, 3), "once");
        let refused = hub.group_request(&hub.app("yo").unwrap(), &id, &add(&[4; 16])).await.unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT, "another change at that revision");
    }

    #[test]
    fn a_group_is_made_changed_by_revision_and_endorses_its_members() {
        let hub = hub();
        let (ann, ben, cleo) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([7; 32]));
        let id = secret.get_group_identifier();
        let new = NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(&hub, &ann, &secret),
            title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
            members: vec![keyed(&hub, &ann, [9; 32], &secret), invited(&ben, &secret)],
        };
        let made = hub.create_group(&hub.app("yo").unwrap(), &id, &new).wait().unwrap();
        assert_eq!(made.state.revision, 1);
        assert!(!made.state.members[0].profile_key.as_slice().is_empty(), "with its key");
        assert!(made.state.members[1].profile_key.as_slice().is_empty(), "invited");
        let other = NewGroup { title: secret.encrypt_blob_with_padding(random(), b"U", 31).into(), ..new.clone() };
        assert_eq!(
            hub.create_group(&hub.app("yo").unwrap(), &id, &other).wait().unwrap_err().0,
            StatusCode::CONFLICT,
            "taken"
        );
        // Counted once, with nothing of which group; the group knows when it was made.
        hub.flush_events(120_000).unwrap();
        let counted: Vec<(String, i64, i64)> = hub
            .db
            .conn()
            .prepare("SELECT kind, minute, n FROM stat_minute")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(counted, [("group-create".to_owned(), 2, 1)]);
        let made_at: Option<i64> = hub.db.conn().query_row("SELECT created_at FROM grp", [], |r| r.get(0)).unwrap();
        assert!(made_at.is_some_and(|at| at > 0));
        // A stranger's presentation is no member's.
        let fetch = |who: &UserId| api::GroupRequest { auth: auth(&hub, who, &secret), revision: 0, actions: vec![] };
        assert_eq!(
            hub.group_request(&hub.app("yo").unwrap(), &id, &fetch(&cleo)).wait().unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        assert!(hub.group_request(&hub.app("yo").unwrap(), &id, &fetch(&cleo)).wait().unwrap_err().1.is_empty());
        // A presentation that does not hold for this group says so, so no app takes it for "not a member".
        let other = GroupSecretParams::generate(random());
        let wrong = api::GroupRequest { auth: auth(&hub, &ann, &other), revision: 0, actions: vec![] };
        let refused = hub.group_request(&hub.app("yo").unwrap(), &id, &wrong).wait().unwrap_err();
        assert_eq!((refused.0, refused.1.as_slice()), (StatusCode::FORBIDDEN, api::REFUSED_PROOF));
        // Endorsements for Ann alone, who has her key in: Ben is only invited (spec 3.4), and none is for him.
        let response: GroupSendEndorsementsResponse = zkgroup::deserialize(made.endorsements.as_slice()).unwrap();
        let both = [aci(&ann).into(), aci(&ben).into()];
        assert!(response
            .clone()
            .receive_with_service_ids_single_threaded(both, hub.zk_now(), &secret, test_public())
            .is_err());
        let received = response
            .receive_with_service_ids_single_threaded([aci(&ann).into()], hub.zk_now(), &secret, test_public())
            .unwrap();
        assert_eq!(received.len(), 1);
        // Invited, Ben gets the group (to say yes or no) and no endorsement.
        let invited_answer = hub.group_request(&hub.app("yo").unwrap(), &id, &fetch(&ben)).wait().unwrap();
        assert!(invited_answer.endorsements.as_slice().is_empty(), "nothing for one not keyed");
        // His yes (his key into his entry): from then on both are endorsed, and a token for Ben holds for Ben only.
        let yes = api::GroupRequest {
            auth: auth(&hub, &ben, &secret),
            revision: 2,
            actions: vec![GroupAction {
                kind: api::ACTION_PROFILE_KEY,
                data: keyed(&hub, &ben, [8; 32], &secret).presentation,
            }],
        };
        let joined = hub.group_request(&hub.app("yo").unwrap(), &id, &yes).wait().unwrap();
        let response: GroupSendEndorsementsResponse = zkgroup::deserialize(joined.endorsements.as_slice()).unwrap();
        let expiration = response.expiration();
        let received =
            response.receive_with_service_ids_single_threaded(both, hub.zk_now(), &secret, test_public()).unwrap();
        let token = received[1].decompressed.to_token(secret).into_full_token(expiration);
        let token = oyip::b64(&zkgroup::serialize(&token));
        assert!(hub.endorsed(&hub.app("yo").unwrap(), &ben, &token));
        assert!(!hub.endorsed(&hub.app("yo").unwrap(), &cleo, &token));
        // Two changes at revision 3: the first stands, the second is answered the group as it is.
        let add = |who: &UserId| api::GroupRequest {
            auth: auth(&hub, &ann, &secret),
            revision: 3,
            actions: vec![GroupAction { kind: api::ACTION_ADD, data: oyip::encode(&invited(who, &secret)).into() }],
        };
        assert_eq!(hub.group_request(&hub.app("yo").unwrap(), &id, &add(&cleo)).wait().unwrap().state.members.len(), 3);
        // More actions than any change needs: refused before a proof is checked (each costs the hub milliseconds).
        let mut many = add(&[5; 16]);
        many.revision = 4;
        many.actions = vec![many.actions[0].clone(); 2 * MAX_GROUP + 3];
        assert_eq!(
            hub.group_request(&hub.app("yo").unwrap(), &id, &many).wait().unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        let refused = hub.group_request(&hub.app("yo").unwrap(), &id, &add(&[4; 16])).wait().unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT);
        assert_eq!(oyip::decode::<GroupAnswer>(&refused.1).unwrap().state.revision, 3);
        // Ben leaves: answered without endorsements; the others go too, and the group ends.
        for (who, revision) in [(ben, 4), (cleo, 5), (ann, 6)] {
            let me = secret.encrypt_service_id(aci(&who).into());
            let leave = api::GroupRequest {
                auth: auth(&hub, &who, &secret),
                revision,
                actions: vec![GroupAction { kind: api::ACTION_REMOVE, data: zkgroup::serialize(&me).into() }],
            };
            assert!(hub
                .group_request(&hub.app("yo").unwrap(), &id, &leave)
                .wait()
                .unwrap()
                .endorsements
                .as_slice()
                .is_empty());
        }
        assert_eq!(
            hub.group_request(&hub.app("yo").unwrap(), &id, &fetch(&ann)).wait().unwrap_err().0,
            StatusCode::NOT_FOUND,
            "ended"
        );
        // Audit I5: an ended group's id is gone for good; whoever has its old key makes it no more.
        assert_eq!(
            hub.create_group(&hub.app("yo").unwrap(), &id, &new).wait().unwrap_err().0,
            StatusCode::CONFLICT,
            "its id gone"
        );
        let other = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x44; 32]));
        let again = NewGroup {
            public_params: zkgroup::serialize(&other.get_public_params()).into(),
            auth: auth(&hub, &ann, &other),
            title: other.encrypt_blob_with_padding(random(), b"T", 31).into(),
            members: vec![keyed(&hub, &ann, [9; 32], &other)],
        };
        assert!(
            hub.create_group(&hub.app("yo").unwrap(), &other.get_group_identifier(), &again).wait().is_ok(),
            "another id: made"
        );
    }

    /// Audit G1: a stranger names any user as an invited member (no profile key, no consent): the hub endorses no one
    /// for it, so no token admits a sealed delivery to that user; what the stranger sends there is a request (3.3).
    #[test]
    fn a_stranger_gets_no_send_token_for_anyone_it_invites() {
        let hub = hub();
        let (mallory, victim) = ([0x4d; 16], [0x56; 16]);
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x33; 32]));
        let id = secret.get_group_identifier();
        let new = NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(&hub, &mallory, &secret),
            title: secret.encrypt_blob_with_padding(random(), b"X", 31).into(),
            members: vec![keyed(&hub, &mallory, [9; 32], &secret), invited(&victim, &secret)],
        };
        let made = hub.create_group(&hub.app("yo").unwrap(), &id, &new).wait().unwrap();
        let response: GroupSendEndorsementsResponse = zkgroup::deserialize(made.endorsements.as_slice()).unwrap();
        let with_victim = [aci(&mallory).into(), aci(&victim).into()];
        let now = hub.zk_now();
        assert!(response
            .clone()
            .receive_with_service_ids_single_threaded(with_victim, now, &secret, test_public())
            .is_err());
        let received = response
            .receive_with_service_ids_single_threaded([aci(&mallory).into()], now, &secret, test_public())
            .unwrap();
        assert_eq!(received.len(), 1, "Mallory's own, no other");
        // Her own endorsement made into a token for the victim holds for no one but her.
        let expiration = GroupSendEndorsementsResponse::default_expiration(now);
        let token = received[0].decompressed.to_token(secret).into_full_token(expiration);
        assert!(!hub.endorsed(&hub.app("yo").unwrap(), &victim, &oyip::b64(&zkgroup::serialize(&token))));
        // A group of invited members only but its maker: the same with more of them, and with a change.
        let more = api::GroupRequest {
            auth: auth(&hub, &mallory, &secret),
            revision: 2,
            actions: vec![GroupAction {
                kind: api::ACTION_ADD,
                data: oyip::encode(&invited(&[0x57; 16], &secret)).into(),
            }],
        };
        let changed = hub.group_request(&hub.app("yo").unwrap(), &id, &more).wait().unwrap();
        let response: GroupSendEndorsementsResponse = zkgroup::deserialize(changed.endorsements.as_slice()).unwrap();
        assert!(response
            .receive_with_service_ids_single_threaded([aci(&mallory).into()], now, &secret, test_public())
            .is_ok());
    }

    /// The app's `group_size`: one more than it is refused, made or added; a group larger already (the limit lowered
    /// again, or a node without the higher one yet) can be renamed, left and made smaller, never larger.
    #[test]
    fn a_group_past_the_limit_only_gets_smaller() {
        let hub = hub();
        let app = |size: usize| {
            let config = crate::config::AppConfig { group_size: size, ..crate::config::AppConfig::for_tests("yo") };
            crate::apps::app_of(config)
        };
        let (low, high) = (app(3), app(5));
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x56; 32]));
        let id = secret.get_group_identifier();
        let ann = [1u8; 16];
        let made = |n: u8| NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(&hub, &ann, &secret),
            title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
            members: std::iter::once(keyed(&hub, &ann, [9; 32], &secret))
                .chain((2..=n).map(|i| invited(&[i; 16], &secret)))
                .collect(),
        };
        let bad = StatusCode::BAD_REQUEST;
        assert_eq!(hub.create_group(&low, &id, &made(4)).wait().unwrap_err().0, bad, "one too many");
        assert_eq!(hub.create_group(&high, &id, &made(4)).wait().unwrap().state.members.len(), 4);
        let change = |revision: u32, kind: u8, data: VLBytes| api::GroupRequest {
            auth: auth(&hub, &ann, &secret),
            revision,
            actions: vec![GroupAction { kind, data }],
        };
        let add = |i: u8| VLBytes::from(oyip::encode(&invited(&[i; 16], &secret)));
        let member = |i: u8| zkgroup::serialize(&secret.encrypt_service_id(aci(&[i; 16]).into())).into();
        let title = || secret.encrypt_blob_with_padding(random(), b"U", 31).into();
        let run = |app: &Arc<App>, request| hub.group_request(app, &id, &request).wait().map(|a| a.state.members.len());
        assert_eq!(run(&high, change(2, api::ACTION_ADD, add(5))).unwrap(), 5, "full");
        assert_eq!(run(&high, change(3, api::ACTION_ADD, add(6))).unwrap_err().0, bad);
        assert_eq!(run(&low, change(3, api::ACTION_ADD, add(6))).unwrap_err().0, bad);
        assert_eq!(run(&low, change(3, api::ACTION_TITLE, title())).unwrap(), 5, "renamed");
        assert_eq!(run(&low, change(4, api::ACTION_REMOVE, member(5))).unwrap(), 4, "still past it");
        assert_eq!(run(&low, change(5, api::ACTION_ADD, add(5))).unwrap_err().0, bad, "never larger again");
        assert_eq!(run(&low, change(5, api::ACTION_REMOVE, member(1))).unwrap(), 3, "left");
    }

    /// Past 20 only once every node of the mesh takes changes of such a group (`node_feature` level 3), and past 50
    /// only once every node runs 0.10 (`node_feature` level 6): until then the hub names and takes the older bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn groups_past_20_wait_until_every_node_takes_them() {
        let dir = tempfile::tempdir().unwrap();
        let hub = murmur_hub(dir.path());
        let app = |group_size: usize| {
            crate::apps::app_of(crate::config::AppConfig { group_size, ..crate::config::AppConfig::for_tests("yo") })
        };
        assert_eq!((hub.group_size(&app(50)).unwrap(), hub.group_size(&app(8)).unwrap()), (GROUP_SIZE, 8));
        assert_eq!(hub.group_size(&app(100)).unwrap(), GROUP_SIZE);
        // A mesh whose member is still on v0.9.2 (level 4): up to 50 holds, past 50 waits for level 6.
        tokio::task::block_in_place(|| hub.db.note_feature_for_tests(4)).unwrap();
        assert_eq!((hub.group_size(&app(50)).unwrap(), hub.group_size(&app(100)).unwrap()), (50, 50));
        tokio::task::block_in_place(|| hub.db.note_features()).unwrap();
        assert_eq!((hub.group_size(&app(50)).unwrap(), hub.group_size(&app(8)).unwrap()), (50, 8));
        assert_eq!(hub.group_size(&app(100)).unwrap(), 100);
        assert_eq!(hub.group_size(&app(101)).unwrap(), MAX_GROUP);
        assert_eq!(
            crate::request::body_limit(&axum::http::Method::PUT, "/v1/groups/abc"),
            oyip::net::limits::MAX_GROUP_BODY
        );
        assert_eq!(
            crate::request::body_limit(&axum::http::Method::POST, "/v1/groups/abc"),
            oyip::net::limits::MAX_GROUP_BODY
        );
    }

    /// The largest group has room in a request (`MAX_GROUP_BODY`, inside the 256 KiB OHTTP bucket) also with everyone a
    /// contact, each with its key's proof (many times an invited stranger's entry), and so has the largest change:
    /// everyone but the maker replaced.
    #[tokio::test]
    async fn the_largest_group_of_contacts_fits_a_request() {
        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::Request;
        use std::net::SocketAddr;
        use tower::ServiceExt;

        let config = crate::config::AppConfig { group_size: MAX_GROUP, ..crate::config::AppConfig::for_tests("yo") };
        let hub =
            Hub::new(Config { apps: vec![config], ..Config::for_tests() }, Arc::new(crate::push::Recorder::default()))
                .unwrap();
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x5b; 32]));
        let id = secret.get_group_identifier();
        let path = api::group_path(&id);
        let user = |i: usize| [1 + i as u8; 16];
        let send = |method: &str, body: Vec<u8>| {
            let mut req = Request::builder().method(method).uri(&path).body(Body::from(body)).unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
            let router = hub.inside();
            async move { router.oneshot(req).await.unwrap() }
        };
        let new = NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(&hub, &user(0), &secret),
            title: secret.encrypt_blob_with_padding(random(), &[b'T'; oyip::seal::control::MAX_NAME_LEN], 0).into(),
            members: (0..MAX_GROUP).map(|i| keyed(&hub, &user(i), [9; 32], &secret)).collect(),
        };
        let encoded = encode(&new);
        let bytes = encoded.len();
        assert!(bytes > oyip::net::limits::MAX_BODY && bytes <= oyip::net::limits::MAX_GROUP_BODY, "made: {bytes} B");
        let resp = send("PUT", encoded).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let made: GroupAnswer = decode(&body).unwrap();
        assert_eq!(made.state.members.len(), MAX_GROUP);

        let mut actions: Vec<GroupAction> = (made.state.members[1..].iter())
            .map(|m| GroupAction { kind: api::ACTION_REMOVE, data: m.user.clone() })
            .collect();
        actions.extend((MAX_GROUP..2 * MAX_GROUP - 1).map(|i| {
            let member = keyed(&hub, &user(i), [9; 32], &secret);
            GroupAction { kind: api::ACTION_ADD, data: encode(&member).into() }
        }));
        let request = api::GroupRequest { auth: auth(&hub, &user(0), &secret), revision: 2, actions };
        let encoded_change = encode(&request);
        let changed = encoded_change.len();
        assert!(changed <= oyip::net::limits::MAX_GROUP_BODY, "all replaced: {changed} B");
        assert!(oyip::net::limits::ohttp_pq_request_padded(changed + 512).is_some_and(|b| b <= 256 * 1024));
        let resp = send("POST", encoded_change).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let answer: GroupAnswer = decode(&body).unwrap();
        assert_eq!(answer.state.members.len(), MAX_GROUP);
        let too_big = send("POST", vec![0; oyip::net::limits::MAX_GROUP_BODY + 1]).await;
        assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        println!("made {bytes} B, all replaced {changed} B, answered {} B", encode(&answer).len());
    }

    /// The most a change can cost: a group of 50 all replaced, every proof good, the last one wrong (refused, so it can
    /// be sent again), and the same good. A measurement: run alone, in release.
    #[test]
    #[ignore = "a measurement"]
    fn the_largest_change_costs() {
        let hub = hub();
        let app = |group_size: usize| {
            crate::apps::app_of(crate::config::AppConfig { group_size, ..crate::config::AppConfig::for_tests("yo") })
        };
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x59; 32]));
        let other = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x5a; 32]));
        let ann = [1u8; 16];
        for size in [20usize, 50] {
            let app = app(size);
            let user = |i: usize| [(size + i) as u8; 16];
            let new = NewGroup {
                public_params: zkgroup::serialize(&secret.get_public_params()).into(),
                auth: auth(&hub, &ann, &secret),
                title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
                members: vec![keyed(&hub, &ann, [9; 32], &secret)],
            };
            let state = GroupState {
                revision: 1,
                title: new.title.clone(),
                members: (0..size)
                    .map(|i| match i {
                        0 => hub.new_member(&app, &secret.get_public_params(), &new.members[0], &[]).unwrap(),
                        _ => {
                            let member = keyed(&hub, &[0x80 + i as u8; 16], [9; 32], &secret);
                            hub.new_member(&app, &secret.get_public_params(), &member, &[]).unwrap()
                        }
                    })
                    .collect(),
            };
            let id = secret.get_group_identifier();
            let mut id = id;
            id[0] ^= size as u8;
            let made = encode(&state);
            hub.db.create_group("yo", &id, new.public_params.as_slice(), &made, 1).wait().unwrap();
            let mut actions: Vec<GroupAction> = (state.members[1..].iter())
                .map(|m| GroupAction { kind: api::ACTION_REMOVE, data: m.user.clone() })
                .collect();
            for i in 1..size {
                let member = keyed(&hub, &user(i), [9; 32], if i == size - 1 { &other } else { &secret });
                actions.push(GroupAction { kind: api::ACTION_ADD, data: encode(&member).into() });
            }
            let request = api::GroupRequest { auth: auth(&hub, &ann, &secret), revision: 2, actions };
            let bytes = encode(&request).len();
            let fetch = api::GroupRequest { auth: auth(&hub, &ann, &secret), revision: 0, actions: vec![] };
            let time = |request: &api::GroupRequest| {
                let start = std::time::Instant::now();
                let answer = hub.group_request(&app, &id, request).wait();
                (start.elapsed(), answer.map(|a| a.state.members.len()).map_err(|e| e.0))
            };
            let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
            println!("{size}: {bytes} B, load {}", load.trim());
            for _ in 0..5 {
                println!("  refused at the last proof {:?}; a fetch {:?}", time(&request), time(&fetch));
            }
            let mut good = request.clone();
            good.actions.last_mut().unwrap().data = encode(&keyed(&hub, &user(size - 1), [9; 32], &secret)).into();
            println!("  taken {:?}", time(&good));
        }
    }

    /// What a change may be is checked before any proof in it (each costs the hub a millisecond or more, and a refused
    /// request can be sent again and again): these carry proofs that do not hold (another group's), which alone would
    /// be `403`, and are `400` by their number, kind or the size they make.
    #[test]
    fn a_change_past_the_limits_is_refused_before_its_proofs() {
        let hub = hub();
        let app = |group_size: usize| {
            crate::apps::app_of(crate::config::AppConfig { group_size, ..crate::config::AppConfig::for_tests("yo") })
        };
        let small = app(3);
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x57; 32]));
        let other = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x58; 32]));
        let id = secret.get_group_identifier();
        let (ann, ben) = ([1u8; 16], [2u8; 16]);
        let new = |members| NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(&hub, &ann, &secret),
            title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
            members,
        };
        let foreign = keyed(&hub, &ann, [9; 32], &other);
        let mine = keyed(&hub, &ann, [9; 32], &secret);
        let refused = |new| hub.create_group(&small, &id, &new).wait().unwrap_err().0;
        assert_eq!(refused(new(vec![mine.clone(), foreign.clone()])), StatusCode::FORBIDDEN, "its proof is wrong");
        hub.create_group(&small, &id, &new(vec![mine, invited(&ben, &secret)])).wait().unwrap();
        let add = || GroupAction { kind: api::ACTION_ADD, data: oyip::encode(&foreign).into() };
        let key = || GroupAction { kind: api::ACTION_PROFILE_KEY, data: foreign.presentation.clone() };
        let title = || GroupAction {
            kind: api::ACTION_TITLE,
            data: secret.encrypt_blob_with_padding(random(), b"U", 31).into(),
        };
        let remove = |who: &UserId| GroupAction { kind: api::ACTION_REMOVE, data: invited(who, &secret).user };
        let status = |app: &Arc<App>, actions: Vec<GroupAction>| {
            let request = api::GroupRequest { auth: auth(&hub, &ann, &secret), revision: 2, actions };
            hub.group_request(app, &id, &request).wait().unwrap_err().0
        };
        let (bad, wrong) = (StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN);
        assert_eq!(status(&small, vec![add()]), wrong, "one that fits: its proof is read");
        let invite =
            |i: u8| GroupAction { kind: api::ACTION_ADD, data: oyip::encode(&invited(&[i; 16], &secret)).into() };
        assert_eq!(status(&small, vec![remove(&ben), title(), add(), invite(3)]), wrong, "one out, two in: fits");
        assert_eq!(status(&small, vec![add(), invite(3)]), bad, "too many members");
        assert_eq!(status(&small, vec![add(), invite(2)]), bad, "one twice");
        assert_eq!(status(&small, vec![add(), remove(&[7; 16])]), bad, "one not in it");
        assert_eq!(status(&small, vec![key()]), wrong);
        assert_eq!(status(&small, vec![key(), key()]), bad, "two keys");
        assert_eq!(status(&small, vec![title(), title()]), bad, "two titles");
        assert_eq!(status(&small, vec![add(), GroupAction { kind: 99, data: vec![].into() }]), bad, "no such action");
        // By the app's own limit, not the most the software takes.
        let nine = || (3..=10).fold(vec![add()], |actions, i| [actions, vec![invite(i)]].concat());
        assert_eq!(status(&small, nine()), bad);
        assert_eq!(status(&app(MAX_GROUP), nine()), wrong);
    }

    /// Audit G3: a member adds a `UuidCiphertext` that is no member of this group (one of another group's). The hub
    /// cannot tell (it never decrypts), keeps it, and endorses it as no one's; any member removes it by its bytes.
    #[test]
    fn an_entry_no_client_can_open_is_removed_by_its_bytes() {
        let hub = hub();
        let (ann, ben) = ([1u8; 16], [2u8; 16]);
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([7; 32]));
        let other = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([8; 32]));
        let id = secret.get_group_identifier();
        let new = NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth(&hub, &ann, &secret),
            title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
            members: vec![keyed(&hub, &ann, [9; 32], &secret), invited(&ben, &secret)],
        };
        hub.create_group(&hub.app("yo").unwrap(), &id, &new).wait().unwrap();
        let foreign = invited(&ben, &other).user;
        let add = api::GroupRequest {
            auth: auth(&hub, &ann, &secret),
            revision: 2,
            actions: vec![GroupAction { kind: api::ACTION_ADD, data: oyip::encode(&invited(&ben, &other)).into() }],
        };
        let answer = hub.group_request(&hub.app("yo").unwrap(), &id, &add).wait().expect("the hub keeps it");
        let unreadable: UuidCiphertext = zkgroup::deserialize(answer.state.members[2].user.as_slice()).unwrap();
        assert!(secret.decrypt_service_id(unreadable).is_err(), "no member's client can open it");
        let remove = api::GroupRequest {
            auth: auth(&hub, &ann, &secret),
            revision: 3,
            actions: vec![GroupAction { kind: api::ACTION_REMOVE, data: foreign }],
        };
        assert_eq!(
            hub.group_request(&hub.app("yo").unwrap(), &id, &remove).wait().unwrap().state.members.len(),
            2,
            "gone again"
        );
    }

    #[test]
    fn a_profile_key_credential_needs_the_key_behind_the_commitment() {
        let hub = hub();
        let ann = [1u8; 16];
        let public = test_public();
        let request = |key| {
            let context =
                public.create_profile_key_credential_request_context(random(), aci(&ann), ProfileKey::create(key));
            api::ProfileCredentialRequest { user_id: ann, request: zkgroup::serialize(&context.get_request()).into() }
        };
        assert_eq!(
            hub.profile_credential(&hub.app("yo").unwrap(), &request([5; 32])).unwrap_err().0,
            StatusCode::NOT_FOUND,
            "none told"
        );
        let commitment = ProfileKey::create([5; 32]).get_commitment(aci(&ann));
        hub.db.set_commitment_for_tests(&ann, &zkgroup::serialize(&commitment));
        assert!(hub.profile_credential(&hub.app("yo").unwrap(), &request([5; 32])).is_ok());
        assert_eq!(
            hub.profile_credential(&hub.app("yo").unwrap(), &request([6; 32])).unwrap_err().0,
            StatusCode::FORBIDDEN,
            "another key"
        );
    }

    /// Audit M1: group requests go anonymous (the zkgroup proof all that authorises them, spec 3.4), counted by
    /// address in the one anonymous bucket (spec 4.1); a signed one, as apps before send it, is still taken and
    /// counted by its device, and a signature that is there must hold.
    #[tokio::test]
    async fn group_requests_go_anonymous_and_anonymous_ones_count_by_address() {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use std::net::SocketAddr;
        use tower::ServiceExt;
        let limits = crate::config::Limits { anonymous_per_ip_minute: 3, ..crate::config::Limits::unlimited() };
        let hub = Hub::new(
            {
                let mut c = Config { limits: limits.clone(), ..Config::for_tests() };
                c.yo_mut().limits = limits;
                c
            },
            Arc::new(crate::push::Recorder::default()),
        )
        .unwrap();
        // Ann's device, registered, for the signed requests of apps before.
        let pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let auth_key: [u8; 32] = pair.public_key.public_key_bytes().try_into().unwrap();
        let ann = [1u8; 16];
        let device = crate::db::NewDevice {
            device_id: [1; 16],
            device_key: [1; 32],
            auth_key,
            registration_id: 1,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db.register("yo", b"ANN", "ANN", &ann, &[1; 32], &device, &prekeys, 10, None, 0).wait().unwrap();
        let send = |method: &str, path: String, body: Vec<u8>, ip: [u8; 4], signed: bool| {
            let mut request = Request::builder().method(method).uri(&path);
            if signed {
                let time = crate::now_ms();
                let message = oyip::net::request::to_be_signed(method, &path, time, &body);
                let signature = pair.private_key.calculate_signature(&message, &mut rand::rng()).unwrap();
                request = request
                    .header(oyip::net::request::HEADER_DEVICE, oyip::b64(&[1; 16]))
                    .header(oyip::net::request::HEADER_TIME, time.to_string())
                    .header(oyip::net::request::HEADER_SIGNATURE, oyip::b64(&signature));
            }
            let mut request = request.body(Body::from(body)).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 1))));
            let router = hub.inside();
            async move { router.oneshot(request).await.unwrap().status() }
        };
        let made = |key: u8| {
            let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([key; 32]));
            let new = NewGroup {
                public_params: zkgroup::serialize(&secret.get_public_params()).into(),
                auth: auth(&hub, &ann, &secret),
                title: secret.encrypt_blob_with_padding(random(), b"T", 31).into(),
                members: vec![keyed(&hub, &ann, [9; 32], &secret)],
            };
            (secret, oyip::encode(&new))
        };
        let (secret, body) = made(1);
        let path = api::group_path(&secret.get_group_identifier());
        let fetch =
            || oyip::encode(&api::GroupRequest { auth: auth(&hub, &ann, &secret), revision: 0, actions: vec![] });
        let ip = [192, 0, 2, 1];
        assert_eq!(send("PUT", path.clone(), body, ip, false).await, StatusCode::OK, "made, anonymously");
        for _ in 0..2 {
            assert_eq!(send("POST", path.clone(), fetch(), ip, false).await, StatusCode::OK);
        }
        assert_eq!(send("POST", path.clone(), fetch(), ip, false).await, StatusCode::TOO_MANY_REQUESTS, "by address");
        let (other, body) = made(2);
        let other_path = api::group_path(&other.get_group_identifier());
        assert_eq!(send("PUT", other_path.clone(), body.clone(), ip, false).await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(send("PUT", other_path, body, ip, true).await, StatusCode::OK, "signed: by the device");
        assert_eq!(send("POST", path.clone(), fetch(), [192, 0, 2, 2], false).await, StatusCode::OK, "another address");
        assert_eq!(send("POST", path.clone(), fetch(), ip, true).await, StatusCode::OK, "signed: not by address");
        // A signature there that does not hold: refused, not taken as anonymous.
        let mut forged = Request::post(&path)
            .header(oyip::net::request::HEADER_DEVICE, oyip::b64(&[1; 16]))
            .header(oyip::net::request::HEADER_TIME, crate::now_ms().to_string())
            .header(oyip::net::request::HEADER_SIGNATURE, oyip::b64(&[0u8; 64]))
            .body(Body::from(fetch()))
            .unwrap();
        forged.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 3], 1))));
        assert_eq!(hub.inside().oneshot(forged).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        // Not a member: the proof decides, as signed.
        let stranger = api::GroupRequest { auth: auth(&hub, &[2; 16], &secret), revision: 0, actions: vec![] };
        let status = send("POST", path.clone(), oyip::encode(&stranger), [192, 0, 2, 4], false).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Credentials: anonymous, counted by address.
        let context = test_public().create_profile_key_credential_request_context(
            random(),
            aci(&ann),
            ProfileKey::create([9; 32]),
        );
        let asked = oyip::encode(&api::ProfileCredentialRequest {
            user_id: ann,
            request: zkgroup::serialize(&context.get_request()).into(),
        });
        let ip = [192, 0, 2, 5];
        for _ in 0..3 {
            assert_eq!(send("POST", api::GROUP_CREDENTIAL.into(), asked.clone(), ip, false).await, StatusCode::OK);
        }
        let status = send("POST", api::GROUP_CREDENTIAL.into(), asked.clone(), ip, false).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(send("POST", api::GROUP_CREDENTIAL.into(), asked, ip, true).await, StatusCode::OK, "signed");
        hub.closing.send_replace(true);
    }
}
