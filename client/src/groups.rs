//! Groups (spec 3.4): a small part of Signal's Groups v2 with zkgroup. The hub keeps each group encrypted under its
//! master key with its revision and checks every request by zero-knowledge proof; members hold the key. A change is
//! one revision on (of two at once, the loser is made again on the winner). A Yo goes to each member over the
//! sessions, endorsed where the sender lacks a member's profile key, and names the revision so a member behind fetches.

use crate::line::is_closed;
use crate::state::{hex, unhex, Asked, Group, GroupCheck, HeldFrom};
use crate::AppContent;
use crate::{expect, refused, retryable, shown, user_bytes, Client, Error, Event, Message, Result};
use libsignal_protocol::{Aci, Pni};
use oyip::net::api::{self, status, GroupAction, GroupAnswer, NewMember};
use oyip::net::limits::MAX_BLOB_FETCHES;
use oyip::seal::control::Control;
use oyip::seal::control::{GroupKey, GroupTag, MAX_NAME_LEN};
use oyip::{decode, encode};
use zkgroup::auth::{AuthCredentialWithPni, AuthCredentialWithPniZkc, AuthCredentialWithPniZkcResponse};
use zkgroup::groups::{
    GroupMasterKey, GroupSecretParams, GroupSendEndorsement, GroupSendEndorsementsResponse, UuidCiphertext,
};
use zkgroup::profiles::{ExpiringProfileKeyCredentialResponse, ProfileKey};
use zkgroup::{ServerPublicParams, Timestamp, SECONDS_PER_DAY};

/// A group as the app shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    /// Its id (hex): its identifier at the hub.
    pub id: String,
    /// Empty while it is not fetched yet.
    pub name: String,
    /// Its members by user id (hex), this account among them while it is in.
    pub members: Vec<String>,
    pub revision: u32,
    /// This account is not in it (any more).
    pub left: bool,
    /// Joined: else someone not yet a contact added this account to it, a request (spec 3.4).
    pub accepted: bool,
}

/// A refusal for now only: `retryable`, a refused signature (`401`: clock off, a replay), a failed save, replaced.
pub(crate) fn not_now(error: &Error) -> bool {
    retryable(error) || matches!(error, Error::Refused(401) | Error::Save(_) | Error::Replaced)
}

/// The hub's word that this account is not in a group (any more): `403` no member, `404` ended (spec 3.4), as the hub
/// says it, with nothing more. With a body it is another refusal (`api::REFUSED_PROOF`, `api::REFUSED_APP`), or
/// something else's on the way (a proxy's page).
fn not_in(response: &crate::Response) -> bool {
    matches!(response.status, status::FORBIDDEN | status::NOT_FOUND) && response.body.is_empty()
}

/// Whether the hub may have done what was asked though this is no answer to it: none, or a failure of its own (`5xx`:
/// its "later" can come after the write). Not one that tells its clock: nothing was processed (spec 4.1).
fn unsure(answer: &Result<crate::Response>) -> bool {
    answer.as_ref().map_or(true, |r| r.status >= 500 && crate::ohttp::clock_told(r).is_none())
}

/// Groups this device keeps at most: a sender naming new group keys cannot fill it.
pub(crate) const MAX_GROUPS: usize = 256;
/// Group Yos held at once while their group is fetched (`State::group_held`), of all groups together. The next one is
/// taken in only once a group of theirs was fetched (`fetch_held`): until then it stays at the hub, not acknowledged.
const MAX_HELD: usize = 64;
/// Why a group Yo stays at the hub: `MAX_HELD` of them wait here.
const NO_ROOM: &str = "too many group Yos wait for their group";
/// How often a change is made again on what the hub has meanwhile (`409`) before it gives up.
const CHANGE_TRIES: usize = 4;
/// Endorsements are used until this long before they expire, then fetched anew.
const ENDORSED_MARGIN_S: u64 = 3600;
/// The own key into the groups after the hub refused its credential: a pause this long first, doubled each time.
const KEY_PAUSE_FIRST_MS: u64 = 60_000;
/// The longest pause.
const KEY_PAUSE_MAX_MS: u64 = 3_600_000;
/// How old a credential is before a `403` may be about it, and a new one is asked for.
const GROUP_AUTH_NEW_MS: u64 = 60_000;
/// The own credential from the hub that does not verify: paused as a refused one.
/// What waits for a group's endorsement the hub does not give, or refuses, is tried again this often (spec 3.4).
const UNENDORSED_RETRY_MS: u64 = 3_600_000;
/// It ends, told (`Event::NotSent`), when the hub says no after this long: an endorsement lives two days at most, so by
/// then every one was made anew.
pub(crate) const UNENDORSED_MS: u64 = 3 * 24 * 3_600_000;
const UNVERIFIED: Error = Error::Protocol("the own profile key credential does not verify");

fn secret(key: &GroupKey) -> GroupSecretParams {
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*key))
}

/// A group's id (hex): its identifier at the hub, from its key.
pub(crate) fn group_id_of(key: &GroupKey) -> String {
    hex(&secret(key).get_group_identifier())
}

fn key_of(group: &Group) -> Result<GroupKey> {
    unhex(&group.key).and_then(|k| k.try_into().ok()).ok_or(Error::Internal("a group key"))
}

fn aci(user: &str) -> Result<Aci> {
    Ok(Aci::from_uuid_bytes(user_bytes(user)?))
}

fn bad_answer() -> Error {
    Error::Protocol("a group answer")
}

/// The test hubs' public params (`api::TEST_ZK_SEED`), which test clients start with.
pub(crate) fn test_zk() -> Option<ServerPublicParams> {
    #[cfg(feature = "test-support")]
    {
        static PARAMS: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let bytes = PARAMS.get_or_init(|| {
            zkgroup::serialize(&zkgroup::ServerSecretParams::generate(api::TEST_ZK_SEED).get_public_params())
        });
        zkgroup::deserialize(bytes).ok()
    }
    #[cfg(not(feature = "test-support"))]
    None
}

/// What a change is to do, made again on the group as the hub has it after a `409`.
#[derive(Debug)]
enum Intent {
    Add(Vec<String>),
    Remove(Vec<String>),
    Rename(String),
    /// This account's own profile key into its entry (a yes to a request).
    Key,
    /// Entries no member can open out (`Group::unreadable`).
    Purge,
}

impl<C: AppContent> Client<C> {
    /// Pins the hub's zkgroup `ServerPublicParams` (spec 3.4); without them no group is made, changed or fetched.
    pub fn set_zk_params(&mut self, bytes: &[u8]) -> Result<()> {
        self.zk = Some(zkgroup::deserialize(bytes).map_err(|_| Error::Protocol("not ServerPublicParams"))?);
        Ok(())
    }

    fn zk(&self) -> Result<ServerPublicParams> {
        self.zk.clone().ok_or(Error::Protocol("no group params pinned for this hub"))
    }

    /// The groups this account is or was in (fetched at least once); with requests off (spec 3.3) none a stranger
    /// added it to and it said no yes to.
    pub fn groups(&self) -> Vec<GroupView> {
        self.state
            .groups
            .iter()
            .filter(|(_, g)| g.revision > 0 && (g.accepted || self.state.requests_open))
            .map(|(id, g)| GroupView {
                id: id.clone(),
                name: g.name.clone(),
                members: g.members.clone(),
                revision: g.revision,
                left: g.left,
                accepted: g.accepted,
            })
            .collect()
    }

    /// Makes a group of this account and `members` (user ids) at the hub and tells them; returns its id.
    pub fn create_group(&mut self, name: &str, members: &[String]) -> Result<(String, Vec<Event<C>>)> {
        let result = self.create_group_inner(name, members);
        self.finish_with(result)
    }

    fn create_group_inner(&mut self, name: &str, members: &[String]) -> Result<String> {
        let zk = self.zk()?;
        let me = self.state.user_id.clone();
        let mut others: Vec<String> = members.iter().map(|m| m.to_ascii_lowercase()).filter(|m| *m != me).collect();
        others.sort();
        others.dedup();
        for user in &others {
            user_bytes(user)?;
        }
        if others.len() + 1 > self.group_size {
            return Err(Error::GroupFull(self.group_size));
        }
        // Asked for before without an answer: the same one again, or there would be two.
        let same = |g: &&Group| g.revision == 0 && g.asked.is_some() && g.name == name && g.members == others;
        let before = self.state.groups.values().find(same).map(key_of).transpose()?;
        if before.is_none() && self.state.groups.len() >= MAX_GROUPS {
            return Err(Error::Protocol("too many groups"));
        }
        // The hub has this account's commitment (with its access key): its own entry goes in with its key.
        // In rounds that is done before (`shared::create_group`).
        if self.line.is_none() {
            match self.profile_keys() {
                Err(error) if !retryable(&error) => return Err(error),
                _ => {}
            }
        } else if let Some(key) = &before {
            // Asked for by an earlier round of this very step perhaps: looked for first, not made over and over.
            let id = hex(&secret(key).get_group_identifier());
            match self.fetch_group(&id) {
                Err(error) if not_now(&error) => return Err(error),
                _ if self.group(&id).is_ok() => {
                    self.storage_joined(&id);
                    return Ok(id);
                }
                _ => {}
            }
        }
        let key: GroupKey = before.unwrap_or_else(crate::identity::random);
        let secret = secret(&key);
        let id = secret.get_group_identifier();
        let auth = self.auth_presentation(&zk, &secret)?;
        let (mut new, mut waits) = (Vec::new(), Ok(()));
        for user in std::iter::once(&me).chain(&others) {
            match self.new_member(&zk, &secret, user) {
                Ok(member) => new.push(member),
                // Asked with the next.
                Err(error) if is_closed(&error) => waits = Err(error),
                Err(error) => return Err(error),
            }
        }
        waits?;
        let asked = (self.clock)();
        let body = encode(&api::NewGroup {
            public_params: zkgroup::serialize(&secret.get_public_params()).into(),
            auth: auth.into(),
            title: title(&secret, name)?.into(),
            members: new,
        });
        let path = api::group_path(&id);
        let id = hex(&id);
        let group = Group {
            key: hex(&key),
            name: name.to_owned(),
            members: others,
            accepted: true,
            asked: Some(Asked { revision: 1, at: asked, ..Default::default() }),
            ..Default::default()
        };
        self.atomic(|c| {
            c.state.groups.insert(id.clone(), group);
            c.command_made(&id);
            c.persist()
        })?;
        let answered = self.zk_request("PUT", &path, &body);
        let taken = answered.as_ref().is_ok_and(|r| r.status == status::CONFLICT);
        match answered {
            Ok(response) if response.status == status::OK => {
                let answer: GroupAnswer = decode(&response.body).map_err(|_| bad_answer())?;
                self.take_answer(&id, answer, asked)?;
            }
            // Made after all, by this request or (its id taken) by the one before: the hub has it then.
            answered if taken || unsure(&answered) => {
                let error = answered.map_or_else(|error| error, |r| refused(&r));
                if self.fetch_group(&id).is_err() {
                    return Err(error);
                }
                if self.group(&id).is_err() {
                    // Its id is taken for good: the next try makes another.
                    if taken {
                        self.state.groups.remove(&id);
                    }
                    return Err(error);
                }
            }
            // Not made: nothing to look for, but for one asked before without an answer.
            answered => {
                if before.is_none() {
                    self.state.groups.remove(&id);
                }
                return Err(answered.map_or_else(|error| error, |r| refused(&r)));
            }
        }
        // The account's other devices know it from the storage alone.
        self.storage_joined(&id);
        // In rounds one of its own (`shared::create_group`): made is made.
        if self.line.is_none() {
            self.tell_due(&id, None)?;
        }
        Ok(id)
    }

    /// The members of a group just made, or grown, told of it.
    pub(crate) fn tell_new(&mut self, id: &str) -> Result<()> {
        self.tell_due(id, None)
    }

    pub fn rename_group(&mut self, id: &str, name: &str) -> Result<Vec<Event<C>>> {
        let result = self.change(id, Intent::Rename(name.to_owned()));
        self.finish(result)
    }

    pub fn add_to_group(&mut self, id: &str, users: &[String]) -> Result<Vec<Event<C>>> {
        let users = users.iter().map(|u| u.to_ascii_lowercase()).collect();
        let result = self.change(id, Intent::Add(users));
        self.finish(result)
    }

    pub fn remove_from_group(&mut self, id: &str, users: &[String]) -> Result<Vec<Event<C>>> {
        let users = users.iter().map(|u| u.to_ascii_lowercase()).collect();
        let result = self.change(id, Intent::Remove(users));
        self.finish(result)
    }

    /// Leaves a group: the others are told, this account gets nothing of it any more.
    pub fn leave_group(&mut self, id: &str) -> Result<Vec<Event<C>>> {
        let me = self.state.user_id.clone();
        let result = self.change(id, Intent::Remove(vec![me]));
        self.finish(result)
    }

    /// Says yes to a group a stranger added this account to: its profile key goes to the hub entry and the members.
    pub fn accept_group(&mut self, id: &str) -> Result<Vec<Event<C>>> {
        let result = (|| {
            let group = self.state.groups.get_mut(id).ok_or(Error::Protocol("no such group"))?;
            group.accepted = true;
            let members = group.members.clone();
            self.profile_key_due(&members);
            // Joined in the account's storage too, saved with it.
            self.storage_joined(id);
            self.persist()?;
            // The hub has the commitment first, so the own entry's key can go in, at once.
            self.profile_keys()?;
            self.key_pause = (0, 0);
            self.key_groups()?;
            self.deliver()
        })();
        self.finish(result)
    }

    /// A Yo (with a photo or video or not) to a group this account is in.
    pub fn send_group(&mut self, id: &str, content: C) -> Result<Vec<Event<C>>> {
        let result = self.send_group_inner(id, content);
        self.finish_sent(result)
    }

    /// `send_group` split around its network step, as `send_begin`: with the group's endorsements fresh and a session
    /// with every member, the Yo is queued and saved and the deliveries are handed out. `None`, with nothing changed:
    /// `send_group` instead.
    pub fn send_group_begin(&mut self, id: &str, content: C) -> Option<crate::Deliveries> {
        if self.replaced.get() {
            return None;
        }
        if !shown(&content) {
            return None;
        }
        let group = self.group(id).ok()?;
        if group.endorsed_until < self.now_s() + ENDORSED_MARGIN_S || self.not_empty(&group).is_err() {
            return None;
        }
        let me = self.state.user_id.clone();
        let mut others = Vec::new();
        for member in group.members.iter().filter(|m| **m != me) {
            match self.state.contacts.get(member) {
                Some(contact) if contact.gone => continue,
                Some(contact) if !contact.devices.is_empty() && !self.no_session(member) => {}
                // A session to start first (`reach_all`, which asks the hub): `send_group`.
                _ => return None,
            }
            if self.endorsements_first(member) {
                return None;
            }
            others.push(member.clone());
        }
        let tag = GroupTag { key: key_of(&group).ok()?, revision: group.revision };
        self.atomic(|c| {
            c.queue(&others, Some(tag), content)?;
            for user in &others {
                c.encrypt_waiting(user); // its envelope in the same save
            }
            c.persist()
        })
        .ok()?;
        Some(self.deliveries().unwrap_or_else(|_| self.no_deliveries()))
    }

    /// Fetches a group photo or video is uploaded for: one per intended device (`MAX_BLOB_FETCHES` at most).
    pub fn group_media_fetches(&self, id: &str) -> Option<u32> {
        let group = self.state.groups.get(id).filter(|g| !g.left && g.revision > 0)?;
        let others: usize = group
            .members
            .iter()
            .filter(|m| **m != self.state.user_id)
            .filter(|m| !self.state.contacts.get(m).is_some_and(|c| c.gone))
            .map(|m| self.devices_of(m).len().max(1))
            .sum();
        Some((others as u32).clamp(1, MAX_BLOB_FETCHES))
    }

    /// Opens the sessions a group's photo or video needs and says for how many fetches to upload it.
    pub fn open_group(&mut self, id: &str) -> Result<(u32, Vec<Event<C>>)> {
        let result = self.want_group(id).and_then(|()| self.group(id)).and_then(|g| {
            self.not_empty(&g)?;
            self.reach_all(&g.members)?;
            // Somebody's devices not known for a `429`: an upload for too few fetches would miss some.
            let wait = self.held_until.lookups.saturating_sub(self.monotonic());
            let known = |m: &String| self.has_chat(m) || self.state.contacts.get(m).is_some_and(|c| c.gone);
            if wait > 0 && g.members.iter().any(|m| *m != self.state.user_id && !known(m)) {
                return Err(Error::Limited(wait));
            }
            Ok(self.group_media_fetches(id).unwrap_or(1))
        });
        self.finish_with(result)
    }

    /// For tests: how many deliveries the hub took on a group send endorsement alone (no profile key).
    pub fn endorsed_deliveries(&self) -> u64 {
        self.endorsed_sent
    }

    // ---- inside ----

    fn group(&self, id: &str) -> Result<Group> {
        self.state
            .groups
            .get(id)
            .filter(|g| !g.left && g.revision > 0)
            .cloned()
            .ok_or(Error::Protocol("not in this group"))
    }

    fn send_group_inner(&mut self, id: &str, content: C) -> Result<()> {
        if self.replaced.get() {
            return Err(Error::Replaced);
        }
        if !shown(&content) {
            return Err(Error::Protocol("not content for a group"));
        }
        self.want_group(id)?;
        let mut group = self.group(id)?;
        // Endorsements for the members, fresh: who has no profile key of theirs here still gets it sealed.
        if group.endorsed_until < self.now_s() + ENDORSED_MARGIN_S {
            match self.asking(|c| c.fetch_endorsements(id)) {
                // Too many requests: the Yo is taken and waits, the endorsements are fetched before it goes (`prepare`).
                Err(error) if crate::outbox::is_limit(&error) => {}
                fetched => fetched?,
            }
            group = self.group(id)?;
        }
        self.not_empty(&group)?;
        let others = self.reach_all(&group.members)?;
        let tag = GroupTag { key: key_of(&group)?, revision: group.revision };
        self.atomic(|c| {
            c.queue(&others, Some(tag), content)?;
            c.persist()
        })?;
        self.deliver_now()
    }

    /// A group of this account alone takes no Yo (`GroupEmpty`): the app offers to leave it.
    fn not_empty(&self, group: &Group) -> Result<()> {
        match group.members.iter().any(|m| *m != self.state.user_id) {
            true => Ok(()),
            false => Err(Error::GroupEmpty),
        }
    }

    fn now_s(&self) -> u64 {
        self.wall() / 1000
    }

    /// A group request (spec 3.4): unsigned, on the connection that names no account (`api::anonymous`); its zkgroup
    /// proof is all that authorises it, so the hub never learns which account is in which group.
    fn zk_request(&mut self, method: &str, path: &str, body: &[u8]) -> Result<crate::Response> {
        debug_assert!(api::anonymous(method, path));
        self.unsigned(method, path, &[], body)
    }

    /// An auth credential presentation for this group (today's credential, fetched once a day).
    fn auth_presentation(&mut self, zk: &ServerPublicParams, secret: &GroupSecretParams) -> Result<Vec<u8>> {
        if !self.group_auth_fresh() {
            let response = expect(self.signed("GET", api::GROUP_AUTH, &[])?, status::OK)?;
            let answer: api::GroupAuthCredential = decode(&response.body).map_err(|_| bad_answer())?;
            let issued: AuthCredentialWithPniZkcResponse =
                zkgroup::deserialize(answer.credential.as_slice()).map_err(|_| bad_answer())?;
            let user = user_bytes(&self.state.user_id)?;
            let credential: AuthCredentialWithPniZkc = issued
                .receive(
                    Aci::from_uuid_bytes(user),
                    Pni::from_uuid_bytes(user),
                    Timestamp::from_epoch_seconds(answer.redemption_s),
                    zk,
                )
                .map_err(|_| Error::Protocol("an auth credential that does not verify"))?;
            self.group_auth = Some(crate::GroupAuth { day: answer.redemption_s, at: self.monotonic(), credential });
        }
        let credential = self.group_auth.as_ref().expect("fetched above").credential.clone();
        let random = self.random_for(&[&zkgroup::serialize(&credential), &secret.get_group_identifier()]);
        Ok(zkgroup::serialize(&AuthCredentialWithPni::Zkc(credential).present(zk, secret, random)))
    }

    /// A member to add: with a profile key credential presentation if their key is held here, else invited by id.
    fn new_member(&mut self, zk: &ServerPublicParams, secret: &GroupSecretParams, user: &str) -> Result<NewMember> {
        let user_aci = aci(user)?;
        let key = match user == self.state.user_id {
            true => self.state.profile_key,
            false => self.state.contacts.get(user).and_then(|c| c.profile_key),
        };
        let invited = || NewMember {
            user: zkgroup::serialize(&secret.encrypt_service_id(user_aci.into())).into(),
            presentation: Vec::new().into(),
        };
        let Some(key) = key else { return Ok(invited()) };
        match self.presentation(zk, secret, user, key) {
            Ok(Some(presentation)) => Ok(NewMember { user: Vec::new().into(), presentation: presentation.into() }),
            // No commitment told, or another key than the one held here: invited.
            Ok(None) | Err(Error::Refused(status::NOT_FOUND | status::FORBIDDEN)) => Ok(invited()),
            Err(error) => Err(error),
        }
    }

    /// A profile key credential presentation for `user` holding `key` (spec 3.4): `None` one that does not verify;
    /// `Refused(404)` the hub has no commitment of theirs, `Refused(403)` another key's.
    fn presentation(
        &mut self,
        zk: &ServerPublicParams,
        secret: &GroupSecretParams,
        user: &str,
        key: [u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        let context = zk.create_profile_key_credential_request_context(
            self.random_for(&[b"profile", user.as_bytes(), &key]),
            aci(user)?,
            ProfileKey::create(key),
        );
        let body = encode(&api::ProfileCredentialRequest {
            user_id: user_bytes(user)?,
            request: zkgroup::serialize(&context.get_request()).into(),
        });
        let response = expect(self.zk_request("POST", api::GROUP_CREDENTIAL, &body)?, status::OK)?;
        let issued: ExpiringProfileKeyCredentialResponse =
            zkgroup::deserialize(&response.body).map_err(|_| bad_answer())?;
        let now = Timestamp::from_epoch_seconds(self.now_s());
        let Ok(credential) = zk.receive_expiring_profile_key_credential(&context, &issued, now) else {
            self.note("a profile key credential that does not verify".into());
            return Ok(None);
        };
        let presentation =
            zk.create_expiring_profile_key_credential_presentation(crate::identity::random(), *secret, credential);
        Ok(Some(zkgroup::serialize(&presentation)))
    }

    /// The group as the hub answered it, taken in: members and title decrypted, endorsements checked.
    /// `asked`: when the hub was asked for it.
    fn take_answer(&mut self, id: &str, answer: GroupAnswer, asked: u64) -> Result<()> {
        let zk = self.zk()?;
        let me = self.state.user_id.clone();
        let old = self.state.groups.get(id).cloned().ok_or(Error::Internal("a group"))?;
        let secret = secret(&key_of(&old)?);
        let decrypt = |bytes: &[u8]| -> Option<String> {
            let ciphertext: UuidCiphertext = zkgroup::deserialize(bytes).ok()?;
            let service = secret.decrypt_service_id(ciphertext).ok()?;
            let aci = Aci::try_from(service).ok()?;
            Some(hex(&aci.service_id_binary()))
        };
        // Each entry's user; one no member can open (a member added another group's ciphertext, the hub cannot tell)
        // is skipped, kept by its bytes to be removed (`purge`), and the group stays usable for everyone.
        let users: Vec<Option<String>> = answer.state.members.iter().map(|m| decrypt(m.user.as_slice())).collect();
        let mut members = Vec::new();
        let mut unreadable = Vec::new();
        let (mut keyed, mut added_by) = (false, String::new());
        for (member, user) in answer.state.members.iter().zip(&users) {
            let Some(user) = user.clone() else {
                unreadable.push(hex(member.user.as_slice()));
                continue;
            };
            if user == me {
                keyed = !member.profile_key.as_slice().is_empty();
                added_by = decrypt(member.added_by.as_slice()).unwrap_or_default();
            }
            members.push(user);
        }
        if !unreadable.is_empty() {
            self.note(format!("group: {} entries no member can open", unreadable.len()));
        }
        // Its name as a name may be (spec 3.4: 1 to 32 bytes, no control characters), else none.
        let name = secret
            .decrypt_blob_with_padding(answer.state.title.as_slice())
            .ok()
            .and_then(|t| String::from_utf8(t).ok())
            .filter(|name| name.len() <= MAX_NAME_LEN && !name.chars().any(char::is_control))
            .unwrap_or_default();
        // Endorsements (spec 3.4): for the members with their key in, as Signal's full members; a hub of before
        // endorsed every member. Each is checked against the entries it is for, and kept by their user.
        let mut endorsements = std::collections::BTreeMap::new();
        let mut endorsed_until = 0;
        if !answer.endorsements.as_slice().is_empty() {
            let entries: Vec<(Option<String>, UuidCiphertext, bool)> = answer
                .state
                .members
                .iter()
                .zip(&users)
                .filter_map(|(member, user)| {
                    let ciphertext = zkgroup::deserialize(member.user.as_slice()).ok()?;
                    Some((user.clone(), ciphertext, !member.profile_key.as_slice().is_empty()))
                })
                .collect();
            let now = Timestamp::from_epoch_seconds(self.now_s());
            let received = zkgroup::deserialize::<GroupSendEndorsementsResponse>(answer.endorsements.as_slice())
                .ok()
                .and_then(|response| {
                    let until = response.expiration().epoch_seconds();
                    let receive = |keyed_only: bool| {
                        let users: Vec<&(Option<String>, UuidCiphertext, bool)> =
                            entries.iter().filter(|(_, _, keyed)| *keyed || !keyed_only).collect();
                        let received = response
                            .clone()
                            .receive_with_ciphertexts(users.iter().map(|(_, c, _)| *c), now, &zk)
                            .ok()?;
                        Some(users.into_iter().map(|(user, _, _)| user.clone()).zip(received).collect::<Vec<_>>())
                    };
                    receive(true).or_else(|| receive(false)).map(|r| (until, r))
                });
            match received {
                Some((until, received)) => {
                    endorsed_until = until;
                    for (member, endorsement) in received {
                        if let Some(member) = member {
                            endorsements.insert(member, hex(&zkgroup::serialize(&endorsement.decompressed)));
                        }
                    }
                }
                None => self.note("group send endorsements that do not verify".into()),
            }
        }
        members.sort();
        let left = !members.contains(&me);
        // Joined (spec 3.4): once said yes to, until this account is out (leaving says no; added back by a stranger it
        // is a request again), or with its key in its entry, or added by itself or an accepted contact.
        let accepted = (old.accepted && !old.left && !left)
            || keyed
            || added_by == me
            || self.state.contacts.get(&added_by).is_some_and(|c| c.accepted && !c.blocked)
            // On another device.
            || (!left && self.stored_group_key(id).is_some());
        let revision = answer.state.revision;
        let changed = old.revision != revision || old.members != members || old.name != name || old.left != left;
        let joined = accepted && !left;
        // A change nobody told this device of (whoever made it could not, or not yet), found as the group was asked for
        // something else: the account's other devices may not know of it either. Told once: they find what was named.
        let found = old.revision > 0 && revision > old.named.max(old.revision) && old.asked.is_none() && !left;
        let found = found.then(|| key_of(&old)).transpose()?;
        // At the revision asked for, or past it: whoever was in the group before or is now is to be told. Not made so
        // far: looked at again later.
        let (mut untold, mut change) = (old.untold, old.asked);
        if change.as_ref().is_some_and(|c| revision >= c.revision) {
            change = None;
            untold.extend(old.members.iter().chain(&members).cloned());
            untold.sort();
            untold.dedup();
        }
        let known: Vec<String> = match old.revision {
            0 => self.state.contacts.keys().cloned().collect(),
            _ => old.members.clone(),
        };
        let out: Vec<String> = known.into_iter().filter(|m| left || !members.contains(m)).collect();
        self.members_out(id, &out, left);
        if !left {
            self.note_waiting_members(id, &members, accepted || self.state.requests_open);
        }
        let now = (self.clock)();
        let change = change.filter(|c| !c.over(now)).map(|c| Asked { looked_at: now, ..c });
        let group = Group {
            key: old.key,
            name,
            members: members.clone(),
            revision,
            left,
            accepted,
            keyed,
            // What the hub has now: a tag naming more than there is never makes the group fetched again and again.
            named: revision,
            unreadable: if left { Vec::new() } else { unreadable },
            endorsed_until: if left { 0 } else { endorsed_until },
            endorsements: if left { Default::default() } else { endorsements },
            restored: false,
            untold,
            asked: change,
            // Answered: settled, unless `store_group` says otherwise.
            check: GroupCheck { asked_at: old.check.asked_at, left_at: old.check.left_at, ..Default::default() },
        };
        if group.endorsed_until > self.now_s() + 60 {
            self.beside.endorse_none.remove(id);
        }
        self.state.groups.insert(id.to_owned(), group);
        if let Some(key) = found {
            self.queue_own(C::from_control(Control::Group(GroupTag { key, revision })))?;
        }
        // Its key into the account's storage, as Signal's: a new phone of this account fetches it at once.
        // One the person made here or is in already, found at the hub only now (the answer was lost): as said now.
        let stored = self.store_group(id, Some(asked));
        self.storage_cache.let_in |= stored && joined && (old.accepted || added_by == me);
        // Its members get this account's profile key, so their Yos to the group come as a contact's (spec 3.3). Not for
        // one from the storage when the key came from there too: the device that joined it gave it them.
        if joined && !(old.restored && self.state.profile_key_taken) {
            self.profile_key_due(&members);
        }
        // A group request with requests off is not shown (`groups`): nothing to tell the app of either.
        if changed && (accepted || self.state.requests_open) {
            self.push_event(Event::GroupChanged { group: id.to_owned() });
        }
        self.release_held(id);
        self.persist()
    }

    /// Yos held for this group: shown if the fetched group has their sender in it, else dropped; never a blocked one's,
    /// nor with requests off anyone's in a group not joined (spec 3.3).
    pub(crate) fn release_held(&mut self, id: &str) {
        let (theirs, rest): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.state.group_held).into_iter().partition(|(g, _)| g == id);
        self.state.group_held = rest;
        let (from, rest): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.state.held_from).into_iter().partition(|h| h.group == id);
        self.state.held_from = rest;
        let Some(group) = self.state.groups.get(id).cloned() else { return };
        for (_, event) in theirs {
            self.show_group_yo(&group, event, &from);
        }
    }

    /// The one place a group's Yo is shown, and so the one where its receipt is owed: to those of `from` that are its
    /// sender's devices. Whether it was shown.
    fn show_group_yo(&mut self, group: &Group, event: Event<C>, from: &[HeldFrom]) -> bool {
        let Event::GroupMessage { user, .. } = &event else { return false };
        let shown = !group.left
            && (group.members.contains(user) || self.was_member_in)
            && !self.blocked(user)
            && (group.accepted || self.state.requests_open);
        if !shown {
            return false;
        }
        // Only in a group joined, or to a contact: a request gets nothing back (spec 3.3), and not on a stateless
        // account (4.3).
        let answered = group.accepted || self.state.contacts.get(user).is_some_and(|c| c.accepted);
        if answered && !self.state.stateless {
            for held in from.iter().filter(|h| h.user == *user) {
                self.owe_receipt(user, &held.device, held.new_session, true);
            }
        }
        self.push_event(event);
        true
    }

    /// Whether today's auth credential is here already.
    fn group_auth_fresh(&self) -> bool {
        let now = self.now_s();
        self.group_auth.as_ref().is_some_and(|auth| now >= auth.day && now < auth.day + SECONDS_PER_DAY)
    }

    /// Fetches a group from the hub. No longer a member, or gone, by the hub's own word (`not_in`): left (one never
    /// fetched is forgotten). Any other failure leaves it as it is.
    pub(crate) fn fetch_group(&mut self, id: &str) -> Result<()> {
        let zk = self.zk()?;
        let group = self.state.groups.get(id).cloned().ok_or(Error::Internal("a group"))?;
        let secret = secret(&key_of(&group)?);
        let asked = (self.clock)();
        // After a change whose answer is missing, never from a copy that may be behind it.
        let fresh = group.asked.is_some();
        let mut response = self.ask_group(&zk, &secret, fresh)?;
        let mut asked = self.asked_at((0, asked)).1;
        // A copy from before the change a member told of (a change is told at once): asked of the newest, or that change
        // would not be looked for again (`Group::named`).
        let behind = |r: &crate::Response| {
            r.status == status::OK
                && decode::<GroupAnswer>(&r.body).is_ok_and(|a| a.state.revision < group.named.max(group.revision))
        };
        if !fresh && behind(&response) {
            response = self.ask_group(&zk, &secret, true)?;
            asked = self.asked_at((0, asked)).1;
        }
        match response.status {
            status::OK | status::CONFLICT => {
                let answer = decode(&response.body).map_err(|_| bad_answer());
                // To a member only: one that does not list this account is no answer, never "left".
                let answer = answer.and_then(|a| self.lists_me(&secret, &a)?.then_some(a).ok_or(bad_answer()));
                match answer.and_then(|answer| self.take_answer(id, answer, asked)) {
                    // One never fetched nor joined that cannot be read: forgotten, with its Yos held, so no stranger's
                    // group keeps their place. Named again, asked again.
                    Err(error) if group.revision == 0 && !group.accepted && !not_now(&error) => {
                        self.note(format!("group: {error}"));
                        self.out_of(id);
                        self.persist()
                    }
                    taken => taken,
                }
            }
            // Not made so far, a group being made (`create_group`): looked for again later.
            _ if not_in(&response) && self.still_making(id) => self.persist(),
            _ if not_in(&response) => {
                self.out_of(id);
                self.unstore_group(id);
                self.persist()
            }
            _ => Err(refused(&response)),
        }
    }

    /// Whether a group as the hub answers it has this account in it.
    fn lists_me(&self, secret: &GroupSecretParams, answer: &GroupAnswer) -> Result<bool> {
        let me = zkgroup::serialize(&secret.encrypt_service_id(aci(&self.state.user_id)?.into()));
        Ok(answer.state.members.iter().any(|m| m.user.as_slice() == me))
    }

    /// A member's fetch of a group (`GroupRequest` without actions). `fresh`: a node may answer that from a copy up to
    /// 2 s behind the others, but a change only from the newest (spec 3.4). So it is asked as a change to revision 0,
    /// which no group ever takes: every hub answers it `409` with the group as it is, and changes nothing.
    fn ask_group(
        &mut self,
        zk: &ServerPublicParams,
        secret: &GroupSecretParams,
        fresh: bool,
    ) -> Result<crate::Response> {
        let mut ask = || {
            let auth = self.auth_presentation(zk, secret)?;
            let none = GroupAction { kind: api::ACTION_TITLE, data: Vec::new().into() };
            let actions = if fresh { vec![none] } else { Vec::new() };
            let body = encode(&api::GroupRequest { auth: auth.into(), revision: 0, actions });
            // Changes nothing, so it is a question (`line`).
            let path = api::group_path(&secret.get_group_identifier());
            let response = self.on_line(true, "POST", &path, &[], &body)?;
            let taken = self.group_auth.as_ref().map_or(0, |auth| auth.at);
            let old = response.status == status::FORBIDDEN && self.monotonic() >= taken + GROUP_AUTH_NEW_MS;
            if old {
                self.group_auth = None;
            }
            Ok::<_, Error>((response, old))
        };
        // No member, or a credential the hub takes no more (a hub from before the body says `403` to both alike): asked
        // once more with a new one. Not after one just taken: many groups refused cost one, not one each.
        match ask()? {
            (_, true) => Ok(ask()?.0),
            (response, false) => Ok(response),
        }
    }

    /// A group used here (a Yo to it, a change, the app opening it) that only the account's storage knows: taken in as
    /// joined and fetched now. A new device fetches no group before it is used: an account in many groups links in
    /// one step (spec 4.3).
    pub(crate) fn want_group(&mut self, id: &str) -> Result<()> {
        if !self.state.groups.contains_key(id) {
            let Some(key) = self.stored_group_key(id) else { return Ok(()) };
            if self.state.groups.len() >= MAX_GROUPS {
                self.note("a group of the storage past the most kept".into());
                return Ok(());
            }
            let group = Group { key, accepted: true, restored: true, ..Default::default() };
            self.state.groups.insert(id.to_owned(), group);
        }
        match self.state.groups.get(id) {
            Some(group) if group.revision == 0 => self.fetch_group(id),
            _ => Ok(()),
        }
    }

    /// Fetches up to `limit` of the groups the storage holds and this device has not (`stored_groups`): an app's list
    /// after a link, a few at a time (a person is in few groups; a bot never asks).
    pub fn fetch_stored_groups(&mut self, limit: usize) -> Result<Vec<Event<C>>> {
        let ids: Vec<String> = self.stored_groups().into_iter().take(limit).collect();
        let result = ids.iter().try_for_each(|id| self.want_group(id));
        self.finish(result)
    }

    /// Fetches a group the storage holds (`stored_groups`) now, for the app to show it.
    pub fn fetch_stored_group(&mut self, id: &str) -> Result<Vec<Event<C>>> {
        let result = self.want_group(id);
        self.finish(result)
    }

    /// Whether a group asked for and not found at the hub may still come: noted as looked for.
    fn still_making(&mut self, id: &str) -> bool {
        let now = (self.clock)();
        let Some(group) = self.state.groups.get_mut(id).filter(|g| g.revision == 0) else { return false };
        let Some(asked) = group.asked.as_mut().filter(|a| !a.over(now)) else { return false };
        asked.looked_at = now;
        true
    }

    /// This account is not in the group (any more). A change it asked for may be why: whoever was in it is to be told
    /// then, that the group is at that revision (any way out makes one).
    pub(crate) fn out_of(&mut self, id: &str) {
        self.state.group_held.retain(|(g, _)| g != id);
        self.state.held_from.retain(|h| h.group != id);
        let members = self
            .state
            .groups
            .get(id)
            .filter(|g| g.revision > 0)
            .map(|g| g.members.clone())
            .unwrap_or_else(|| self.state.contacts.keys().cloned().collect());
        self.members_out(id, &members, true);
        let Some(group) = self.state.groups.get_mut(id) else { return };
        if group.revision == 0 {
            self.state.groups.remove(id);
            self.state.groups_forgotten = super::state::new_mark();
        } else {
            if let Some(asked) = group.asked.take() {
                group.revision = group.revision.max(asked.revision);
                group.untold.extend(group.members.iter().cloned());
                group.untold.sort();
                group.untold.dedup();
            }
            group.named = group.revision;
            group.accepted = false;
            group.endorsed_until = 0;
            group.endorsements.clear();
            group.unreadable.clear();
            let GroupCheck { asked_at, left_at, .. } = group.check;
            group.check = GroupCheck { asked_at, left_at, ..Default::default() };
            if !std::mem::replace(&mut group.left, true) {
                self.push_event(Event::GroupChanged { group: id.to_owned() });
            }
        }
    }

    /// Whether no more group Yos can be held (`MAX_HELD`).
    pub(crate) fn hold_full(&self) -> bool {
        self.state.group_held.len() >= MAX_HELD
    }

    /// Whether a message was not taken in for want of room (`group_yo`).
    pub(crate) fn no_room(error: &Error) -> bool {
        matches!(error, Error::Network(why) if why == NO_ROOM)
    }

    /// Fetches the groups the held Yos wait for, so they show and make room. A group the hub has no answer for now does
    /// not keep the others from it; without an answer, or with one to this device (too many requests, its signature), no
    /// other is asked.
    pub(crate) fn fetch_held(&mut self) -> Result<()> {
        // As `refresh_groups`: nothing can be fetched, so nothing is given up.
        if self.zk.is_none() {
            return Ok(());
        }
        let ids: std::collections::BTreeSet<String> = self.state.group_held.iter().map(|(id, _)| id.clone()).collect();
        let mut later = Ok(());
        for id in ids {
            match self.fetch_group(&id) {
                Ok(()) => {}
                Err(error) if not_now(&error) => {
                    let others = is_closed(&error)
                        || matches!(error, Error::Refused(s) if s != status::RATE_LIMITED && s != status::UNAUTHORIZED);
                    later = Err(error);
                    if !others {
                        break;
                    }
                }
                Err(error) => {
                    self.note(format!("group: {error}"));
                    self.fetch_refused(&id);
                }
            }
        }
        later
    }

    /// A group held Yos wait for, its fetch refused for good: what is held of it goes, or the inbox stops for it. One
    /// never fetched is forgotten; one this device is in stays (only the hub's word marks it left, `not_in`), paused.
    fn fetch_refused(&mut self, id: &str) {
        self.state.group_held.retain(|(g, _)| g != id);
        self.state.held_from.retain(|h| h.group != id);
        match self.state.groups.get(id).is_some_and(|g| g.revision > 0) {
            true => self.pause_fetch(id),
            false => self.out_of(id),
        }
    }

    /// No fetch of this group for a while, twice as long each time. Saved with the group: a process that lives for one
    /// push asks no sooner either.
    fn pause_fetch(&mut self, id: &str) {
        let now = (self.clock)();
        if let Some(group) = self.state.groups.get_mut(id) {
            group.check.pause = (group.check.pause * 2).clamp(KEY_PAUSE_FIRST_MS, KEY_PAUSE_MAX_MS);
            group.check.refused_at = now;
        }
    }

    /// Every group a message named a newer revision of (or never fetched) is fetched now. Not now: later.
    pub(crate) fn refresh_groups(&mut self) -> Result<()> {
        // No group params pinned (yet): nothing can be fetched, nothing is given up (a restored group waits for them).
        if self.zk.is_none() {
            return Ok(());
        }
        let now = (self.clock)();
        let due: Vec<String> = (self.state.groups.iter())
            .filter(|(_, g)| match &g.asked {
                Some(asked) if g.named <= g.revision => asked.due(now),
                _ => g.revision == 0 || g.named > g.revision,
            })
            .filter(|(_, g)| crate::passed(now, g.check.refused_at, g.check.pause))
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            match self.fetch_group(&id) {
                Ok(()) => {}
                // Asked with the next.
                Err(error) if is_closed(&error) => {}
                Err(error) if not_now(&error) => return Err(error),
                Err(error) => {
                    self.note(format!("group: {error}"));
                    self.pause_fetch(&id);
                    self.persist()?;
                }
            }
        }
        self.recheck_groups()?;
        // A change made here whose word to the members was cut off (`Group::untold`).
        let untold: Vec<String> =
            self.state.groups.iter().filter(|(_, g)| !g.untold.is_empty()).map(|(id, _)| id.clone()).collect();
        for id in &untold {
            match self.tell(id, None) {
                Err(error) if not_now(&error) => return Err(error),
                Err(error) => self.note(format!("group: {error}")),
                Ok(()) => {}
            }
        }
        self.purge_groups()?;
        self.key_groups()
    }

    /// The groups another device says otherwise of than this one, asked of the hub (`groups_to_check`): with each read
    /// of the storage, and again a minute later while the hub does not answer, or says "in it" too soon after a leave
    /// (`leave_stands`).
    pub(crate) fn recheck_groups(&mut self) -> Result<()> {
        // As `refresh_groups`: nothing can be fetched yet.
        if self.zk.is_none() {
            return Ok(());
        }
        let due = self.groups_to_check()?;
        for id in &due {
            match self.fetch_group(id) {
                Ok(()) => {}
                Err(error) if is_closed(&error) => {}
                // The hub's failure on one group (`5xx`) says nothing of the next.
                Err(error) if not_now(&error) && !matches!(error, Error::Refused(500..)) => return Err(error),
                Err(error) => self.note(format!("group: {error}")),
            }
        }
        Ok(())
    }

    /// The own entry's profile key into each group joined and not keyed yet, once the hub has the commitment: tried
    /// again after each read until the hub's answer has it keyed (also on a new phone, the group from the storage).
    /// The hub without the commitment (`404`: told before hubs kept them, or lost) is told the access key with it
    /// again, and the key tried once more; refused still (or `403`, another key's), it waits a pause that doubles up
    /// to an hour, not the next read.
    fn key_groups(&mut self) -> Result<()> {
        if !self.state.access_key_told || self.monotonic() < self.key_pause.0 {
            return Ok(());
        }
        let due: Vec<String> = (self.state.groups.iter())
            .filter(|(_, g)| g.accepted && !g.keyed && !g.left && g.revision > 0)
            .map(|(id, _)| id.clone())
            .collect();
        let mut told_again = false;
        for id in &due {
            let mut result = self.change(id, Intent::Key);
            if matches!(result, Err(Error::Refused(status::NOT_FOUND))) && !told_again {
                told_again = true;
                self.note("group key: the hub has no commitment, told again".into());
                self.key_told_anew();
                self.persist()?;
                // Its keys queued for contacts first (`deliver` false): then the hub is told in a later round.
                self.profile_keys_with(false)?;
                if !self.state.access_key_told {
                    return Ok(());
                }
                result = self.change(id, Intent::Key);
            }
            match result {
                Err(error) if not_now(&error) => return Err(error),
                // The own credential: the same for every group, none of the others gets it either.
                Err(error @ (Error::Refused(status::NOT_FOUND | status::FORBIDDEN) | UNVERIFIED)) => {
                    self.note(format!("group key: {error}"));
                    let pause = (self.key_pause.1 * 2).clamp(KEY_PAUSE_FIRST_MS, KEY_PAUSE_MAX_MS);
                    self.key_pause = (self.monotonic() + pause, pause);
                    return Ok(());
                }
                Err(error) => self.note(format!("group key: {error}")),
                Ok(()) => {}
            }
        }
        self.key_pause = (0, 0);
        Ok(())
    }

    /// Entries no member can open, removed from each group joined that has them (by their bytes: any member may
    /// remove any, spec 3.4); tried again after each read while they are there.
    fn purge_groups(&mut self) -> Result<()> {
        let due: Vec<String> = (self.state.groups.iter())
            .filter(|(_, g)| g.accepted && !g.left && g.revision > 0 && !g.unreadable.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            match self.change(&id, Intent::Purge) {
                Err(error) if not_now(&error) => return Err(error),
                Err(error) => self.note(format!("group purge: {error}")),
                Ok(()) => {}
            }
        }
        Ok(())
    }

    /// The group whose place at the hub `path` is.
    pub(crate) fn group_id_at(path: &str) -> Option<String> {
        oyip::unb64(path.strip_prefix(api::GROUPS)?.strip_prefix("/")?).ok().map(|id| hex(&id))
    }

    /// `refresh_groups`, whatever comes of it: noted, tried again after the next read.
    pub(crate) fn refresh_groups_quietly(&mut self) {
        // Never while a Yo waits for its group here, or members for the word of a change; but an extension that gets
        // nowhere shows the other Yos.
        let wanted = !self.state.group_held.is_empty() || self.state.groups.values().any(|g| !g.untold.is_empty());
        if (!wanted || self.line_out()) && self.puts_off() {
            return;
        }
        if let Err(error) = self.refresh_groups() {
            self.note(format!("groups later: {error}"));
        }
    }

    /// A group a message from `from` names: known from now on, its revision noted (fetched after the inbox,
    /// `refresh_groups`). One not a member as fetched names at most the next revision (a member added since may write
    /// first): whatever it claims, it makes the group fetched once.
    pub(crate) fn group_named(&mut self, tag: GroupTag, from: &str) -> Option<String> {
        let id = group_id_of(&tag.key);
        let full = self.state.groups.len() >= MAX_GROUPS;
        match self.state.groups.get_mut(&id) {
            Some(group) => {
                let member = group.revision == 0 || group.members.iter().any(|m| m == from);
                let named = if member { tag.revision } else { tag.revision.min(group.revision.saturating_add(1)) };
                // A change that is looked for already, or past that: what is on its way may be from before it, and it is
                // not said again (`Client::about`).
                if tag.revision > group.revision && group.named >= named {
                    self.state.groups_forgotten = super::state::new_mark();
                }
                group.named = group.named.max(named);
            }
            // A sender cannot fill this device with groups.
            None if full => {
                self.note("a group past the most kept".into());
                return None;
            }
            // One the account's storage has as joined (a new device): joined here too, not a request.
            None => {
                let restored = self.stored_group_key(&id).is_some_and(|key| key == hex(&tag.key));
                let group = Group {
                    key: hex(&tag.key),
                    named: tag.revision,
                    accepted: restored,
                    restored,
                    ..Default::default()
                };
                self.state.groups.insert(id.clone(), group);
            }
        }
        Some(id)
    }

    /// A Yo from `from` to a group: shown if they are a member; held while the group is fetched. No room to hold it:
    /// an error, "not now", so nothing of it stays here (no receipt either) and the hub keeps it (`receive_batch`).
    pub(crate) fn group_yo(
        &mut self,
        from: &str,
        device: &crate::Key,
        tag: GroupTag,
        sent_at_ms: u64,
        content: C,
    ) -> Result<()> {
        let Some(id) = self.group_named(tag, from) else { return Ok(()) };
        let group = self.state.groups[&id].clone();
        let current = group.revision > 0 && (group.revision >= tag.revision || self.was_member_in);
        if !current && self.hold_full() {
            // Without the app's group params no group is ever fetched or shown here: no reason to stop the inbox.
            if self.zk.is_none() {
                self.note("a group's Yo without group params, too many held".into());
                return Ok(());
            }
            return Err(Error::Network(NO_ROOM.into()));
        }
        let content = self.forget_keys(content);
        let event = Event::GroupMessage { group: id.clone(), user: from.to_owned(), sent_at_ms, content };
        let from =
            HeldFrom { group: id.clone(), user: from.to_owned(), device: *device, new_session: self.new_session };
        // Nobody out of the group by now is owed one.
        let answered = !self.came_once && !self.was_member_in;
        if !current {
            self.state.group_held.push((id, event));
            if answered && !self.state.held_from.contains(&from) {
                self.state.held_from.push(from);
            }
        } else if !self.show_group_yo(&group, event, if answered { std::slice::from_ref(&from) } else { &[] }) {
            self.note("a Yo to a group from no member".into());
        }
        Ok(())
    }

    /// A change at the hub as one revision on; on a `409`, made again on the hub's group. Everyone in it before and
    /// after is told (type 8). It is noted before it is sent (`Group::asked`): without an answer the hub's group says
    /// what became of it, now or with a later sync or change.
    fn change(&mut self, id: &str, intent: Intent) -> Result<()> {
        let zk = self.zk()?;
        let me = self.state.user_id.clone();
        self.want_group(id)?;
        let what = format!("{intent:?}");
        // The revision at which this very change may have been made already.
        let asked = self.state.groups.get(id).and_then(|g| g.asked.as_ref());
        let mut maybe_made = asked.filter(|a| a.what == what).map(|a| a.revision);
        let looked = asked.is_some();
        if self.state.groups.get(id).is_some_and(|g| g.named > g.revision || g.asked.is_some()) {
            self.fetch_group(id)?;
        }
        // Who goes is told under the endorsements from before (`tell`): fetched if out of date. Not now: without.
        let old = self.now_s() + 60;
        if matches!(intent, Intent::Remove(_)) && self.state.groups.get(id).is_some_and(|g| g.endorsed_until <= old) {
            match self.fetch_endorsements(id) {
                Err(error @ (Error::Save(_) | Error::Replaced)) => return Err(error),
                Err(error) => self.note(format!("endorsements: {error}")),
                Ok(()) => {}
            }
        }
        let leaving = matches!(&intent, Intent::Remove(users) if users.contains(&me));
        // In rounds that is one of its own (`shared::add_to_group`): made is made.
        let told_later = self.line.is_some() && matches!(intent, Intent::Add(_));
        let mut was_refused = false;
        // Whether the hub said how the group is now; for a purge or a key it need not: nothing the user waits for.
        let mut sure = looked || matches!(intent, Intent::Purge | Intent::Key);
        // The group as it was when the change was sent: under its endorsements who goes is told, however it is learned
        // that the change is made.
        let mut before: Option<Group> = None;
        for _ in 0..CHANGE_TRIES {
            // Out of it already (another device of this account was first, or a member removed it): as asked.
            if leaving && self.state.groups.get(id).is_some_and(|g| g.left) {
                return self.tell_due(id, before.as_ref());
            }
            let group = self.group(id)?;
            let secret = secret(&key_of(&group)?);
            let mut actions = Vec::new();
            let mut after = group.members.clone();
            // Entries no member can open go with any change of a member who has the group joined.
            if group.accepted {
                for bytes in group.unreadable.iter().filter_map(|b| unhex(b)) {
                    actions.push(GroupAction { kind: api::ACTION_REMOVE, data: bytes.into() });
                }
            }
            let cleaned = actions.len();
            match &intent {
                Intent::Purge => {}
                Intent::Add(users) => {
                    let mut waits = Ok(());
                    for user in users.iter().filter(|u| !group.members.contains(u)) {
                        match self.new_member(&zk, &secret, user) {
                            Ok(member) => {
                                actions.push(GroupAction { kind: api::ACTION_ADD, data: encode(&member).into() });
                                after.push(user.clone());
                            }
                            // Asked with the next.
                            Err(error) if is_closed(&error) => waits = Err(error),
                            Err(error) => return Err(error),
                        }
                    }
                    waits?;
                }
                Intent::Remove(users) => {
                    for user in users.iter().filter(|u| group.members.contains(u)) {
                        let ciphertext = secret.encrypt_service_id(aci(user)?.into());
                        actions.push(GroupAction {
                            kind: api::ACTION_REMOVE,
                            data: zkgroup::serialize(&ciphertext).into(),
                        });
                        after.retain(|m| m != user);
                    }
                }
                Intent::Rename(name) if *name != group.name => {
                    actions.push(GroupAction { kind: api::ACTION_TITLE, data: title(&secret, name)?.into() });
                }
                Intent::Rename(_) => {}
                // Refused (`404`, `403`): the caller's to handle (`key_groups`).
                Intent::Key if !group.keyed => {
                    let Some(key) = self.state.profile_key else { return Ok(()) };
                    let Some(presentation) = self.presentation(&zk, &secret, &me, key)? else { return Err(UNVERIFIED) };
                    actions.push(GroupAction { kind: api::ACTION_PROFILE_KEY, data: presentation.into() });
                }
                Intent::Key => {}
            }
            // Done already, as the group is known here: only if the hub says so too. Not every change is told (`tell`).
            if actions.is_empty() && sure {
                return if told_later { Ok(()) } else { self.tell_due(id, before.as_ref()) };
            }
            if actions.is_empty() {
                self.fetch_group(id)?;
                sure = true;
                continue;
            }
            // The group went on past it: made perhaps, and taken back by another member. Not made again over theirs;
            // whoever asks once more does so with the group as it is now.
            if actions.len() > cleaned && maybe_made.is_some_and(|made| group.revision > made) {
                self.tell_due(id, before.as_ref())?;
                return Err(Error::Protocol("the group changed meanwhile"));
            }
            maybe_made = maybe_made.filter(|made| group.revision < *made);
            if after.len() > self.group_size.max(group.members.len()) {
                return Err(Error::GroupFull(self.group_size));
            }
            let auth = self.auth_presentation(&zk, &secret)?;
            let revision = group.revision.checked_add(1).ok_or(Error::Protocol("a group's last revision"))?;
            let body = encode(&api::GroupRequest { auth: auth.into(), revision, actions });
            let asked = (self.clock)();
            let note = Asked { revision, what: what.clone(), at: asked, looked_at: 0 };
            self.atomic(|c| {
                if let Some(group) = c.state.groups.get_mut(id) {
                    group.asked = Some(note);
                }
                c.persist()
            })?;
            before = Some(group);
            let answered = self.zk_request("POST", &api::group_path(&secret.get_group_identifier()), &body);
            if unsure(&answered) {
                let looked = self.fetch_group(id);
                if looked.is_err() || self.state.groups.get(id).is_some_and(|g| g.asked.is_some()) {
                    return answered.and_then(|r| Err(refused(&r)));
                }
                (maybe_made, sure) = (Some(revision), true);
                continue;
            }
            let response = answered?;
            match response.status {
                status::OK => {
                    let answer: GroupAnswer = decode(&response.body).map_err(|_| bad_answer())?;
                    // As a fetch's: to a member only, but for the one that just left.
                    if !leaving && !self.lists_me(&secret, &answer)? {
                        return Err(bad_answer());
                    }
                    self.take_answer(id, answer, asked)?;
                    return if told_later { Ok(()) } else { self.tell_due(id, before.as_ref()) };
                }
                // Another change first: the group as it is now, and this one made again on it.
                // Without this account in it, removed meanwhile perhaps: a fetch says so.
                status::CONFLICT => {
                    let answer: GroupAnswer = decode(&response.body).map_err(|_| bad_answer())?;
                    match self.lists_me(&secret, &answer)? {
                        true => self.take_answer(id, answer, asked)?,
                        false => self.fetch_group(id)?,
                    }
                }
                // No member, or the change not taken, or a credential grown old: a fetch says which (out of it, the
                // next turn's `group` says so). Still in it: once more.
                status::FORBIDDEN | status::NOT_FOUND if !std::mem::replace(&mut was_refused, true) => {
                    // Not answered now: with a later sync (`refresh_groups`).
                    if let Some(group) = self.state.groups.get_mut(id) {
                        group.named = group.named.max(group.revision.saturating_add(1));
                    }
                    self.fetch_group(id)?;
                }
                // Not made: nothing to look for, but for one asked before without an answer.
                _ => {
                    if let Some(group) = self.state.groups.get_mut(id).filter(|_| maybe_made.is_none()) {
                        group.asked = None;
                    }
                    return Err(refused(&response));
                }
            }
        }
        Err(Error::Protocol("the group changed too often meanwhile"))
    }

    /// Tells whoever is due it, after a change that is made: it is done also if they cannot be told now. They are with
    /// a later sync (`refresh_groups`).
    fn tell_due(&mut self, id: &str, before: Option<&Group>) -> Result<()> {
        match self.state.groups.get(id).is_some_and(|g| !g.untold.is_empty()) {
            true => crate::outbox::queued(self.tell(id, before)),
            false => Ok(()),
        }
    }

    /// Tells the members due it (`Group::untold`), and this account's other devices, that the group is at its revision
    /// now. Only the device that made the change does; one told of it asks the hub (`refresh_groups`) and tells nobody.
    /// Between this account and who is not in it any more (one of them left) the hub endorses nothing now: that goes
    /// under the endorsement of the group `before` the change, and without one (after a restart, say), nor their key,
    /// not at all, never signed (spec 3.4).
    pub(crate) fn tell(&mut self, id: &str, before: Option<&Group>) -> Result<()> {
        let group = self.state.groups.get(id).cloned().ok_or(Error::Internal("a group"))?;
        let tag = GroupTag { key: key_of(&group)?, revision: group.revision };
        let mut parting = std::collections::BTreeMap::new();
        for user in group.untold.iter().filter(|u| **u != self.state.user_id) {
            if (group.left || !group.members.contains(user)) && self.group_send_token(user).is_none() {
                match before.and_then(|g| self.token_of(g, user)) {
                    None if self.has_key(user) => {}
                    token => _ = parting.insert(user.clone(), token),
                }
            }
        }
        // Who cannot be told is not asked the hub about either.
        let users: Vec<String> =
            group.untold.iter().filter(|user| parting.get(*user) != Some(&None)).cloned().collect();
        let reached = self.reach_all(&users)?;
        self.atomic(|c| {
            let first = c.state.next_seq; // the last one given
            c.queue(&reached, None, C::from_control(Control::Group(tag)))?;
            for item in c.state.outbox.iter_mut().filter(|item| item.seq > first) {
                item.parting = parting.get(&item.user).cloned().flatten();
            }
            c.queue_own(C::from_control(Control::Group(tag)))?;
            if let Some(group) = c.state.groups.get_mut(id) {
                group.untold.clear();
            }
            c.persist()
        })?;
        self.deliver_now()
    }

    /// A group send token for `user` from a shared group (spec 3.4), base64url: sealed without their profile key.
    pub(crate) fn group_send_token(&self, user: &str) -> Option<String> {
        self.state.groups.values().filter(|g| !g.left).find_map(|group| self.token_of(group, user))
    }

    /// `group_send_token` of one group, as it is or was before a change.
    fn token_of(&self, group: &Group, user: &str) -> Option<String> {
        full_token(group, self.endorsement_of(group, user)?)
    }

    fn endorsement_of(&self, group: &Group, user: &str) -> Option<GroupSendEndorsement> {
        if group.endorsed_until <= self.now_s() + 60 {
            return None;
        }
        zkgroup::deserialize(&unhex(group.endorsements.get(user)?)?).ok()
    }

    /// A group's endorsement of a member, if it is in date.
    pub(crate) fn endorsement(&self, id: &str, user: &str) -> Option<GroupSendEndorsement> {
        self.endorsement_of(self.state.groups.get(id).filter(|g| !g.left)?, user)
    }

    /// One group send token for exactly these members of a group (spec 3.4).
    pub(crate) fn token_for(&self, id: &str, users: &[&String]) -> Option<String> {
        let endorsements: Option<Vec<_>> = users.iter().map(|user| self.endorsement(id, user)).collect();
        full_token(self.state.groups.get(id)?, GroupSendEndorsement::combine(endorsements?))
    }

    /// The hub refused the group send token of the message `seq` to `user`: the endorsements are fetched anew before it
    /// goes again. Refused with new ones too, that message waits (`unendorsed`), no other.
    pub(crate) fn endorsement_refused(&mut self, seq: u64, user: &str) {
        if self.endorse_refused.get(&seq) == Some(&None) {
            self.endorse_refused.insert(seq, Some(self.monotonic() + UNENDORSED_RETRY_MS));
            return;
        }
        self.endorse_refused.insert(seq, None);
        for (_, group) in self.state.groups.iter_mut().filter(|(_, g)| g.endorsements.contains_key(user)) {
            group.endorsed_until = 0;
        }
    }

    /// Whether a message waits, the hub having refused it with two group send tokens: never signed instead.
    pub(crate) fn unendorsed(&self, seq: u64) -> bool {
        self.endorse_refused.get(&seq).copied().flatten().is_some_and(|until| until > self.monotonic())
    }

    /// Until when (`monotonic`) what waits for `user` is not tried for want of an endorsement the hub takes or gives.
    pub(crate) fn unendorsed_until(&self, user: &str) -> Option<u64> {
        let keyed = |user: &str| self.state.contacts.get(user).is_some_and(|c| c.profile_key.is_some());
        if self.endorse_refused.is_empty() && self.beside.endorse_none.is_empty() || keyed(user) {
            return None;
        }
        let item = self.state.outbox.iter().find(|item| item.user == user).filter(|item| !item.as_request)?;
        let refused = self.endorse_refused.get(&item.seq).copied().flatten();
        let until = refused.or_else(|| self.beside.endorse_none.get(&self.endorsement_due(item)?).copied());
        until.filter(|until| *until > self.monotonic())
    }

    /// The group whose endorsements a message waits for, whatever it is (the group's, a change of it, this account's key,
    /// a Yo or receipt to them alone): one group will do, one the hub is asked for now before one it gives none for.
    pub(crate) fn endorsement_due(&self, item: &crate::state::Outgoing) -> Option<String> {
        let groups = self.groups_due(item);
        groups.iter().find(|id| self.may_ask_endorsements(id)).or(groups.first()).map(|id| (*id).clone())
    }

    /// The groups joined whose endorsements, out of date, would let a message go: its user in them, their key not here.
    fn groups_due(&self, item: &crate::state::Outgoing) -> Vec<&String> {
        if item.user == self.state.user_id || item.as_request || item.parting.is_some() || self.sealable(&item.user) {
            return Vec::new();
        }
        self.stale_groups().filter(|(_, g)| g.members.contains(&item.user)).map(|(id, _)| id).collect()
    }

    /// A group to ask the hub for now, but for those `tried` already: something waits for its endorsements.
    pub(crate) fn endorsements_to_ask(&self, tried: &std::collections::BTreeSet<String>) -> Option<String> {
        let waits = self.state.outbox.iter().filter(|item| !self.unendorsed(item.seq));
        let once = self.state.sent_once.iter().map(|once| &once.group);
        let once = once.filter(|id| self.stale_groups().any(|(stale, _)| stale == *id));
        let mut groups = waits.flat_map(|item| self.groups_due(item)).chain(once);
        groups.find(|id| self.may_ask_endorsements(id) && !tried.contains(*id)).cloned()
    }

    /// Members a message waits for, without their key here and with the group's endorsements out of date, each with that
    /// group: nothing goes to them before `prepare` fetched it. By what is saved, so also after a restart.
    pub(crate) fn endorsements_due(&self) -> std::collections::BTreeMap<String, String> {
        let mut due = std::collections::BTreeMap::new();
        for item in &self.state.outbox {
            if !due.contains_key(&item.user) {
                if let Some(id) = self.endorsement_due(item) {
                    due.insert(item.user.clone(), id);
                }
            }
        }
        due
    }

    /// Whether what is sent to `user` now waits for a group's endorsements first, to be asked for now (`prepare`).
    pub(crate) fn endorsements_first(&self, user: &str) -> bool {
        !self.sealable(user)
            && self.stale_groups().any(|(id, g)| self.may_ask_endorsements(id) && g.members.iter().any(|m| m == user))
    }

    /// Whether what goes to `user` can be sealed: with their key, or a group's endorsement in date.
    pub(crate) fn sealable(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|c| c.profile_key.is_some()) || self.group_send_token(user).is_some()
    }

    /// Groups joined whose endorsements are out of date.
    fn stale_groups(&self) -> impl Iterator<Item = (&String, &Group)> {
        let old = self.now_s() + 60;
        self.state
            .groups
            .iter()
            .filter(move |(_, g)| g.accepted && !g.left && g.revision > 0 && g.endorsed_until <= old)
    }

    /// Whether the hub is asked for a group's endorsements now: not for a while after it gave none.
    pub(crate) fn may_ask_endorsements(&self, id: &str) -> bool {
        self.beside.endorse_none.get(id).is_none_or(|until| *until <= self.monotonic())
    }

    /// The group from the hub for its endorsements. An error: not now, they are still due. Refused for good, or an
    /// answer without any: what goes to its members waits, asked again in a while (`settle`).
    pub(crate) fn fetch_endorsements(&mut self, id: &str) -> Result<()> {
        // Its params come from the app after a start: until then it waits.
        if self.zk.is_none() {
            return Ok(());
        }
        match self.fetch_group(id) {
            Err(error) if not_now(&error) => return Err(error),
            Err(error) => self.note(format!("group: {error}")),
            Ok(()) => {}
        }
        let now = self.now_s();
        if self.state.groups.get(id).is_none_or(|g| g.endorsed_until <= now + 60) {
            // None now: what waits for them is not tried for a while, or ends.
            self.beside.endorse_none.insert(id.to_owned(), self.monotonic() + UNENDORSED_RETRY_MS);
            self.settle();
        }
        Ok(())
    }

    /// A session with each other member this device can reach (spec 3.1), without a chat of their own. One gone or
    /// without a device is left out (noted); one unreachable now fails the call, but after a `429` those not asked about
    /// are reached all the same: what is sent to them waits in the outbox, which asks once the hub takes requests.
    fn reach_all(&mut self, members: &[String]) -> Result<Vec<String>> {
        let mut reached = Vec::new();
        let me = self.state.user_id.clone();
        for member in members.iter().filter(|m| **m != me) {
            if self.state.contacts.get(member).is_some_and(|c| c.gone) {
                continue;
            }
            if !self.has_chat(member) && self.held_until.lookups <= self.monotonic() {
                let chat = self.state.contacts.get(member).is_some_and(|c| c.chat);
                match self.start_chat(&oyip::net::handle::Handle::user(&user_bytes(member)?)) {
                    Ok(_) => {}
                    Err(error) if crate::outbox::is_limit(&error) || is_closed(&error) => {}
                    Err(error) if not_now(&error) => return Err(error),
                    // A verified member's new key, not confirmed yet: theirs waits in the outbox until it is.
                    Err(Error::Unconfirmed) => {}
                    Err(error) => {
                        self.note(format!("group member: {error}"));
                        continue;
                    }
                }
                // A member is no friend for it: no chat of its own in the app.
                if let Some(contact) = self.state.contacts.get_mut(member) {
                    contact.chat = chat;
                }
            }
            reached.push(member.clone());
        }
        Ok(reached)
    }

    /// Queues the same content for each recipient.
    pub(crate) fn queue(&mut self, users: &[String], group: Option<GroupTag>, content: C) -> Result<()> {
        // Media already sent to some members (a lost answer, sent again) goes only to the rest (spec 3.2).
        let users: Vec<String> = match content.media() {
            Some(media) => {
                for user in users {
                    self.take_trail(user)?;
                }
                let in_group = group.as_ref().map(|g| &g.key);
                users.iter().filter(|user| !self.sent_media(user, &media.id, in_group)).cloned().collect()
            }
            _ => users.to_vec(),
        };
        if users.is_empty() {
            return Ok(());
        }
        if let Some(media) = content.media() {
            self.share_with(&media.id, &users, group.as_ref())?;
        }
        let sent_at_ms = self.next_sent_at();
        let keep = shown(&content);
        // A Yo to accepted contacts or joined members carries the profile key (spec 3.3); never to a request, nor to who
        // may be blocked on another device.
        let accepted = users.iter().all(|user| {
            self.blocks_known(user)
                && (self.in_joined_group(user)
                    || self.state.contacts.get(user).is_some_and(|c| c.accepted && !c.blocked))
        });
        let key = self.state.profile_key.filter(|_| accepted).map(|key| (key, self.state.profile_key_gen.max(1)));
        let transcript = group.is_none() && keep && users.len() == 1;
        // Not what goes along with it by itself: this account's key, a group's change.
        let asked = !matches!(content.control(), Some(Control::ProfileKey(_) | Control::Group(_)));
        let message = Message { sent_at_ms, group, content }.encode_with_key(key)?;
        let mut message = match group {
            Some(_) => self.saying_reads(message)?,
            None => message,
        };
        // Only what is written to it, not its changes.
        let written = group.filter(|_| asked && keep);
        if let Some(tag) = &written {
            message = self.with_chain(tag, message)?;
        }
        if transcript {
            self.queue_transcript(&users[0], message.clone())?;
        }
        let mut queued = Vec::new();
        for user in &users {
            self.enqueue(user, encode(&oyip::seal::envelope::Plain { to: None, content: message.clone().into() }));
            queued.push((user.clone(), self.state.next_seq));
            if asked {
                self.command_queued();
            }
            if keep {
                self.take_trail(user)?;
                if let Some(contact) = self.state.contacts.get_mut(user) {
                    contact.sent.push_back(message.clone());
                    contact.sent_devices.insert(sent_at_ms, Vec::new());
                    while contact.sent.len() > crate::KEPT_FOR_RESEND {
                        if let Some(old) = contact.sent.pop_front().and_then(|m| Message::<C>::decode(&m).ok()) {
                            contact.sent_devices.remove(&old.sent_at_ms);
                        }
                    }
                }
            }
        }
        match &written {
            Some(tag) => self.encrypt_once(tag, &message, &queued),
            None => Ok(()),
        }
    }

    /// Whether this is the word of a group's change to who is not in it with this account any more: never signed, that
    /// names the two (spec 3.4). By what it says, so also if a build before `Outgoing::parting` saved it.
    pub(crate) fn is_parting(&self, item: &crate::state::Outgoing) -> bool {
        let plain = oyip::decode::<oyip::seal::envelope::Plain>(&item.plain).ok().filter(|_| item.device.is_none());
        let message = plain.and_then(|plain| crate::Message::<C>::decode(plain.content.as_slice()).ok());
        message.is_some_and(|m| match m.content.control() {
            Some(Control::Group(tag)) => item.user != self.state.user_id && !self.both_in(Some(&tag), &item.user),
            _ => false,
        })
    }

    /// Whether this account and `user` are both in the group a message names (one of no group: yes).
    pub(crate) fn both_in(&self, tag: Option<&GroupTag>, user: &str) -> bool {
        tag.is_none_or(|tag| {
            self.state
                .groups
                .get(&group_id_of(&tag.key))
                .is_some_and(|g| !g.left && (user == self.state.user_id || g.members.iter().any(|m| m == user)))
        })
    }
}

fn full_token(group: &Group, endorsement: GroupSendEndorsement) -> Option<String> {
    let token = endorsement.to_token(secret(&key_of(group).ok()?));
    let full = token.into_full_token(Timestamp::from_epoch_seconds(group.endorsed_until));
    Some(oyip::b64(&zkgroup::serialize(&full)))
}

/// A group's name, encrypted under its key, padded to the longest a name may be.
fn title(secret: &GroupSecretParams, name: &str) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.chars().any(char::is_control) {
        return Err(Error::Protocol("a group's name: 1 to 32 bytes"));
    }
    Ok(secret.encrypt_blob_with_padding(crate::identity::random(), name.as_bytes(), (MAX_NAME_LEN - name.len()) as u32))
}

impl<C: AppContent> Client<C> {
    /// This account's profile key is to go to these users (all but itself), as members of a group it is in.
    pub(crate) fn profile_key_due(&mut self, users: &[String]) {
        for user in users.iter().filter(|u| **u != self.state.user_id) {
            let contact = self.state.contacts.entry(user.clone()).or_default();
            // Once per key: a group's every change need not send it again.
            if !contact.key_given {
                contact.key_due = true;
            }
        }
    }
}
