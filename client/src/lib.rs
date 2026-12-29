//! The Yo client core (oyip/SPEC.md): sessions, delivery and the outbox for iOS and Android; the platform supplies
//! HTTP and opens the local database.

/// Version of the client core.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!("oy");

mod aead;
pub mod app;
pub mod app_only;
mod asking;
pub mod backup;
#[cfg(feature = "ffi")]
pub mod bindings;
mod certificate;
mod contacts;
pub mod demo;
#[cfg(test)]
mod device_tests;
pub mod error;
mod gone;
mod group_keys;
pub mod group_size;
pub mod groups;
pub mod help;
mod hub;
pub mod identity;
mod kept_once;
#[cfg(test)]
mod kept_once_tests;
pub mod keychain;
mod late;
pub(crate) mod line;
pub mod link;
pub mod lists;
pub mod media;
pub mod migrations;
pub mod name_field;
pub mod net;
pub mod ohttp;
pub mod once;
mod outbox;
mod prekeys;
mod probe;
#[cfg(test)]
mod send_once_tests;
pub use probe::ProbeRequest;
#[cfg(test)]
mod receipt_tests;
pub mod receipts;
mod receive;
pub mod relay;
pub mod sealed;
pub mod security;
mod send_once;
pub mod services;
pub mod shared;
pub mod shared_media;
mod siblings;
pub mod signal;
pub mod state;
pub mod statedb;
pub mod storage;
#[cfg(any(test, feature = "test-support"))]
mod testing;
#[cfg(any(test, feature = "test-support"))]
pub use testing::places_left;
mod their_key;
use their_key::key_word;
pub mod timing;
pub mod vault;
#[cfg(any(test, feature = "test-support"))]
pub use testing::{Memory, Saved};

pub use app::{AppContent, Message};
pub use error::{Error, Result};
/// The account's item in the synced keychain (`keychain::Item`), by the name the apps know it.
pub use keychain::Item as SyncedItem;
pub use net::{Response, Transport};
pub use oyip::net::api::anonymous as anonymous_request;
pub use oyip::net::api::{
    Backup, OwnDevice, Push, SupportThread, BACKUP_VERSION, REPORT_ABUSE, REPORT_OTHER, REPORT_SPAM,
};
pub use oyip::seal::media::Media;
/// Usernames as the hub takes and compares them (spec 2.2), for the apps.
pub use oyip::{net::handle, unb64};

use identity::Key;
use libsignal_protocol::{
    extract_decryption_error_message_from_serialized_content, message_decrypt, message_encrypt, process_prekey_bundle,
    CiphertextMessage, CiphertextMessageType, DecryptionErrorMessage, DeviceId, IdentityKeyPair, PlaintextContent,
    PreKeyBundle, PreKeySignalMessage, ProtocolAddress, SignalMessage, SignalProtocolError, Timestamp,
};
use oyip::net::api::{self, status};
use oyip::net::handle::{same_name, Handle, KIND_USER, KIND_USERNAME};
use oyip::net::limits::{MAX_INBOX_FETCH, PREKEY_REFILL_BELOW, PREKEY_TARGET};
use oyip::net::request::{HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIME};
use oyip::seal::control::Control;
use oyip::seal::envelope::{ForDevice, Payload, Plain, KIND_MESSAGE, KIND_PLAINTEXT, KIND_PREKEY};
use oyip::{decode, encode, sha256, DeviceId as HubDeviceId, UserId};
use signal::Records;
use state::{hex, unhex, Contact, DecryptionError, DevicePayload, Ix, Outgoing, Registering, Slot, State};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

const OUTBOX_KEPT_MS: u64 = 30 * 24 * 3600 * 1000;
const OUTBOX_PER_RECIPIENT: usize = 1_000;
/// The signed prekey and the last resort Kyber prekey are replaced this often (spec 3.1)...
const ROTATE_EVERY_MS: u64 = 7 * 24 * 3600 * 1000;
/// ... and the ones replaced kept this long (wall clock): a session started with one may still wait at the hub.
const RETIRED_KEPT_MS: u64 = 31 * 24 * 3600 * 1000;
/// One-time prekeys of each kind kept: lookups that never lead to a message use them up at the hub (spec 3.1).
const ONE_TIME_KEPT: usize = 4 * PREKEY_TARGET as usize;
/// A saved signing time at most this far ahead of the clock is kept as the floor of the next (spec 4.1).
const SIGN_AHEAD_MS: u64 = 60 * 1000;
/// Session message hashes remembered against redelivery.
const SEEN: usize = 2000;
/// Messages kept per contact to resend when a decryption error names one, and decryption errors due at most (3.2).
const KEPT_FOR_RESEND: usize = signal::CHAIN_LENGTH as usize;

/// A new profile key (Signal's, zkgroup): 32 bytes, sent to contacts (spec 3.3).
fn new_profile_key() -> [u8; 32] {
    zkgroup::profiles::ProfileKey::generate(identity::random()).get_bytes()
}

/// The access key a profile key gives (Signal's unidentified access key): what a delivery shows in `Yo-Access`.
fn access_key(profile_key: &[u8; 32]) -> [u8; api::ACCESS_KEY_LEN] {
    zkgroup::profiles::ProfileKey::create(*profile_key).derive_access_key()
}

/// The trust roots a client starts with: none (an app pins its hub's, `set_trust_roots`); under tests, the test hubs'.
fn test_trust_roots() -> Vec<Key> {
    #[cfg(feature = "test-support")]
    {
        let private =
            libsignal_protocol::PrivateKey::deserialize(&oyip::seal::envelope::TEST_TRUST_ROOT).expect("a key");
        let public = private.public_key().expect("a key").public_key_bytes().try_into().expect("32 bytes");
        vec![public]
    }
    #[cfg(not(feature = "test-support"))]
    Vec::new()
}
/// How often payloads may make this device ask the hub for a user's devices (spec 3.2): so many at once, as when someone
/// signs in on two phones, then one more each time this has passed.
const ROSTER_ASK_EVERY_MS: u64 = 60 * 1000;
const ROSTER_ASKS: u64 = 3;
/// The pauses after such a lookup the hub gave no answer to, one after the other (`Client::ask_roster`); how they are
/// kept beside the lookups that count (`State::roster_asked`), by user and how many there were, and for how long after.
const UNANSWERED_MS: [u64; 5] = [2_000, 5_000, 10_000, 20_000, ROSTER_ASK_EVERY_MS];
const UNANSWERED: &str = "/unanswered/";
const UNANSWERED_KEPT_MS: u64 = 5 * ROSTER_ASK_EVERY_MS;
/// Lookups a day that unopened payloads may cause, by default: the rest of the hub's allowance (4.1) stays for the
/// app. A bot the hub does not limit raises it (`set_recovery_lookups_per_day`).
pub const RECOVERY_LOOKUPS_PER_DAY: u32 = 10;
/// Payloads parked for a lookup or a roster that could not be had yet (`State::deferred`), and their bytes. The hub was
/// told they are taken, so past it one is lost (`park`): what only a `429` keeps waiting stays at the hub instead
/// (`leaves`). Every open and save holds them all, at seven times their bytes at its peak: what the iOS notification
/// service has room for. As many as the bytes hold of a first message (about 2 KB).
const DEFERRED: usize = 512;
const DEFERRED_BYTES: usize = 1 << 20;
/// Lookups of unknown senders refused for so long, in so many different minutes and none answered between: what has no
/// room is dropped after all, and told (`take_missed`), so friends' messages behind it at the hub wait no longer. Of a
/// time further back than `REFUSED_KEPT_MS` nothing is said: the device was off.
const REFUSED_MS: u64 = 10 * 60 * 1000;
const REFUSED_TIMES: u32 = 3;
const REFUSED_KEPT_MS: u64 = 24 * HOUR_MS;
/// Names a contact is remembered by at most: the newest.
const HANDLES_KEPT: usize = 4;
/// Events a guest (the notification service) keeps for the app at most: bounds its state while the app is closed.
/// Past it the oldest Yos go (`bound_guest_events`), so the guest never stops reading.
pub const GUEST_EVENTS: usize = 2048;
/// Envelopes a guest (an extension with little memory, iOS's notification service) takes in before it saves and
/// acknowledges them, letting go of the sessions and contacts they used: its memory does not grow with what waits.
pub const GUEST_BATCH: usize = 25;
/// How often a registration whose answer did not come is tried again, with the same account key.
const REGISTER_TRIES: usize = 2;
/// How often a send updates its view of a user's device and tries again before it leaves the rest to the next call.
const DEVICE_ROUNDS: usize = 10;
/// A contact whose app is too old for sessions is asked about again at most this often (spec 3.1).
const OUTDATED_RETRY_MS: u64 = 3600 * 1000;

/// Errors that say "not now", not "never" (spec 3.2): no network, `429`, `426`, `507`, `5xx`.
pub fn retryable(error: &Error) -> bool {
    match error {
        Error::Network(_) | Error::Limited(_) | Error::InboxBusy | Error::Clock => true,
        Error::Refused(status) => {
            matches!(*status, status::RATE_LIMITED | status::UPGRADE_REQUIRED | status::INSUFFICIENT_STORAGE | 500..)
        }
        _ => false,
    }
}

/// For the apps: keep what they were doing and try again later (`retryable`, or a state that did not save).
pub fn retry_later(error: &Error) -> bool {
    retryable(error) || matches!(error, Error::Save(_))
}

/// What happened, for the app to show. `user` is the contact's user id (hex).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Event<C> {
    /// Someone wrote to this device for the first time.
    NewChat { user: String },
    /// A message: a Yo, with optional media.
    Message { user: String, sent_at_ms: u64, content: C },
    /// A contact's name.
    Profile { user: String, name: String },
    /// A contact's account key changed: a verification is reset and must be confirmed before sending (spec 2.3).
    IdentityChanged { user: String },
    /// A Yo (with a photo or video or not) from `user` to a group (id, hex): `groups()` describes it.
    GroupMessage { group: String, user: String, sent_at_ms: u64, content: C },
    /// A group came, changed (name, members) or was left: `groups()` has it as it is now.
    GroupChanged { group: String },
    /// The hub lists a device more for this account (`user`: its own id), as Signal tells of a newly linked one; not
    /// one in place of another, and never for a contact. For the app to show ("A new device was added").
    DeviceAdded { user: String },
    /// An app's storage field (`key`) changed, by app content as it came or by another device's storage; `user`: the
    /// key within it that changed (an object's), else empty. For the app to read it again.
    AppChanged { key: String, user: String },
    /// Another device of this account sent `content` to `user` (Signal's sent transcript): the thread shows it as
    /// sent ("Sent Yo!"), and the contact is accepted.
    Sent { user: String, sent_at_ms: u64, content: C },
    /// What the user sent to `user` (in a group: its id, hex) waited until its end and goes no more (spec 3.2): for the
    /// app to say on its row, once for each, with no reason, push or banner. Not of one that waited for a friend's key.
    NotSent { user: String, group: Option<String>, sent_at_ms: u64, content: C },
}

/// What waits in the outbox for one recipient in one conversation (`Client::outbox_view`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    /// The recipient's user id (hex).
    pub user: String,
    /// The group (id, hex) its messages are of; none: 1:1 (and keys, receipts, names).
    pub group: Option<String>,
    pub count: usize,
    pub reason: OutboxReason,
    /// Until when (this clock, ms) the hub holds it back (`RateLimited`), if it said.
    pub retry_at_ms: Option<u64>,
    /// It goes sealed: their key is here, or they are in a group with this account; without a sender certificate, or
    /// the group's endorsement, it waits for one. Else identified.
    pub sealed: bool,
    /// It goes as a request (spec 3.3): not `sealed`.
    pub request: bool,
}

/// Why something waits in the outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxReason {
    /// On its way to the hub now.
    Sending,
    /// It goes with the next delivery.
    Next,
    /// A request past its limit (`429`): until `retry_at_ms`, or until their key comes.
    RateLimited,
    /// Refused with their old key (`403`): after the next inbox read, with the new one. Or a group member's, whom the
    /// hub endorses to nobody now: with their key, or tried again at `retry_at_ms`.
    TheirKey,
    /// Their device is being asked of the hub (a new phone).
    Roster,
    /// Their inbox is full (`507`).
    InboxFull,
    /// No network, or the hub did not answer.
    Offline,
    /// Blocked here: it goes after an unblock.
    Blocked,
    /// Their key changed after a verification: it goes once confirmed.
    Unconfirmed,
    /// Their app is too old for sessions: it goes once updated.
    Outdated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactInfo {
    /// The user id (hex).
    pub user: String,
    /// How this device knows the contact: "CHRIS".
    pub handles: Vec<String>,
    pub name: Option<String>,
    pub verified: bool,
    /// Its account key matches the contact's own code (`Client::match_code`); not said once `verified`.
    pub code: bool,
    /// The key changed after verification: `confirm_identity` before sending.
    pub unconfirmed: bool,
    pub blocked: bool,
    /// The account is gone (deleted, or its name released): sending to it is `NotOnYo`.
    pub gone: bool,
    /// Its app is too old for sessions: what is sent to it waits until it is updated (`Error::Outdated`).
    pub outdated: bool,
    /// A contact said yes to, or one this account added or wrote to; else a request (spec 3.3).
    pub accepted: bool,
    /// Declares itself a bot, as the hub said last.
    pub bot: bool,
}

/// A session with one device of a contact, for the app to show (spec 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// The device's key (hex).
    pub device: String,
    /// A message can go to it now: a session made with PQXDH whose sending chain is good.
    pub usable: bool,
    /// Its message did not open here last: a decryption error is on its way (3.2).
    pub retrying: bool,
}

/// Where the state goes after every operation. A failed save stops the operation before anything leaves (3.2).
pub trait Store<C>: Send + Sync {
    fn save_state(&self, state: &State<C>, records: signal::Entries) -> std::result::Result<(), String>;

    /// `save_state` with libsignal's records as the client holds them: a store that keeps what it wrote last writes
    /// only those `records.changed()` names (`DbStore`), instead of a copy of them all each time.
    fn save_records(&self, state: &State<C>, records: &signal::Records) -> std::result::Result<(), String> {
        self.save_state(state, records.export().map_err(|e| e.to_string())?)
    }

    /// The database this store writes (`statedb::StateDb`'s address), if it is one: records read on demand
    /// (`signal::Records::backed`) are saved only there.
    fn backing_id(&self) -> Option<usize> {
        None
    }

    /// Which file it writes (`statedb::StateDb::file`), if it is one: a state found in another is a copy.
    fn file(&self) -> Option<String> {
        None
    }

    /// A contact's resend trail as saved, for a client that keeps it there (`Contact::trail_out`).
    fn trail(&self, _user: &str) -> std::result::Result<Option<crate::state::Trail>, String> {
        Ok(None)
    }

    /// The database, if this store's state may be read on demand from it (`StateDb::load_backed`: this process alone
    /// writes it, no guard around each access).
    fn backable(&self) -> Option<Arc<statedb::StateDb>> {
        None
    }
}

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The signed inbox request of a `sync`, sent without the client: see `Client::sync_begin`.
#[derive(Clone)]
pub struct InboxWait {
    transport: Arc<dyn Transport>,
    path: String,
    headers: Vec<(String, String)>,
    time: u64,
    /// A guest's new sender certificate, asked for beside it: a push's wake renews it (spec 4.1).
    certificate: Option<certificate::Beside>,
}

impl InboxWait {
    /// The long poll: blocks up to the wait the request asks for.
    pub fn send(&self) -> std::result::Result<Response, String> {
        let inbox = || self.transport.request("GET", &self.path, &self.headers, &[]);
        match &self.certificate {
            Some(beside) => beside.send(inbox),
            None => inbox(),
        }
    }
}

/// A single-use signed inbox acknowledgement of saved messages, sent without the client: see `Client::ack_begin`
/// and `Client::ack_end`. To retry after a failure or `401`, call `Client::ack_begin` anew so it gets a fresh
/// signature and timestamp.
pub struct InboxAck {
    transport: Arc<dyn Transport>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    ids: Vec<u64>,
}

impl InboxAck {
    /// Posts `POST /v1/inbox/ack` outside the client lock.
    pub fn send(&self) -> std::result::Result<Response, String> {
        self.transport.request("POST", api::INBOX_ACK, &self.headers, &self.body)
    }

    /// The inbox ids carried by this acknowledgement.
    pub fn ids(&self) -> &[u64] {
        &self.ids
    }
}

/// The word to the hub that this device knows of its missing messages, sent without the client: see
/// `Client::take_missed_begin`.
pub struct MissedWord {
    transport: Arc<dyn Transport>,
    headers: Vec<(String, String)>,
}

impl MissedWord {
    pub fn send(&self) -> std::result::Result<Response, String> {
        self.transport.request("DELETE", api::INBOX_MISSED, &self.headers, &[])
    }
}

/// A probe's inbox wait runs beside its sealed delivery, outside the caller's state lock.
pub struct Probe {
    pub began: std::time::Instant,
    user: String,
    ticket: [u8; 32],
    wait: InboxWait,
    response: std::sync::mpsc::Receiver<Option<Answer>>,
}

impl Probe {
    pub fn receive(self, timeout_ms: u64) -> Option<ProbeReply> {
        let remaining = std::time::Duration::from_millis(timeout_ms).saturating_sub(self.began.elapsed());
        let response = self.response.recv_timeout(remaining).ok()?;
        Some(ProbeReply { began: self.began, user: self.user, ticket: self.ticket, wait: self.wait, response })
    }
}

pub struct ProbeReply {
    pub began: std::time::Instant,
    user: String,
    ticket: [u8; 32],
    wait: InboxWait,
    response: Option<Answer>,
}

impl ProbeReply {
    /// Whether another fetch of this client had the reply and opened it: the probe is over, without a step more
    /// (`round_trip_probe_poll` would say so too, but waits for its turn on the client).
    pub fn answered(&self) -> bool {
        self.response.is_none()
    }
}

/// The signed lookup of `Client::whois_begin`, sent without the client.
pub struct Whois {
    transport: Arc<dyn Transport>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    me: String,
}

/// Who a name is, as the hub says (`Whois::ask`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The user id (hex).
    pub user: String,
    /// The username as its owner writes it.
    pub username: Option<String>,
    pub bot: bool,
    /// The account key the hub names, for `code_matches`.
    pub account_key: identity::Key,
}

impl Found {
    /// Whether the account key the hub names is the one a scanned code says (`Client::code_mark`, spec 2.3).
    pub fn code_matches(&self, mark: &str) -> bool {
        unhex(&self.user).is_some_and(|user| identity::code_mark(&user, &self.account_key) == mark)
    }
}

impl Whois {
    /// The user id, the username as its owner writes it and whether it is a bot; `NotOnYo`: nobody by that name.
    pub fn send(&self) -> Result<(String, Option<String>, bool)> {
        self.ask().map(|found| (found.user, found.username, found.bot))
    }

    /// `send` with the account key too.
    pub fn ask(&self) -> Result<Found> {
        let response =
            self.transport.request("POST", api::LOOKUP, &self.headers, &self.body).map_err(Error::Network)?;
        match response.status {
            status::OK => {}
            status::NOT_FOUND => return Err(Error::NoSuchAccount),
            _ => return Err(refused(&response)),
        }
        let api::LookupBot { named, bot } = api::LookupBot::read(&response.body)?;
        let user = hex(&named.found.user_id);
        if user == self.me {
            return Err(Error::Protocol("oneself"));
        }
        let account_key = named.found.account_key;
        Ok(Found { user, username: spelled(named.username), bot: bot == 1, account_key })
    }
}

/// A username the hub tells, if it is one.
fn spelled(username: Option<oyip::VLBytes>) -> Option<String> {
    username
        .and_then(|n| String::from_utf8(n.into()).ok())
        .filter(|n| oyip::net::handle::check_username_form(n).is_ok())
}

/// A request signed under the client and sent without it, so the client's lock is not held for the round trip.
#[derive(Clone)]
pub struct Request {
    transport: Arc<dyn Transport>,
    method: &'static str,
    path: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    /// The hub's status, whatever it is.
    pub fn status(&self) -> Result<u16> {
        Ok(self.response()?.status)
    }

    fn response(&self) -> Result<Response> {
        self.answer().map_err(Error::Network)
    }

    fn answer(&self) -> Answer {
        self.transport.request(self.method, self.path, &self.headers, &self.body)
    }
}

/// What `Client::send_end` leaves to do.
pub enum Sent<C> {
    /// More of the outbox to send without the client, then to end again.
    More(Deliveries),
    /// Done: the events, as `send` returns them.
    Done(Result<Vec<Event<C>>>),
}

/// An answer from the hub, or why there was none.
pub type Answer = std::result::Result<Response, String>;

/// A delivery the hub refused for good (3.2): the envelope is dropped, the user's next ones go on.
fn gone_for_good(status: u16) -> bool {
    matches!(status, status::NOT_FOUND | status::BAD_REQUEST | status::TOO_LARGE)
}

/// How long a `429` that names no time holds the deliveries sharing its limit (spec 4.1; the hub's bucket refills
/// evenly): not tried again with the next send or sync.
const LIMIT_WAIT_MS: u64 = 5_000;
/// How long a `429` to one of the outbox's session lookups holds them (a day's allowance, 4.1).
const LOOKUP_LIMIT_WAIT_MS: u64 = 60_000;

/// A delivery's answer that ends it: taken, refused for good, or a request the recipient refuses (spec 3.3).
fn settled(status: u16, item: &Delivery) -> bool {
    status == status::ACCEPTED
        || (status == status::FORBIDDEN && item.access.is_none() && !item.endorsed)
        || gone_for_good(status)
}

/// Envelopes on their way to the hub without the client: each must be ended with `Client::send_end`, even unsent.
pub struct Deliveries {
    transport: Arc<dyn Transport>,
    items: Vec<Delivery>,
    /// The user `send_begin` sent a message to.
    to: Option<String>,
    /// A new sender certificate asked for with them; its answer comes last (`send`).
    certificate: Option<Request>,
    /// Envelopes wait for that certificate: they go as soon as it is here.
    awaited: bool,
    /// How often in a row a device the hub named was taken in for them (`send_end`).
    again: usize,
    /// The last message queued when these were made (`Client::now_untold`).
    last_seq: u64,
    /// Its users are on their way as long as this is there (`Client::delivering`).
    _going: Arc<()>,
}

struct Delivery {
    /// The recipient's profile key whose access key it shows; none: a request (spec 3.3).
    access: Option<[u8; 32]>,
    /// This account's key, shown with one the friend may have had before: that key stays as it was.
    word: bool,
    /// Without the profile key, a group send token for the recipient instead (spec 3.4): a contact's as well.
    endorsed: bool,
    /// Sealed with this device's sender certificate; else identified and signed: a request, or an own device (spec 4.1).
    sealed: bool,
    seq: u64,
    user: String,
    path: String,
    headers: Vec<(String, String)>,
    envelope: Vec<u8>,
    /// One message for several accounts at once (`send_once`): each with its entry in the outbox, `user` the group.
    once: Vec<(String, u64)>,
}

/// Whether a queued message is this account's profile key (type 10).
fn is_key<C: AppContent>(item: &state::Outgoing) -> bool {
    key_word::<C>(item).is_some()
}

/// Takes out the `Event::NotSent` a build of before kept (`State::not_sent_ruled`): the wait for a friend's key ends
/// untold. Whether there was any.
fn drop_unruled<C: AppContent>(state: &mut State<C>) -> bool {
    let before = state.events.len() + state.handed.len();
    if !state.not_sent_ruled {
        state.events.retain(|e| !matches!(e, Event::NotSent { .. }));
        state.handed.retain(|e| !matches!(e, Event::NotSent { .. }));
    }
    state.events.len() + state.handed.len() < before
}

/// Whether a queued message is a receipt.
fn is_receipt<C: AppContent>(item: &state::Outgoing) -> bool {
    let plain = decode::<oyip::seal::envelope::Plain>(&item.plain).ok().filter(|_| item.device.is_none());
    let message = plain.and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok());
    message.is_some_and(|m| matches!(m.content.control(), Some(Control::Receipt)))
}

/// Sync copies and protocol traffic must never trigger a visible push.
fn urgent<C: AppContent>(plain: &[u8], control_or_own: bool) -> bool {
    !control_or_own
        && decode::<oyip::seal::envelope::Plain>(plain)
            .ok()
            .filter(|plain| plain.to.is_none())
            .and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok())
            .is_some_and(|m| shown(&m.content) && !matches!(m.content.control(), Some(Control::Group(_))))
}

/// What a `429` holds back (spec 4.1), by the limit the hub names in its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    /// A request's bucket (4.1), or a recipient's inbound bytes (4.1): this recipient only, for the ms named.
    Recipient(u64),
    /// The sender's address (or bytes): every delivery, for the ms named (else `LIMIT_WAIT_MS`).
    Address(u64),
    /// This device's signed requests: what goes signed, as long.
    Device(u64),
    /// Not named (an older hub, a limit without a body): everything, as long.
    All(u64),
}

fn limit_of(response: &Response) -> Option<Limit> {
    if response.status != status::RATE_LIMITED {
        return None;
    }
    if let Some(ms) = ohttp::limit_told(response) {
        return Some(Limit::Address(ms));
    }
    let body = std::str::from_utf8(&response.body).unwrap_or("");
    let mut words = body.split_whitespace();
    let named = |w: Option<&str>| w.and_then(|s| s.parse::<u64>().ok()).map(|s| s.clamp(1, 24 * 3600) * 1000);
    Some(match words.next() {
        Some("pair" | "new" | "recipient") => Limit::Recipient(named(words.next()).unwrap_or(60_000)),
        Some("ip" | "bytes") => Limit::Address(named(words.next()).unwrap_or(LIMIT_WAIT_MS)),
        Some("device") => Limit::Device(named(words.next()).unwrap_or(LIMIT_WAIT_MS)),
        _ => Limit::All(LIMIT_WAIT_MS),
    })
}

/// What a `429` holds back until when (`Client::monotonic`, ms; 0: nothing), by the limit it named (spec 4.1).
#[derive(Default, Clone, Copy)]
struct Held {
    /// Every delivery: the sender's address (`ip`, `bytes`) or a limit not named.
    deliveries: u64,
    /// What goes signed: this device's requests (`device`).
    signed: u64,
    /// The outbox's session lookups (`429` to a lookup: the device's day of them).
    lookups: u64,
}

/// The most threads one round of deliveries takes, this one included (`Deliveries::send`).
const DELIVERY_THREADS: usize = 8;

/// The limits a `429` of a round named so far, shared by its users' chains (`Deliveries::send`): a bit per limit.
#[derive(Default)]
struct Limits(std::sync::atomic::AtomicU8);

impl Limits {
    const ALL: u8 = 1;
    const ADDRESS: u8 = 2;
    const DEVICE: u8 = 4;

    fn hit(&self, limit: Limit) {
        let bit = match limit {
            Limit::All(_) => Self::ALL,
            Limit::Address(_) => Self::ADDRESS,
            Limit::Device(_) => Self::DEVICE,
            Limit::Recipient(_) => return,
        };
        self.0.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether a delivery (`signed` or sealed) waits for the next round.
    fn holds(&self, signed: bool) -> bool {
        let held = Self::ALL | Self::ADDRESS | if signed { Self::DEVICE } else { 0 };
        self.0.load(std::sync::atomic::Ordering::Relaxed) & held != 0
    }
}

impl Deliveries {
    /// Posts each user's envelopes in order, users in parallel. After one the hub did not take, that user's next are
    /// held (`None`) to keep their order; after a `429`, what shares its limit is held (4.1). The certificate asked for
    /// with them (`certificate`) is one answer more, the last.
    pub fn send(&self) -> Vec<Option<Answer>> {
        self.send_on(DELIVERY_THREADS)
    }

    /// `send` on at most so many threads, this one among them.
    pub(crate) fn send_on(&self, threads: usize) -> Vec<Option<Answer>> {
        let mut users: Vec<&str> = Vec::new();
        for item in &self.items {
            if !users.contains(&item.user.as_str()) {
                users.push(&item.user);
            }
        }
        let limits = Limits::default();
        let chain = |user: &str| -> Vec<(usize, Option<Answer>)> {
            let mut held = false;
            let mut answers = Vec::new();
            for (i, item) in self.items.iter().enumerate().filter(|(_, item)| item.user == user) {
                if held || limits.holds(!item.sealed) {
                    answers.push((i, None));
                    continue;
                }
                let answer = self.transport.request("POST", &item.path, &item.headers, &item.envelope);
                let status = answer.as_ref().map_or(0, |r| r.status);
                // A `429` holds back only what shares its limit (spec 4.1): a request's this recipient alone.
                if let Some(limit) = answer.as_ref().ok().and_then(limit_of) {
                    limits.hit(limit);
                }
                held = !settled(status, item);
                answers.push((i, Some(answer)));
            }
            answers
        };
        let mut answers: Vec<Option<Answer>> = (0..self.answers()).map(|_| None).collect();
        let jobs = users.len() + usize::from(self.certificate.is_some());
        // Users in parallel, but never a thread each: a bot's deliveries to thousands at once would take as many
        // threads, past what its process may have (a service's cgroup, spec 4.5), and a refused spawn ended it. At
        // most `DELIVERY_THREADS`, each taking the next user; one that cannot be started is not needed (this thread
        // works through what is left).
        // Each user's answers kept as soon as their chain ends; one whose chain fails (a panic) is left unanswered
        // (`None`: sent again later), nobody else.
        let next = std::sync::atomic::AtomicUsize::new(0);
        let kept = Mutex::new(Vec::new());
        let work = || loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let job = || match (users.get(i), &self.certificate) {
                (Some(user), _) => chain(user),
                (None, Some(ask)) => vec![(self.items.len(), Some(ask.answer()))],
                (None, None) => Vec::new(),
            };
            if i >= jobs {
                return;
            }
            if let Ok(answers) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
                kept.lock().unwrap_or_else(PoisonError::into_inner).push(answers);
            }
        };
        if jobs > 1 && threads > 1 {
            std::thread::scope(|scope| {
                let helpers: Vec<_> = (1..jobs.min(threads))
                    .map_while(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
                    .collect();
                work();
                for helper in helpers {
                    let _ = helper.join();
                }
            });
        } else {
            work();
        }
        let chains = kept.into_inner().unwrap_or_else(PoisonError::into_inner);
        for (i, answer) in chains.into_iter().flatten() {
            answers[i] = answer;
        }
        answers
    }

    pub fn is_empty(&self) -> bool {
        self.answers() == 0
    }

    /// How many answers `send` gives.
    fn answers(&self) -> usize {
        self.items.len() + usize::from(self.certificate.is_some())
    }
}

pub struct Client<C: AppContent> {
    transport: Arc<dyn Transport>,
    store: Option<(Arc<dyn Store<C>>, [u8; 32])>,
    records: Records,
    state: State<C>,
    /// What is known of `state` in memory only, taken back with it.
    beside: Beside<C>,
    clock: Clock,
    last_request_ms: u64,
    /// The signing time of the answer that set `prekeys.left` last: an older answer does not overwrite it.
    prekeys_known_ms: u64,
    dropped: u64,
    drop_reasons: Vec<String>,
    /// The caller's command whose step runs (`for_command`).
    command: Option<String>,
    /// Users whose envelopes are on their way to the hub (`deliveries`): nothing else to them goes meanwhile. Only as
    /// long as those deliveries are there (`Deliveries::going`): let go without an answer, however, they hold nobody.
    delivering: BTreeMap<String, std::sync::Weak<()>>,
    /// The hub's last answer to a delivery to each user (0: none came, no network): why theirs wait (`outbox_view`).
    last_answer: BTreeMap<String, u16>,
    /// What the hub refused for good (`400`, `413`) and was dropped, by user, until the send it was for answers it
    /// (`refused_send`): never "sent" for a Yo that went nowhere (Oy#2).
    refused_for_good: BTreeMap<String, u16>,
    /// A contact's deliveries the hub limits (`429 recipient`, their inbound bytes, 4.1), until when. Not saved.
    contact_wait: BTreeMap<String, u64>,
    /// The keys of before of a friend's this account's key was shown with (`word_key`), not taken: each once, then with
    /// the next try of the latest (`Contact::key_again`). And until when (`monotonic`) a `429` holds that word.
    word_tried: BTreeMap<String, (BTreeSet<[u8; 32]>, u64)>,
    /// The key used of each user the hub refused last, first and last when: one it refused only because it was not told
    /// of it yet goes first again (`later_key_first`), but not with each delivery. Not saved.
    later_refused: BTreeMap<String, ([u8; 32], u64, u64)>,
    /// Users whose session the hub had no answer for that will do, until when they are not looked up again: a lookup
    /// with every send and sync would spend the day's. Not saved.
    lookup_wait: BTreeMap<String, u64>,
    /// Until when (`monotonic`) a `429` holds every delivery (the address's limit), and what goes signed (the
    /// device's), and the session lookups the outbox makes (spec 4.1). Not saved: a restart tries once more.
    held_until: Held,
    /// Messages (`Outgoing::seq`) whose group send token the hub refused; a fresh one too: until when (`monotonic`) it
    /// is not tried again. Apart from `Outgoing::refused`, a profile key's. Not saved: a restart tries once more. The
    /// hub's answer, not of the state: a step taken back does not take it back.
    endorse_refused: BTreeMap<u64, Option<u64>>,
    /// Keys of photos and videos received are forgotten before anything is kept (a bot that never opens them).
    media_keys_forgotten: bool,
    /// Envelopes may use `envelope::SMALL` (`set_small_envelopes`).
    small_envelopes: bool,
    /// A guest: the events it receives stay for the app; how many it has returned already.
    guest_events: Option<usize>,
    /// The last sync of a guest left envelopes at the hub (`inbox_more`).
    guest_more: bool,
    /// Every sync hands out one full answer at a time (`receive_in_parts`).
    in_parts: bool,
    /// A guest's answer was not taken in to its end, or was a full one (`sync_end` makes `guest_more` of it).
    guest_left: bool,
    /// Nothing new of the last inbox answer could be taken: it stays at the hub, for no lookup is to be had now and there
    /// is no room to park it (`receive::leaves`).
    all_left: bool,
    /// Inbox ids taken while a `429` holds lookups, of answers of which something stayed at the hub: they come again
    /// beside it until the hub has the acknowledgement, and are nothing new.
    taken_ids: BTreeSet<u64>,
    /// Whether the hub just answered who an unknown sender is, or refused with a `429` (`sender`, for `receive`).
    sender_told: Option<bool>,
    /// The hub said that messages for this device were left out (`take_missed`), and when the app was told last.
    missed: bool,
    missed_told: Option<u64>,
    /// When a guest begins no more requests (`read_inbox_for`).
    guest_until: Option<std::time::Instant>,
    /// Payloads parked while an inbox answer is received, out of the state (`receive::inbox_batch`): in every save.
    parked: std::collections::VecDeque<Vec<u8>>,
    /// Account keys the hub was asked about for an inbox answer (its hash), what it told taken in.
    refreshed: (Key, BTreeSet<Key>),
    /// The devices the last lookup said were removed, and when: taken in with their list (`gone`).
    removed_told: Vec<(String, api::RemovedDevice)>,
    /// What was told of devices never seen listed here, asked after since this process began (`late`).
    late_told: Vec<late::Told>,
    /// Inbox ids saved and handed out, not yet acknowledged at the hub. Lost with the process, they come again.
    unacked: Vec<u64>,
    /// The ids a probe acknowledges beside its poll, there while that request is on its way (`acknowledge_beside`).
    probe_ack: Option<(Vec<u64>, std::sync::Weak<()>)>,
    /// Users this process asked the hub the name of (a contact known without one: a group's member), once each.
    names_asked: BTreeSet<String>,
    /// Inbox ids received and not yet handed out: acknowledged only once their events are saved and handed over.
    received_ids: Vec<u64>,
    /// `sync_end_unsaved` under way: `finish` hands the events out without saving; `save_handed` saves them.
    hand_unsaved: bool,
    /// The inbox item being received (`inbox_batch`), and the inbox id each message of this process came in
    /// (by sender and `sent_at`, the latest 4096): a service on a mesh claims with it (Oy spec 4.5). In memory only.
    receiving: Option<u64>,
    /// When the hub took it.
    received_ms: Option<u64>,
    inbox_ids: std::collections::VecDeque<((String, u64), u64)>,
    /// What it handed out is not saved yet.
    handed_pending: bool,
    /// `sync_end` received: the work after it waits for `after_sync` or the next `sync_begin`.
    after_due: bool,
    /// Why the storage was not read after a new key (`told_last`): not asked again in the same look.
    not_read: Option<Error>,
    /// The hub said just now that this device is still listed (`ask_listed`): for the next `deliveries` alone.
    listed: bool,
    /// Until when (`monotonic`) that is not asked again, for it had no answer.
    listed_pause: u64,
    /// The outbox is the caller's in every step (`leave_outbox`), and whether something is to go.
    leaves_outbox: Option<bool>,
    /// Deliveries of this step go one by one on its thread (`deliver_here`).
    delivers_here: bool,
    /// For tests (`answers_are_old_for_tests`).
    answers_for: u64,
    /// Whoever asks for the inbox without the lock (`line`): the hub takes only so many of a device at once.
    inbox_turn: Arc<Mutex<()>>,
    /// Whose fetch asks who unknown senders are (`shared::rounds`).
    asking_turn: Arc<asking::Asking>,
    /// Until when it is not asked again, for it had too many (`Error::InboxBusy`).
    inbox_busy_until: u64,
    /// In how many steps in a row work was put off, and since when (`line`).
    put_off: Option<(u32, u64)>,
    /// Once a signed inbox response says this device is revoked, no further sends leave.
    replaced: std::cell::Cell<bool>,
    /// The hub said why with its 410: removed as dormant beside a device in use (`inactive`, Oy spec 2.1).
    removed_inactive: std::cell::Cell<bool>,
    /// Wakes a waiting `Probe::receive` when another inbox fetch processes its reply.
    probe_wake: Option<(String, [u8; 32], std::sync::mpsc::Sender<Option<Answer>>)>,
    /// The network and app an account identity is bound to (spec 2.6, `set_vault_scope`): none, no vault.
    vault_scope: Option<vault::VaultScope>,
    /// The door this device is coming in through, while it registers (`register_through_door`): in memory only.
    joining: Option<oyip::seal::vault::DoorSecret>,
    /// How a migration to the vault ended, until the operator is told (`report_migration`).
    migration_ended: Option<(u8, String)>,
    /// This device is just coming into a vault (by a door or a link): it held none in the dry run (`enforce_vault`), and
    /// reads no storage before the vault is open (`finish_registration`). In memory only.
    coming_in: bool,
    /// The most members a group may grow to (`set_group_size`). In memory.
    group_size: usize,
    /// When messages between two people, and those of groups, get a receipt (`set_receipts`). In memory.
    receipts: (receipts::Receipts, receipts::Receipts),
    /// The message being taken in started its session anew (`KIND_PREKEY`).
    new_session: bool,
    /// What is read now came encrypted once for its group: over no session, so none is answered for it.
    came_once: bool,
    /// Its sender was a member of the group here when it arrived.
    was_member_in: bool,
    /// A test network's build: a vault the hub no longer has is made again (`allow_vault_remake`). Off: never.
    vault_remake: bool,
    /// What the storage keeps in memory beside the state (`storage::Cache`).
    storage_cache: storage::Cache,
    /// Sender-certificate trust roots (spec 4.1): none, nothing sealed opens or is sent.
    trust_roots: Vec<Key>,
    /// Lookups a day that unopened payloads may cause (`RECOVERY_LOOKUPS_PER_DAY`).
    recovery_lookups_per_day: u32,
    /// Asking for a sender certificate: when last, and what came (spec 4.1). What the hub was asked, not of the state: a
    /// step taken back does not make it ask again.
    asked: certificate::Asked,
    /// How far this device's clock is off (tests: a phone set to the wrong time); the signing time is wall time plus
    /// it.
    skew_ms: i64,
    /// How far the hub's clock is from this device's, as its last `401` for a time outside its window told (spec
    /// 4.1): signing times and the times of messages sent are corrected by it. In memory: each process learns it.
    hub_offset_ms: std::cell::Cell<i64>,
    /// Time passed in tests beyond the monotonic clock's (`pass_time_for_tests`).
    passed_ms: u64,
    /// How many receives fail once done, taken back whole (`fail_receives_for_tests`).
    #[cfg(any(test, feature = "test-support"))]
    failing_receives: usize,
    /// As a build that does not read a group's messages encrypted once: it never says so, and keeps no key.
    #[cfg(any(test, feature = "test-support"))]
    says_no_reads: bool,
    /// `send_once::LEAST`, or what a test with a small group says.
    #[cfg(any(test, feature = "test-support"))]
    least_at_once: usize,
    /// The hub's zkgroup public params the app pins (spec 3.4, `set_zk_params`): none, no groups.
    zk: Option<zkgroup::ServerPublicParams>,
    /// Today's group auth credential, for the day it is (seconds), fetched once a day.
    group_auth: Option<GroupAuth>,
    /// The own key into the groups waits until then (wall ms), after the hub refused its credential, and the pause
    /// it waited (`key_groups`); in memory, a restart tries at once.
    key_pause: (u64, u64),
    /// The vault is not asked until then (`monotonic`) for own devices the signed roster does not list, and the pause
    /// it waited (`ask_vault_for_unlisted`); in memory, a restart asks at once.
    vault_pause: (u64, u64),
    /// No vault step within a sync until then (`monotonic`, `vault_step_quietly`).
    vault_step_at: u64,
    /// Deliveries the hub took on a group send endorsement alone (`endorsed_deliveries`).
    endorsed_sent: u64,
    /// Transactions open (`atomic`), and a save asked for inside one, made once the outermost stands (records read on
    /// demand: a rollback never goes back over a save, which would have to take back what stayed in the database).
    atomic_depth: usize,
    /// A step runs in rounds behind a lock, its questions to the hub noted, not asked (`line`), and the client as it is
    /// put back when one lacks an answer.
    line: Option<Box<line::Line>>,
    before: Option<Box<line::Before<C>>>,
    /// Counts the saves, and the states read from the database: whether somebody changed it between two rounds.
    saves: u64,
}

/// What the client holds in memory only that says something of `state`: what is waited for, taken in, handed over or
/// saved of it. `atomic` puts it back with the state, else it would tell of what never was. Everything of that kind
/// belongs here. The other fields of `Client` stay as they are through a rollback, on purpose: what the hub said or
/// was asked, true whatever became of an envelope (the limits, waits and lookups, the clocks, the certificate and
/// credential, that this device is replaced), else it would be asked again at once; counts and notes for diagnostics;
/// a probe's waiter, woken once; which inbox id a message came in (the same when it comes again); and what the inbox
/// reads and hands over around its transactions, never inside one.
#[derive(Clone, Debug, Default, PartialEq)]
struct Beside<C: AppContent> {
    /// Users refused as a request though their key was shown (3.3): held until the inbox, where a new key may wait.
    refused_until_read: BTreeSet<String>,
    /// What the hub took may be from a device removed since (`note_unsure`).
    unsure: bool,
    /// Groups the hub gave no endorsements for though asked, until when (`monotonic`) it is not asked again: what goes
    /// to their members waits (`endorsements_due`). Not saved: a restart asks once more.
    endorse_none: BTreeMap<String, u64>,
    /// When the inbox was last read to its end (`monotonic`; `settle`).
    inbox_read_at: Option<u64>,
    /// When `key_due_again` looks next (`monotonic`).
    key_unheard_next: u64,
    /// An envelope was made (and its ratchet moved) since the state was last saved: saved before anything leaves.
    envelopes_unsaved: std::cell::Cell<bool>,
    /// Probes to echo, for the app to take (`take_probes`).
    probe_requests: Vec<ProbeRequest>,
    /// App content for the app to take (`take_app_requests`).
    app_requests: Vec<(String, C)>,
    /// The last storage read took the hub's storage in (it opened), or the hub has none (`404`): what a vault made
    /// again needs before its new key (`remake_vault`). In memory.
    storage_read: bool,
    /// Contacts whose resend trail was taken in from the store since the last save (`take_trail`).
    trails: Vec<String>,
    /// The sender keys as they stood when what waits for them was last tried (`Client::retry_waiting`).
    keys_tried: BTreeMap<String, Key>,
    /// A save asked for inside a transaction, made once the outermost stands (`atomic`).
    save_due: bool,
}

/// Check the complete roster before changing any pin, session or queued encryption.
fn validate_roster(devices: &[api::Device]) -> Result<()> {
    let mut keys = BTreeSet::new();
    let mut numbers = BTreeSet::new();
    if devices.len() > oyip::net::limits::MAX_DEVICES
        || devices.iter().any(|d| !(1..=127).contains(&d.id) || !keys.insert(d.key) || !numbers.insert(d.id))
    {
        return Err(Error::Protocol("invalid device roster"));
    }
    Ok(())
}

const HOUR_MS: u64 = 3_600_000;
/// Contacts a rotation's walk owes the key per page (`key_walk_step`): one save and one delivery each.
const KEY_WALK_PAGE: usize = 256;
/// How long a rotation another device began may stay unfinished before this one delivers it (`take_over_rotation`).
const ROTATION_TAKEOVER_MS: u64 = 10 * 60_000;
/// How long the hub is told of a new key at the latest after it was made, though not every contact could be told yet.
const KEY_WORDS_FIRST_MS: u64 = 60_000;

/// Today's auth credential for group requests (spec 3.4): the day it is for (s), and when it was taken (`monotonic`).
#[derive(Clone)]
struct GroupAuth {
    day: u64,
    at: u64,
    credential: zkgroup::auth::AuthCredentialWithPniZkc,
}

/// Whether `every` has passed since `at` by a saved wall clock time; a time ahead of `now` (the clock was set back)
/// counts as passed, so nothing waits until the clock catches up.
pub(crate) fn passed(now: u64, at: u64, every: u64) -> bool {
    now < at || now >= at.saturating_add(every)
}

/// The wall clock (ms since 1970), as the client takes it: for an app's storage fields' times (`[value, at]`).
pub fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// The time and signature headers of a signed request (spec 4.1), signed by `sign` (XEdDSA).
fn signature_headers(
    sign: impl FnOnce(&[u8]) -> [u8; oyip::SIGNATURE_LEN],
    method: &str,
    path: &str,
    time: u64,
    body_hash: &[u8; 32],
) -> Vec<(String, String)> {
    let signature = sign(&oyip::net::request::to_be_signed_hash(method, path, time, body_hash));
    vec![(HEADER_TIME.to_owned(), time.to_string()), (HEADER_SIGNATURE.to_owned(), oyip::b64(&signature))]
}

fn user_bytes(user: &str) -> Result<UserId> {
    unhex(user).and_then(|u| u.try_into().ok()).ok_or(Error::Protocol("user id"))
}

const PROBE_HANDLE: &str = "PING";

/// Remembers how a contact is known: a username in another spelling replaces the one before.
fn note_handle(contact: &mut Contact, shown: String) {
    match contact.handles.iter().position(|h| same_name(h, &shown)) {
        Some(index) => contact.handles[index] = shown,
        None => contact.handles.push(shown),
    }
    // Names a contact had before (renamed again and again): the newest few, not every one for good.
    if contact.handles.len() > HANDLES_KEPT {
        let extra = contact.handles.len() - HANDLES_KEPT;
        contact.handles.drain(..extra);
    }
}

/// The answer if the hub said `ok`; else why not (`410`: this device was replaced).
pub(crate) fn expect(response: Response, ok: u16) -> Result<Response> {
    if response.status == ok {
        return Ok(response);
    }
    Err(refused(&response))
}

fn refused(response: &Response) -> Error {
    match response.status {
        status::GONE => Error::Replaced,
        // Dated outside the hub's window though dated by its time (`ohttp::Ohttp`): a clock is off (Oy#2).
        _ if ohttp::clock_told(response).is_some() => Error::Clock,
        other => match limit_of(response) {
            Some(Limit::Address(ms)) => Error::Limited(ms),
            _ => Error::Refused(other),
        },
    }
}

/// A sender found by its account key at the hub, not a contact yet: pinned only once its message opened.
struct Unpinned {
    roster: Vec<api::Device>,
    account_key: Key,
    username: Option<String>,
}

/// Content worth keeping to send again, and a receipt for: what a person sent, not the protocol's own.
fn shown<C: AppContent>(content: &C) -> bool {
    content.control().is_none() && content.unknown().is_none() && content.shown()
}

/// A device attestation for `Register` (spec 4.2): the platform's payload over an unsigned challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub platform: u8,
    pub payload: Vec<u8>,
    pub challenge: Vec<u8>,
}

/// A name check's answer (`Client::username_check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameCheck {
    pub status: u16,
    pub name_min: Option<u32>,
}

impl<C: AppContent> Client<C> {
    // ---- registration and state ----

    /// Registers this device with a username (spec 4.2): a new account, or with `account_secret` from the backup
    /// (spec 2.4) the same user again, replacing its old device. `409`: the name is taken by another key.
    pub fn register_username(
        transport: Arc<dyn Transport>,
        username: &str,
        account_secret: Option<[u8; 32]>,
        name: Option<String>,
        push: Push,
    ) -> Result<Client<C>> {
        let mut client = Client::registering(transport, username, account_secret, None, name, push, None)?;
        client.finish_registration()?;
        Ok(client)
    }

    /// `register_username`, saved to `store` before the request leaves, so a crash loses neither account nor device.
    /// `legacy_storage_key`: the key an old install's storage is sealed under (`legacy::Identity`), so it opens.
    #[allow(clippy::too_many_arguments)]
    pub fn register_username_saved(
        transport: Arc<dyn Transport>,
        store: Arc<dyn Store<C>>,
        key: [u8; 32],
        username: &str,
        account_secret: Option<[u8; 32]>,
        legacy_storage_key: Option<[u8; 32]>,
        name: Option<String>,
        push: Push,
        attest: Option<Attested>,
    ) -> Result<Client<C>> {
        let mut client =
            Client::registering(transport, username, account_secret, legacy_storage_key, name, push, attest)?;
        client.persist_to(store, key)?;
        let mut client = client.backed()?;
        client.finish_registration()?;
        Ok(client)
    }

    /// Saved to a database this process alone writes: from now on read on demand from it (`open_backed`), as the CLI
    /// opens it at a start, so a registration (a link, a restore) holds no more in memory than a start does.
    pub(crate) fn backed(self) -> Result<Client<C>> {
        // Another store (memory, a guarded database): as it is.
        let Some((db, key)) = self.store.as_ref().and_then(|(store, key)| Some((store.backable()?, *key))) else {
            return Ok(self);
        };
        if self.records.backing().is_some() {
            return Ok(self);
        }
        // Opened as the CLI opens it; this client's own settings (clock, keys it trusts, the vault's scope) stay.
        let mut this = self;
        let mut opened = Client::open_backed(this.transport.clone(), db, key)?;
        std::mem::swap(&mut this.records, &mut opened.records);
        std::mem::swap(&mut this.state, &mut opened.state);
        std::mem::swap(&mut this.store, &mut opened.store);
        this.storage_cache = Default::default();
        Ok(this)
    }

    /// A device with its keys and its registration (spec 4.2) made, not yet sent.
    fn registering(
        transport: Arc<dyn Transport>,
        username: &str,
        account_secret: Option<[u8; 32]>,
        legacy_storage_key: Option<[u8; 32]>,
        name: Option<String>,
        push: Push,
        attest: Option<Attested>,
    ) -> Result<Client<C>> {
        let handle = Handle::parse(username)?;
        if handle.kind != KIND_USERNAME {
            return Err(Error::Protocol("not a username"));
        }
        let account = identity::account_pair(&account_secret.unwrap_or_else(identity::new_account_secret))?;
        let (mut client, device) = Client::new_device(transport, &handle, account, name, push)?;
        let (attest, attest_challenge) = match attest {
            Some(a) => {
                (Some(api::Attest { platform: a.platform, payload: a.payload.into() }), Some(oyip::b64(&a.challenge)))
            }
            None => (None, None),
        };
        let request = api::Register { username: handle.value.clone(), attest, device };
        client.state.registering =
            Some(Registering { request: encode(&request), sent: false, attest_challenge, vault_headers: Vec::new() });
        client.state.username = Some(String::from_utf8_lossy(handle.value.as_slice()).into_owned());
        // A restored account fetches its storage once registered, so its blocks hold before the first message.
        client.state.storage_fetched = account_secret.is_none();
        // A new account has this one device: no own roster to ask for until a day has passed (spec 3.2).
        if account_secret.is_none() {
            client.state.own_roster_at = (client.clock)().max(1);
            client.state.own_roster_known = true;
        }
        client.state.legacy_storage_key = legacy_storage_key;
        client.state.written_noted = true;
        Ok(client)
    }

    /// After `DeviceLimit`: the registration names the account's device `number` to go for this one (the owner's
    /// choice); `finish_registration` sends it.
    pub fn replace_on_register(&mut self, number: u8) -> Result<()> {
        let pending = self.state.registering.as_mut().ok_or(Error::Protocol("not registering"))?;
        let (register, _) = api::Register::decode_replacing(&api::Register::saved(&pending.request))?;
        let replacing = api::RegisterReplacing {
            username: register.username,
            attest: register.attest,
            device: register.device,
            replace: number,
        };
        pending.request = encode(&replacing);
        self.persist()
    }

    /// Whether the registration is unanswered: `finish_registration` before anything else.
    pub fn is_registering(&self) -> bool {
        self.state.registering.is_some()
    }

    /// Sends the registration again after a lost answer or a restart; a try that arrived is found by a signed lookup
    /// first. Never a new key: that would find the name taken by itself.
    pub fn finish_registration(&mut self) -> Result<()> {
        if !self.is_registering() {
            return Ok(());
        }
        let mut tries = 0;
        let mut answered = true;
        while let Some(registering) = self.state.registering.clone() {
            if registering.sent {
                let mine = Handle::account_key(&self.my_account_key());
                match self.lookup(&mine, 0, Vec::new()) {
                    Ok((found, _)) if found.devices.iter().any(|d| d.key == self.state.device_key) => {
                        self.state.user_id = hex(&found.user_id);
                        self.state.attestation.at_registration = true;
                        self.state.device_number =
                            found.devices.iter().find(|d| d.key == self.state.device_key).map_or(0, |me| me.id);
                        self.state.registering = None;
                        answered = false;
                        break;
                    }
                    Ok(_) | Err(Error::Refused(status::UNAUTHORIZED) | Error::Clock | Error::NoSuchAccount) => {}
                    Err(error) => return Err(error),
                }
            } else if let Some(pending) = self.state.registering.as_mut() {
                pending.sent = true;
                self.persist()?;
            }
            let challenge =
                registering.attest_challenge.iter().map(|c| (api::HEADER_ATTEST_CHALLENGE.to_owned(), c.clone()));
            let headers: Vec<_> = challenge.chain(registering.vault_headers.iter().cloned()).collect();
            match self.registered(api::REGISTER, &headers, &api::Register::saved(&registering.request)) {
                Ok(()) => self.state.registering = None,
                // The answer may be lost after the hub took it: asked first, next round.
                Err(Error::Network(_)) if tries < REGISTER_TRIES => tries += 1,
                Err(error) => return Err(error),
            }
        }
        self.refresh_own_roster()?;
        // Let in through a door (spec 2.6): this device takes its place in the vault, under a new vault key.
        self.vault_after_registration()?;
        let restored = !self.state.storage_fetched;
        if restored {
            // Linked with the vault's key: read once that is open, which says what the storage may be sealed under.
            if !self.coming_in {
                let _ = self.sync_storage_quietly();
            }
            // Registered without the hub's answer (it was lost): the name the user has now is asked for.
            if !answered {
                let me = Handle::user(&user_bytes(&self.state.user_id)?);
                if let Ok((_, spelled)) = self.lookup(&me, 0, Vec::new()) {
                    self.state.username = spelled;
                }
            }
        }
        // A sender certificate at once, so the first Yo to a contact waits for none.
        if self.refresh_certificate().is_err() {
            self.note("sender certificate: not now".into());
        }
        self.persist()
    }

    /// The account key's secret: what the backup seals (spec 2.4), so a new phone registers with it.
    pub fn account_secret(&self) -> [u8; 32] {
        self.state.account_secret
    }

    /// Stores the backup record at the hub, replacing the one before (spec 2.4). `409`: another account's locator.
    pub fn put_backup(&mut self, backup: &api::Backup) -> Result<()> {
        backup.check()?;
        // With the vault its doors are the backup (spec 2.6): no record of before is written again. In the dry run
        // (`vault_enforced` off) the record of before stays the account's way back and is kept up.
        if self.state.vault.is_some() && self.state.vault_enforced {
            return Ok(());
        }
        let response = self.signed("PUT", api::BACKUP, &encode(backup))?;
        self.persist()?; // its signing time kept, as every signed request's
        expect(response, status::NO_CONTENT).map(drop)
    }

    /// `put_backup` that replaces none (spec 2.4): `Refused(409)` where the account has another backup or a vault;
    /// `Refused(405)` from a hub, or a node of its mesh, that does not know the request. Nothing is written then.
    pub fn put_first_backup(&mut self, backup: &api::Backup) -> Result<()> {
        backup.check()?;
        let response = self.signed("POST", api::BACKUP, &encode(backup))?;
        self.persist()?; // its signing time kept, as every signed request's
        expect(response, status::NO_CONTENT).map(drop)
    }

    /// Whether a username (NFC) is free, also in other spellings and look-alikes (spec 2.2). `Refused(400)`: no
    /// username; `Refused(429)`: asked too often.
    pub fn username_free(transport: &dyn Transport, username: &str) -> Result<bool> {
        let response = transport.request("GET", &api::username_path(username), &[], &[]).map_err(Error::Network)?;
        match response.status {
            status::NO_CONTENT => Ok(true),
            status::CONFLICT => Ok(false),
            _ => Err(refused(&response)),
        }
    }

    /// An unsigned attestation challenge for a registration to come (spec 4.2); `None`: attestation is off at the
    /// hub (`204`, or `404` from a hub before it). The app attests over it, then names it in `username_check`
    /// and hands the result to the registration (`Attested`).
    pub fn attest_open_challenge(transport: &dyn Transport) -> Result<Option<Vec<u8>>> {
        let response = transport.request("GET", api::ATTEST_CHALLENGE, &[], &[]).map_err(Error::Network)?;
        crate::hub::read_challenge(response)
    }

    /// A name check (spec 2.2) with the hub's minimum for this caller (`Yo-Name-Min`, `None` from a hub before
    /// it). `challenge`: the attested unsigned challenge, so the hub answers the shorter minimum. The status:
    /// `204` free, `409` taken, `400` no username or too short, `429` asked too often.
    pub fn username_check(transport: &dyn Transport, username: &str, challenge: Option<&[u8]>) -> Result<NameCheck> {
        let headers: Vec<_> =
            challenge.iter().map(|c| (api::HEADER_ATTEST_CHALLENGE.to_owned(), oyip::b64(c))).collect();
        let (response, answer) =
            transport.request_headers("GET", &api::username_path(username), &headers, &[]).map_err(Error::Network)?;
        let name_min = answer
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(api::HEADER_NAME_MIN))
            .and_then(|(_, value)| value.trim().parse().ok());
        Ok(NameCheck { status: response.status, name_min })
    }

    /// A device's keys, certificate, first prekeys, and the proof of possession over its handle (spec 4.2).
    fn new_device(
        transport: Arc<dyn Transport>,
        handle: &Handle,
        account: IdentityKeyPair,
        name: Option<String>,
        push: Push,
    ) -> Result<(Client<C>, api::NewDevice)> {
        let device_key: Key = identity::random();
        let device_id: HubDeviceId = identity::random();
        let auth_secret = identity::new_account_secret();
        // A registration id as Signal's: 14 bits, never 0.
        let registration_id = u32::from(u16::from_be_bytes(identity::random()) & 0x3fff).max(1);
        // Field by field: `State` zeroizes on drop, so it takes no `..Default::default()`.
        let mut state = State::default();
        state.account_secret =
            account.private_key().serialize().try_into().map_err(|_| Error::Internal("account key"))?;
        (state.auth_secret, state.device_id, state.device_key) = (auth_secret, device_id, device_key);
        state.certificate = identity::certify(&account, &device_key).to_bytes();
        (state.registration_id, state.name, state.requests_open) = (registration_id, name, true);
        // Made with the pages (spec 4.3): what it takes from the storage is on them already.
        state.storage_paged = true;
        let records = Records::new(&Default::default(), &state.account_secret, registration_id)?;
        let mut client = Client::with(transport, records, state);
        let prekeys = client.make_prekeys(PREKEY_TARGET, true)?;
        client.state.prekeys.left = PREKEY_TARGET;
        let auth_key = identity::public_of(&auth_secret);
        let proof =
            identity::sign(&account, &api::registration_to_be_signed(handle, &device_id, &device_key, &auth_key));
        let device = api::NewDevice {
            device_id,
            device_key,
            certificate: client.state.certificate.clone().into(),
            auth_key,
            push,
            registration_id,
            prekeys,
            proof,
        };
        Ok((client, device))
    }

    fn registered(&mut self, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<()> {
        let response = self.transport.request("POST", path, headers, body).map_err(Error::Network)?;
        if response.status == status::CONFLICT {
            if let Some(listed) = response.body.strip_prefix(api::DEVICE_LIMIT) {
                return Err(Error::DeviceLimit(decode::<api::OwnDevices>(listed)?.devices));
            }
        }
        let response = expect(response, status::OK)?;
        let registered: api::Registered = decode(&response.body)?;
        self.state.user_id = hex(&registered.user_id);
        self.state.attestation.at_registration = true;
        self.state.device_number = registered.device_id;
        // A restored account keeps the name it has at the hub now, whatever the backup had (spec 4.2).
        self.state.username = registered.username.map(|name| String::from_utf8_lossy(name.as_slice()).into_owned());
        Ok(())
    }

    /// Opens a decoded database snapshot. A guest leaves events handed to the app where they are.
    pub fn from_snapshot(
        transport: Arc<dyn Transport>,
        mut state: State<C>,
        entries: signal::Entries,
        guest: bool,
    ) -> Result<(Client<C>, bool)> {
        let discarded = state.discard_profiles();
        if guest {
            let records = Records::from_entries(entries, &state.account_secret, state.registration_id)?;
            let mut client = Client::with(transport, records, state);
            client.guest_events = Some(client.state.events.len());
            return Ok((client, discarded));
        }
        // What the last call handed out may not have reached the app before the restart: it comes again.
        let unruled = drop_unruled(&mut state);
        let handed = std::mem::take(&mut state.handed);
        let changed = discarded || unruled || !handed.is_empty();
        state.events.splice(0..0, handed);
        let records = Records::from_entries(entries, &state.account_secret, state.registration_id)?;
        Ok((Client::with(transport, records, state), changed))
    }

    /// `from_snapshot` of a `StateDb::load_backed`: the sessions and identities stay in the database, read one at a
    /// time when used, and a save to that database writes only what changed.
    pub fn from_backed_snapshot(
        transport: Arc<dyn Transport>,
        state: State<C>,
        entries: signal::Entries,
        backing: Arc<dyn signal::Backing>,
    ) -> Result<(Client<C>, bool)> {
        Self::from_backed_snapshot_as(transport, state, entries, backing, false)
    }

    /// `from_backed_snapshot`, a guest's (an extension beside the app) as `from_snapshot` opens one: it leaves events
    /// handed to the app where they are.
    pub fn from_backed_snapshot_as(
        transport: Arc<dyn Transport>,
        mut state: State<C>,
        entries: signal::Entries,
        backing: Arc<dyn signal::Backing>,
        guest: bool,
    ) -> Result<(Client<C>, bool)> {
        if guest {
            let discarded = state.discard_profiles();
            let records = Records::backed(backing, entries, &state.account_secret, state.registration_id)?;
            let mut client = Client::with(transport, records, state);
            client.guest_events = Some(client.state.events.len());
            return Ok((client, discarded));
        }
        let discarded = state.discard_profiles();
        let unruled = drop_unruled(&mut state);
        let handed = std::mem::take(&mut state.handed);
        let changed = discarded || unruled || !handed.is_empty();
        state.events.splice(0..0, handed);
        let records = Records::backed(backing, entries, &state.account_secret, state.registration_id)?;
        Ok((Client::with(transport, records, state), changed))
    }

    fn with(transport: Arc<dyn Transport>, records: Records, mut state: State<C>) -> Client<C> {
        state.not_sent_ruled = true;
        Client {
            transport,
            store: None,
            records,
            state,
            beside: Beside::default(),
            clock: Arc::new(wall_ms),
            last_request_ms: 0,
            prekeys_known_ms: 0,
            dropped: 0,
            drop_reasons: Vec::new(),
            command: None,
            delivering: BTreeMap::new(),
            last_answer: BTreeMap::new(),
            refused_for_good: BTreeMap::new(),
            contact_wait: BTreeMap::new(),
            word_tried: BTreeMap::new(),
            later_refused: BTreeMap::new(),
            lookup_wait: BTreeMap::new(),
            held_until: Held::default(),
            endorse_refused: BTreeMap::new(),
            media_keys_forgotten: false,
            small_envelopes: false,
            guest_events: None,
            guest_more: false,
            in_parts: false,
            missed: false,
            missed_told: None,
            all_left: false,
            taken_ids: BTreeSet::new(),
            sender_told: None,
            guest_left: false,
            guest_until: None,
            parked: Default::default(),
            refreshed: Default::default(),
            removed_told: Vec::new(),
            late_told: Vec::new(),
            unacked: Vec::new(),
            probe_ack: None,
            names_asked: BTreeSet::new(),
            received_ids: Vec::new(),
            hand_unsaved: false,
            receiving: None,
            received_ms: None,
            inbox_ids: std::collections::VecDeque::new(),
            handed_pending: false,
            after_due: false,
            not_read: None,
            put_off: None,
            delivers_here: false,
            answers_for: 0,
            inbox_turn: Default::default(),
            asking_turn: Default::default(),
            inbox_busy_until: 0,
            listed: false,
            listed_pause: 0,
            leaves_outbox: None,
            replaced: std::cell::Cell::new(false),
            removed_inactive: std::cell::Cell::new(false),
            probe_wake: None,
            vault_scope: None,
            joining: None,
            migration_ended: None,
            coming_in: false,
            group_size: oyip::seal::control::GROUP_SIZE,
            receipts: Default::default(),
            new_session: false,
            came_once: false,
            was_member_in: false,
            vault_remake: false,
            storage_cache: Default::default(),
            trust_roots: test_trust_roots(),
            recovery_lookups_per_day: RECOVERY_LOOKUPS_PER_DAY,
            asked: Default::default(),
            skew_ms: 0,
            hub_offset_ms: std::cell::Cell::new(0),
            passed_ms: 0,
            #[cfg(any(test, feature = "test-support"))]
            failing_receives: 0,
            #[cfg(any(test, feature = "test-support"))]
            says_no_reads: false,
            #[cfg(any(test, feature = "test-support"))]
            least_at_once: send_once::LEAST,
            zk: groups::test_zk(),
            group_auth: None,
            key_pause: (0, 0),
            vault_pause: (0, 0),
            vault_step_at: 0,
            endorsed_sent: 0,
            atomic_depth: 0,
            line: None,
            before: None,
            saves: 0,
        }
    }

    /// Lookups a day that unopened payloads may cause (default `RECOVERY_LOOKUPS_PER_DAY`): a bot the hub does not
    /// limit, with many users replacing phones, raises it. Not saved.
    pub fn set_recovery_lookups_per_day(&mut self, lookups: u32) {
        self.recovery_lookups_per_day = lookups;
    }

    /// Pins the hub's sender-certificate trust roots (spec 4.1), 32 bytes each (Curve25519).
    pub fn set_trust_roots(&mut self, keys: Vec<Key>) {
        self.trust_roots = keys;
    }

    /// Reloads rows read in a single database snapshot.
    pub fn reload_snapshot(&mut self, state: State<C>, entries: signal::Entries) -> Result<()> {
        // Another account's or device's (signed out and in again meanwhile, under the same key): not this client's.
        if state.user_id != self.state.user_id || state.device_id != self.state.device_id {
            return Err(Error::State);
        }
        self.records = Records::from_entries(entries, &state.account_secret, state.registration_id)?;
        self.saves += 1;
        self.state = state;
        self.storage_cache = Default::default();
        self.state.discard_profiles();
        // Left to the hub's repeat: the state taken in says whether they are seen.
        self.unacked.clear();
        self.received_ids.clear();
        // It may hold a message of a device newer than what the hub was asked about.
        self.refreshed = Default::default();
        if self.guest_events.is_some() {
            self.guest_events = Some(self.state.events.len());
        }
        self.wake_probe_if_answered();
        Ok(())
    }

    /// `reload_snapshot` of a state read on demand (`StateDb::load_backed_since`): its records stay in the database.
    pub fn reload_backed(
        &mut self,
        state: State<C>,
        entries: signal::Entries,
        backing: Arc<dyn signal::Backing>,
    ) -> Result<()> {
        if state.user_id != self.state.user_id || state.device_id != self.state.device_id {
            return Err(Error::State);
        }
        let records = Records::backed(backing, entries, &state.account_secret, state.registration_id)?;
        let guest = self.guest_events.is_some();
        self.records = records;
        self.saves += 1;
        self.state = state;
        self.storage_cache = Default::default();
        self.state.discard_profiles();
        self.unacked.clear();
        self.received_ids.clear();
        self.refreshed = Default::default();
        if guest {
            self.guest_events = Some(self.state.events.len());
        }
        self.wake_probe_if_answered();
        Ok(())
    }

    /// On the database's current state, read again only if another process saved since (`DbStore`'s word): read on
    /// demand when the store is (`read_on_demand`), else whole. False: the state is gone or not this client's.
    pub fn catch_up(&mut self, store: &statedb::DbStore) -> Result<bool> {
        let Some((_, key)) = self.store.clone() else { return Err(Error::State) };
        if store.on_demand() {
            // After a read that failed the state is read again, whoever saved last: what was taken for not there may be
            // there, and no save goes until it is known (`Contacts::unreadable`).
            let (loaded, backing) = match self.reads_failed() {
                true => store.db().load_backed_since(None, &key)?,
                false => store.load_backed(&key)?,
            };
            return Ok(match loaded {
                statedb::Loaded::Same => true,
                statedb::Loaded::Newer { word, state, records } => {
                    let taken = self.reload_backed(*state, records, backing).is_ok();
                    store.took(taken.then_some(word));
                    taken
                }
                statedb::Loaded::Gone => false,
            });
        }
        Ok(match store.load(&key)? {
            statedb::Loaded::Same => true,
            statedb::Loaded::Newer { word, state, records } => {
                let taken = self.reload_snapshot(*state, records).is_ok();
                store.took(taken.then_some(word));
                taken
            }
            statedb::Loaded::Gone => false,
        })
    }

    /// Takes in a newer database snapshot, if another process changed the state.
    pub fn load_db(&self, store: &statedb::DbStore) -> Result<statedb::Loaded<C>> {
        let Some((_, key)) = &self.store else { return Err(Error::State) };
        store.load(key)
    }

    /// Stops saving: the state is gone or someone else's now.
    pub fn stop_persisting(&mut self) {
        self.store = None;
    }

    /// Saves the sealed state to `store` after every operation from now on, and now.
    /// The client of the state in `db` (this process alone writes it, a directory's lock), read on demand: its
    /// sessions, contacts, friends and keys each read when used (`StateDb::load_backed`), saved there. What the CLI
    /// opens at a start, and after a registration (a link), so a new device holds no more than one started.
    pub fn open_backed(transport: Arc<dyn Transport>, db: Arc<statedb::StateDb>, key: [u8; 32]) -> Result<Client<C>> {
        let (loaded, backing) = db.load_backed::<C>(&key)?;
        let statedb::Loaded::Newer { word, state, records } = loaded else { return Err(Error::State) };
        let (mut client, _) = Client::from_backed_snapshot(transport, *state, records, backing)?;
        client.persist_to(Arc::new(statedb::DbStore::new(db, Some(word), None).read_on_demand()), key)?;
        Ok(client)
    }

    pub fn persist_to(&mut self, store: Arc<dyn Store<C>>, key: [u8; 32]) -> Result<()> {
        self.records.all_changed();
        self.store = Some((store, key));
        self.persist()
    }

    /// Saves to `store` after every operation from now on, not now (opened from it, unchanged).
    pub fn keep_in(&mut self, store: Arc<dyn Store<C>>, key: [u8; 32]) {
        self.records.all_changed();
        self.store = Some((store, key));
    }

    /// The own user id (hex): stable across new phones.
    pub fn user_id(&self) -> &str {
        &self.state.user_id
    }

    pub fn username(&self) -> Option<&str> {
        self.state.username.as_deref()
    }

    /// This device's number in the account's device list.
    pub fn device_number(&self) -> u8 {
        self.state.device_number
    }

    pub fn device_id(&self) -> HubDeviceId {
        self.state.device_id
    }

    /// Envelopes that could not be processed and were dropped: zero unless someone sends garbage.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Why the last envelopes were dropped: for diagnostics.
    pub fn drop_reasons(&self) -> &[String] {
        &self.drop_reasons
    }

    fn drop_one(&mut self, reason: String) {
        self.dropped += 1;
        timing::dropped(&reason);
        self.note(reason);
    }

    /// `drop_one` of what may be somebody's message: the app is told that some are missing (`take_missed`), as nobody
    /// sends it again.
    fn lose_one(&mut self, reason: String) {
        self.state.missed_due = true;
        self.drop_one(reason);
    }

    /// Something odd that dropped nothing, for diagnostics with the drops.
    fn note(&mut self, reason: String) {
        if self.drop_reasons.len() < 20 {
            self.drop_reasons.push(reason);
        }
    }

    /// What waits in the outbox, per recipient and conversation, and why (Settings › Encryption).
    pub fn outbox_view(&self) -> Vec<OutboxEntry> {
        self.outbox_entries(|item| !self.waits_untold(item))
    }

    /// `outbox_view` with what waits for a friend's key too (`waits_untold`). For tests and finding faults, not for an app
    /// or anything a person reads.
    pub fn outbox_diagnosis(&self) -> Vec<OutboxEntry> {
        self.outbox_entries(|_| true)
    }

    /// Whether a message waits for a friend's new key alone, the hub asked for it: they may have blocked this account, so
    /// it looks like what the hub took (spec 3.3), as with a phone that is off. Before that it waits as any does.
    pub(crate) fn waits_untold(&self, item: &state::Outgoing) -> bool {
        let refused = || self.state.contacts.get(&item.user).is_some_and(|c| c.key_refused_at > 0);
        // Blocked here, or held for a new account key: that is the person's own to know.
        if self.state.contacts.get(&item.user).is_some_and(|c| c.blocked || c.unconfirmed) {
            return false;
        }
        // Nor this account's key ahead of it, which waits for nobody else.
        let word = || !item.as_request && self.key_awaited(&item.user) && is_key::<C>(item);
        word()
            || item.untold
                && (self.anew(&item.user)
                    || self.beside.refused_until_read.contains(&item.user)
                    || self.waits_for_key(&item.user)
                    || refused() && self.unendorsed_until(&item.user).is_some())
    }

    fn outbox_entries(&self, shown: impl Fn(&state::Outgoing) -> bool) -> Vec<OutboxEntry> {
        let now = (self.clock)();
        let mut entries: Vec<OutboxEntry> = Vec::new();
        for item in self.state.outbox.iter().filter(|item| shown(item)) {
            let group = decode::<oyip::seal::envelope::Plain>(&item.plain)
                .ok()
                .and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok())
                .and_then(|m| m.group)
                .map(|tag| groups::group_id_of(&tag.key));
            match entries.iter_mut().find(|e| e.user == item.user && e.group == group) {
                Some(entry) => entry.count += 1,
                None => {
                    let (reason, retry_at_ms) = self.waits_for(&item.user, now);
                    let sealed = self.state.contacts.get(&item.user).is_some_and(|c| c.profile_key.is_some())
                        || !item.as_request
                            && (self.group_send_token(&item.user).is_some()
                                || self.key_awaited(&item.user)
                                || self.endorsement_due(item).is_some());
                    entries.push(OutboxEntry {
                        user: item.user.clone(),
                        group,
                        count: 1,
                        reason,
                        retry_at_ms,
                        sealed,
                        request: !sealed,
                    });
                }
            }
        }
        entries
    }

    /// Why what waits for `user` waits now (`outbox_view`), and until when if the hub said.
    fn waits_for(&self, user: &str, now: u64) -> (OutboxReason, Option<u64>) {
        let mono = self.monotonic();
        let wait = (self.state.request_wait.get(user).map(|(until, _)| *until))
            .filter(|_| self.request_holds(user, mono))
            .or_else(|| self.contact_wait.get(user).copied().filter(|until| *until > mono))
            .or_else(|| Some(self.held_until.deliveries).filter(|until| *until > mono))
            .map(|until| now + until.saturating_sub(mono));
        let contact = |flag: fn(&Contact) -> bool| self.state.contacts.get(user).is_some_and(|c| flag(&c));
        let uncertified = self.waits_for_certificate(user, now);
        let unendorsed = self.unendorsed_until(user).map(|until| now + until.saturating_sub(mono));
        let reason = match self.last_answer.get(user).copied() {
            _ if self.on_its_way(user) => OutboxReason::Sending,
            _ if wait.is_some() => return (OutboxReason::RateLimited, wait),
            _ if contact(|c| c.blocked) => OutboxReason::Blocked,
            _ if contact(|c| c.unconfirmed) => OutboxReason::Unconfirmed,
            _ if contact(|c| c.outdated_at > 0) => OutboxReason::Outdated,
            _ if self.beside.refused_until_read.contains(user) => OutboxReason::TheirKey,
            _ if self.roster_unknown(user) || self.no_session(user) => OutboxReason::Roster,
            _ if unendorsed.is_some() => return (OutboxReason::TheirKey, unendorsed),
            // One the hub was not asked for yet waits as to anyone.
            _ if self.waits_for_key(user) && !self.fresh(user) => OutboxReason::TheirKey,
            _ if uncertified.is_some() => return uncertified.unwrap_or((OutboxReason::Next, None)),
            Some(status::INSUFFICIENT_STORAGE) => OutboxReason::InboxFull,
            Some(status::RATE_LIMITED) => OutboxReason::RateLimited,
            Some(status) if status == 0 || status >= 500 => OutboxReason::Offline,
            _ => OutboxReason::Next,
        };
        (reason, None)
    }

    /// One-time prekeys this device still holds the private keys of: of the scarcer kind.
    pub fn own_prekeys(&self) -> usize {
        self.records.prekeys.count().min(self.records.kyber.one_time())
    }

    /// Payloads kept for a roster that could not be asked yet (`State::deferred`): received again by a later sync.
    pub fn deferred(&self) -> usize {
        self.state.deferred.len()
    }

    /// Envelopes waiting to be taken by the hub; not those held for a blocked user (spec 3.3), nor for own devices
    /// the signed roster does not list: an app tries again while this is not 0, and those can wait for weeks. Nor those
    /// that wait for a friend's key (`waits_untold`).
    pub fn waiting(&self) -> usize {
        let counts = |item: &&state::Outgoing| {
            !self.blocked(&item.user) && !self.waits_for_roster(item) && !self.waits_untold(item)
        };
        self.state.outbox.iter().filter(counts).count()
    }

    /// Whether what waits for `user` waits for this recipient alone: a request past its bucket (`429`, spec 3.3: it
    /// goes by itself at the hub's time, or at once when their key comes, a yes), their inbox full (`507`) or limited,
    /// no session to be had. The app says it on their row ("Waiting to Send"), never in the banner. A group's id: whether
    /// a message to it waits so for any member (strangers past the limit for requests), its row says so.
    pub fn request_held(&self, target: &str) -> bool {
        let now = self.monotonic();
        if !self.state.groups.contains_key(target) {
            return self.recipient_holds(target, now)
                && self.state.outbox.iter().any(|item| item.user == target && !self.waits_untold(item));
        }
        let to_group = |plain: &[u8]| {
            let plain = decode::<oyip::seal::envelope::Plain>(plain).ok();
            let message = plain.and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok());
            message.is_some_and(|m| m.group.is_some_and(|tag| groups::group_id_of(&tag.key) == target))
        };
        (self.state.outbox.iter())
            .any(|item| self.recipient_holds(&item.user, now) && !self.waits_untold(item) && to_group(&item.plain))
    }

    /// What of `waiting` the "Waiting to Send" banner is about: what the user sent and the hub should have taken by
    /// now. Not what is on its way, what the app sends by itself (receipts, keys, names), nor what one recipient's
    /// own state holds: their row says that.
    pub fn waiting_unheld(&self) -> usize {
        let now = self.monotonic();
        let contact_holds =
            |user: &str| self.state.contacts.get(user).is_some_and(|c| c.blocked || c.unconfirmed || c.outdated_at > 0);
        self.state
            .outbox
            .iter()
            .filter(|item| urgent::<C>(&item.plain, item.non_urgent || item.device.is_some()))
            .filter(|item| !self.on_its_way(&item.user))
            .filter(|item| !contact_holds(&item.user) && !self.recipient_holds(&item.user, now))
            .filter(|item| !self.waits_untold(item))
            .count()
    }

    /// `user` alone is held now (`monotonic`), not by the network or a limit on every delivery.
    fn recipient_holds(&self, user: &str, now: u64) -> bool {
        let until = |waits: &BTreeMap<String, u64>| waits.get(user).is_some_and(|until| *until > now);
        self.request_holds(user, now)
            || until(&self.contact_wait)
            || until(&self.lookup_wait)
            || self.unendorsed_until(user).is_some()
            || self.last_answer.get(user) == Some(&status::INSUFFICIENT_STORAGE)
    }

    /// A request's `429` holds `user` now (`monotonic`): until its time, and only while their key is not here.
    fn request_holds(&self, user: &str, now: u64) -> bool {
        self.state.request_wait.get(user).is_some_and(|(until, _)| *until > now)
            && self.state.contacts.get(user).is_none_or(|c| c.profile_key.is_none())
    }

    fn blocked(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|c| c.blocked)
    }

    /// This device's wall clock: the system's, off by the skew a test set.
    fn device_wall(&self) -> u64 {
        wall_ms().saturating_add_signed(self.skew_ms)
    }

    /// The hub's time as this device knows it: its wall clock corrected by what the hub told (spec 4.1).
    pub(crate) fn wall(&self) -> u64 {
        self.device_wall().saturating_add_signed(self.hub_offset_ms.get())
    }

    /// Unix milliseconds at process start, advanced monotonically so clock changes do not move an active wait.
    pub(crate) fn monotonic(&self) -> u64 {
        static START: std::sync::OnceLock<(std::time::Instant, u64)> = std::sync::OnceLock::new();
        let (start, epoch) = START.get_or_init(|| (std::time::Instant::now(), wall_ms()));
        epoch + start.elapsed().as_millis() as u64 + self.passed_ms
    }

    /// A `401` that tells the hub's time (its window missed): the offset to this device's clock kept; whether it was
    /// one.
    pub(crate) fn hub_told_time(&self, response: &Response) -> bool {
        let told =
            (response.status == status::UNAUTHORIZED).then(|| oyip::net::request::clock_of(&response.body)).flatten();
        if let Some(hub) = told {
            let offset = hub as i64 - self.device_wall() as i64;
            self.hub_offset_ms.set(offset);
        }
        told.is_some()
    }

    /// A contact's resend trail taken in from the store if it is there (`Contact::trail_out`): before what reads or
    /// changes `sent` or `sent_devices`. Let go again after the next save.
    pub(crate) fn take_trail(&mut self, user: &str) -> Result<()> {
        if !self.state.contacts.get(user).is_some_and(|c| c.trail_out) {
            return Ok(());
        }
        let Some((store, _)) = self.store.clone() else { return Err(Error::Internal("a trail without its store")) };
        let trail = store.trail(user).map_err(Error::Save)?.ok_or(Error::Internal("a trail not in its store"))?;
        let contact = self.state.contacts.unnoted(user).expect("checked");
        (contact.sent, contact.sent_devices, contact.sent_keys, contact.trail_out) =
            (trail.sent, trail.sent_devices, trail.sent_keys, false);
        self.beside.trails.push(user.to_owned());
        Ok(())
    }

    fn persist(&mut self) -> Result<()> {
        if self.atomic_depth > 0 && (self.records.backing().is_some() || self.before.is_some()) {
            self.beside.save_due = true;
            return Ok(());
        }
        // A round that failed to save once saves no more (`line`).
        self.round_failed()?;
        let saved = self.save();
        if let Err(error) = &saved {
            self.fail_round(error);
        }
        saved
    }

    fn save(&mut self) -> Result<()> {
        if let Some((store, _)) = self.store.clone() {
            let started = std::time::Instant::now();
            // Read on demand from one database, the records and trails are saved only there: what another store
            // would get misses what stayed in it, and letting go of what was saved would lose a ratchet's steps.
            if self.records.backing().is_some_and(|backing| store.backing_id() != Some(backing)) {
                return Err(Error::Internal("records read on demand are saved only to their own database"));
            }
            self.records.before_save()?;
            if self.state.groups_forgotten == 0 {
                self.state.groups_forgotten = state::new_mark();
            }
            // With what is parked: the hub may have been told it is taken.
            let parked = !self.parked.is_empty();
            if parked {
                self.state.deferred = self.parked.clone();
            }
            let saved = store.save_records(&self.state, &self.records);
            if parked {
                self.state.deferred.clear();
            }
            saved.map_err(Error::Save)?;
            self.saves += 1;
            self.records.saved();
            self.state.contacts.saved();
            self.state.lists.saved();
            // The trails taken in are saved: they go back to the store.
            for user in std::mem::take(&mut self.beside.trails) {
                if let Some(contact) = self.state.contacts.unnoted(&user) {
                    contact.sent = Default::default();
                    contact.sent_devices = Default::default();
                    contact.sent_keys = Default::default();
                    contact.trail_out = true;
                }
            }
            if timing::on() {
                timing::note(&format!("persist {:?}", started.elapsed()));
            }
        }
        self.beside.envelopes_unsaved.set(false);
        Ok(())
    }

    fn push_event(&mut self, event: Event<C>) {
        let user = match &event {
            Event::Message { user, .. }
            | Event::NewChat { user }
            | Event::Profile { user, .. }
            | Event::IdentityChanged { user } => Some(user),
            _ => None,
        };
        if user.is_some_and(|u| self.probe_service(u)) {
            return;
        }
        if let (Some(id), Event::Message { user, sent_at_ms, .. } | Event::GroupMessage { user, sent_at_ms, .. }) =
            (self.receiving, &event)
        {
            if self.inbox_ids.len() >= 4096 {
                self.inbox_ids.pop_front();
            }
            self.inbox_ids.push_back(((user.clone(), *sent_at_ms), id));
        }
        match &event {
            Event::Message { user: thread, sent_at_ms, .. } | Event::GroupMessage { group: thread, sent_at_ms, .. } => {
                self.state.unread = self.state.unread.saturating_add(1);
                let (thread, at) = (thread.clone(), *sent_at_ms);
                self.note_in(&thread, at);
                self.note_unread(&thread, at);
            }
            _ => {}
        }
        self.state.events.push(event);
    }

    /// The inbox id a message from `user` sent at `sent_at_ms` came in with, if this process received it (Oy's ids name
    /// the node that took it and when: a service on a mesh hands it to `/claim`, Oy spec 4.5). None after a restart.
    pub fn inbox_of(&self, user: &str, sent_at_ms: u64) -> Option<u64> {
        self.inbox_ids.iter().rev().find(|((u, at), _)| u == user && *at == sent_at_ms).map(|(_, id)| *id)
    }

    /// Yos received since the app last showed them (`mark_read`), whichever process received them: the badge.
    pub fn unread(&self) -> u32 {
        self.state.unread
    }

    /// The app showed every Yo received: the badge is empty.
    pub fn mark_read(&mut self) -> Result<()> {
        if self.state.unread == 0 && self.state.unread_at.is_empty() {
            return Ok(());
        }
        self.state.unread = 0;
        self.state.unread_at.clear();
        self.persist()
    }

    /// Runs `f` as one transaction: on an error, state and sessions are as before. Nothing the hub remembers may run
    /// inside: what it accepted cannot be rolled back.
    fn atomic<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.stands_again();
        let (state, beside) = (self.state.clone(), self.beside.clone());
        // The records keep aside only what the operation changes (they nest as these transactions do).
        self.records.begin();
        self.atomic_depth += 1;
        let mut result = f(self);
        self.atomic_depth -= 1;
        // A save asked for inside: made now that the outermost stood; one that fails takes it back as well.
        if result.is_ok() && self.atomic_depth == 0 && std::mem::take(&mut self.beside.save_due) {
            if let Err(error) = self.persist() {
                result = Err(error);
            }
        }
        if result.is_ok() {
            self.records.commit();
        } else {
            self.records.rollback();
            // The recovery lookup limits hold though the payload that used them failed (spec 3.2).
            let (asked, lookups) = (std::mem::take(&mut self.state.roster_asked), self.state.recovery_lookups);
            let mut state = state;
            state.contacts = self.state.contacts.rolled_back(std::mem::take(&mut state.contacts));
            state.lists = self.state.lists.rolled_back(std::mem::take(&mut state.lists));
            self.state = state;
            self.beside = beside;
            self.storage_cache = Default::default();
            self.state.roster_asked = asked;
            self.state.recovery_lookups = lookups;
        }
        result
    }

    /// Whether this is an extension's client beside the app: what it receives stays in the state for the app.
    pub fn is_guest(&self) -> bool {
        self.guest_events.is_some()
    }

    /// The app has shown or stored the handed-out events `acked` names: they will not come again after a crash. Whether
    /// that is saved.
    pub fn acknowledge_only(&mut self, mut acked: impl FnMut(&Event<C>) -> bool) -> bool {
        if self.guest_events.is_some() {
            return true;
        }
        let before = self.state.handed.len();
        self.state.handed.retain(|event| !acked(event));
        // Not saved: they come again after a crash, as without the acknowledgement.
        self.state.handed.len() == before || self.persist().is_ok()
    }

    /// Events a step handed out whose caller failed after it (an upload that did not go): they wait for the next call
    /// again (`saved_for_app`), as if never handed out.
    pub fn hand_back(&mut self, events: &[Event<C>]) {
        if self.guest_events.is_some() {
            return;
        }
        let back: Vec<Event<C>> = events
            .iter()
            .filter_map(|event| {
                self.state.handed.iter().position(|e| e == event).map(|at| self.state.handed.remove(at))
            })
            .collect();
        if !back.is_empty() {
            self.state.events.splice(0..0, back);
            // Not saved: they are handed out again after a restart anyway.
            let _ = self.persist();
        }
    }

    /// Ends a public operation: saves and hands out the events. After an error they wait for the next call.
    fn finish<T>(&mut self, result: Result<T>) -> Result<Vec<Event<C>>> {
        // Taken back, or gone on with from here: nothing is handed out twice.
        if self.line_open() {
            return Err(line::closed());
        }
        if let Some(returned) = self.guest_events {
            // A guest: the events stay for the app; only those new since the last call are returned.
            let total = self.state.events.len();
            let result = result.map(|_| self.state.events[returned.min(total)..].to_vec());
            let saved = self.persist();
            if saved.is_err() {
                // Not saved, whether the call went or not: the hub sends them again, nothing of it is acknowledged.
                self.received_ids.clear();
                return result.and(saved.map(|()| Vec::new()));
            }
            self.guest_events = Some(total);
            let received = std::mem::take(&mut self.received_ids);
            self.unacked.extend(received);
            return result;
        }
        let previously_handed = self.state.handed.len();
        let result = result.map(|_| {
            let new = std::mem::take(&mut self.state.events);
            let returned = new.to_vec();
            self.state.handed.extend(new);
            returned
        });
        // Handed out before the save (`sync_end_unsaved`): their ids wait in `received_ids` for `save_handed`.
        if self.hand_unsaved {
            self.handed_pending = true;
            self.saves += 1;
            return result;
        }
        match self.persist() {
            // Not saved: nothing is handed out, it waits for the next call.
            Err(error) if result.is_ok() => {
                let handed = self.state.handed.split_off(previously_handed);
                self.state.events.splice(0..0, handed);
                self.received_ids.clear(); // not saved: the hub sends them again
                Err(error)
            }
            Ok(()) => {
                let received = std::mem::take(&mut self.received_ids);
                self.unacked.extend(received);
                result
            }
            _ => result,
        }
    }

    /// `finish` with what the operation made.
    fn finish_with<T: Clone + Default>(&mut self, result: Result<T>) -> Result<(T, Vec<Event<C>>)> {
        let made = result.as_ref().ok().cloned().unwrap_or_default();
        Ok((made, self.finish(result)?))
    }

    /// Like `finish`, for receiving: what arrived before a passing trouble ("not now") is handed out now.
    fn finish_receiving<T>(&mut self, result: Result<T>) -> Result<Vec<Event<C>>> {
        match result {
            // Not a guest's: what was not read may be what it was woken for, so it must know.
            Err(error) if retryable(&error) && !self.state.events.is_empty() && self.guest_events.is_none() => {
                self.finish(Ok(()))
            }
            other => self.finish(other),
        }
    }

    // ---- sessions ----

    fn my_account_key(&self) -> Key {
        identity::account_pair(&self.state.account_secret).map(|pair| identity::account_key(&pair)).unwrap_or_default()
    }

    fn devices_of(&self, user: &str) -> Vec<Slot> {
        if user == self.state.user_id {
            self.state.siblings.clone()
        } else {
            self.state.contacts.get(user).map_or(Vec::new(), |c| c.devices.clone())
        }
    }

    fn roster_keys(&self, user: &str) -> Vec<Key> {
        self.devices_of(user).iter().map(|d| d.key).collect()
    }

    fn knows_device(&self, user: &str, key: &Key, slot: u8) -> bool {
        self.devices_of(user).contains(&Slot { key: *key, slot }) && self.vouched(user, key)
    }

    fn address(&self, user: &str, slot: u8) -> Result<ProtocolAddress> {
        signal::address(&user_bytes(user)?, slot)
    }

    /// This device's address: its account's ACI and its number. Both ends bind their addresses into each message.
    fn local_address(&self) -> Result<ProtocolAddress> {
        self.address(&self.state.user_id, self.state.device_number)
    }

    fn forget_device(&mut self, user: &str) {
        self.forget_gone(|g| g.user == user);
        for device in self.devices_of(user).to_vec() {
            self.forget_chains(user, &device.key);
        }
        self.waits_no_more(|w| hex(&w.user) == user);
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.reads.clear();
            for device in std::mem::take(&mut contact.devices) {
                if let Ok(address) = self.address(user, device.slot) {
                    self.records.delete_session(&address);
                }
            }
        }
    }

    /// All of it or nothing: a session set aside belongs to a device no longer listed.
    fn take_devices(
        &mut self,
        user: &str,
        account_key: Key,
        roster: &[api::Device],
        username: Option<String>,
    ) -> Result<()> {
        self.atomic(|c| c.devices_taken(user, account_key, roster, username))
    }

    fn devices_taken(
        &mut self,
        user: &str,
        account_key: Key,
        roster: &[api::Device],
        username: Option<String>,
    ) -> Result<()> {
        validate_roster(roster)?;
        let own = user == self.state.user_id;
        if own {
            if account_key != self.my_account_key()
                || !roster.iter().any(|d| d.key == self.state.device_key && d.id == self.state.device_number)
            {
                return Err(Error::Protocol("invalid own roster"));
            }
        } else {
            self.pin(user, account_key, username);
        }
        let mut devices: Vec<_> = roster
            .iter()
            .filter(|d| !own || d.key != self.state.device_key)
            .map(|d| Slot { key: d.key, slot: d.id })
            .collect();
        devices.sort_unstable_by_key(|d| d.key);
        let known = self.devices_of(user).to_vec();
        if !own {
            self.note_waiting_devices(user);
        }
        if known != devices {
            for old in &known {
                if !devices.contains(old) {
                    // Another account's device gone altogether: what the hub took from it before is still read (`gone`).
                    match own || devices.iter().any(|d| d.key == old.key) {
                        true => self.records.delete_session(&self.address(user, old.slot)?),
                        false => self.device_gone(user, *old)?,
                    }
                    if !devices.iter().any(|d| d.key == old.key) {
                        self.device_out(user, old.key);
                    }
                    // Kept with its session for what it sent before (`gone`), unless that is gone too.
                    if !devices.iter().any(|d| d.key == old.key) && !self.is_gone(user, old) {
                        self.forget_chains(user, &old.key);
                    }
                }
            }
            for device in devices.iter().filter(|d| !own && !known.contains(d)) {
                self.device_back(user, *device)?;
            }
            let added: Vec<Key> =
                devices.iter().filter(|d| !known.iter().any(|k| k.key == d.key)).map(|d| d.key).collect();
            if own {
                // A device listed after this one joined gets syncs and transcripts at once, and the app is told
                // (Signal's "new device linked"); one dropped from the roster gets nothing from here again.
                if self.state.own_roster_known && !added.is_empty() {
                    self.push_event(Event::DeviceAdded { user: user.to_owned() });
                }
                for old in &known {
                    if !devices.iter().any(|d| d.key == old.key) {
                        self.retire_sibling(old.key);
                    }
                }
                if !added.is_empty() {
                    self.vault_pause = (0, 0);
                }
                self.state.siblings = devices;
                if self.state.own_roster_known && !added.is_empty() {
                    self.catch_up_with(added)?;
                }
            } else {
                self.take_trail(user)?;
                let contact = self.state.contacts.get_mut(user).expect("pinned");
                // Kept permanently (a migration of local data): saves from before multi-device keep no devices per
                // sent message; theirs are the devices known now.
                for plain in contact.sent.iter() {
                    if let Ok(message) = Message::<C>::decode(plain) {
                        contact
                            .sent_devices
                            .entry(message.sent_at_ms)
                            .or_insert_with(|| contact.devices.iter().map(|d| d.key).collect());
                    }
                }
                if !contact.devices.is_empty() && !added.is_empty() {
                    contact.key_due |= contact.accepted && !contact.blocked;
                    contact.key_tries = 0;
                }
                // A contact's added device is no event (Signal tells of none): only this account's own are.
                // A session deleted above, or one with a device new here, starts anew: nothing is known of it.
                contact.turns.retain(|t| devices.iter().any(|d| d.key == t.device && known.contains(d)));
                contact.reads.retain(|r| devices.iter().any(|d| d.key == r.device));
                contact.devices = devices;
                self.note_waiting_devices(user);
            }
        }
        // What waits for the user is encrypted for its devices and sessions as they are now.
        for item in self.state.outbox.iter_mut().filter(|item| item.user == user) {
            item.payloads.clear();
        }
        Ok(())
    }

    fn read_before_roster(&mut self, user: &str, roster: &[api::Device]) -> Result<()> {
        if self.devices_of(user).iter().any(|old| !roster.iter().any(|d| d.key == old.key && d.id == old.slot)) {
            self.receive_all(0)?;
        }
        Ok(())
    }

    fn own_roster_due(&self) -> bool {
        !self.state.user_id.is_empty()
            && (self.state.own_roster_at == 0 || passed((self.clock)(), self.state.own_roster_at, 24 * HOUR_MS))
    }

    fn refresh_own_roster(&mut self) -> Result<()> {
        // An extension with too little time leaves it to the app.
        if !self.own_roster_due() || self.guest_events.is_some() && self.puts_off() {
            return Ok(());
        }
        let user = self.state.user_id.clone();
        let handle = Handle::user(&user_bytes(&user)?);
        // A save of the first multi-device build knew its siblings without saying so.
        if self.state.own_roster_at > 0 && !self.state.siblings.is_empty() {
            self.state.own_roster_known = true;
        }
        let refresh = self.lookup(&handle, 0, Vec::new()).and_then(|(found, _)| {
            self.read_before_roster(&user, &found.devices)?;
            self.take_devices(&user, found.account_key, &found.devices, None)
        });
        match refresh {
            Ok(()) => {
                self.state.own_roster_at = (self.clock)().max(1);
                if !std::mem::replace(&mut self.state.own_roster_known, true) {
                    // Joined an account with devices: they read the storage, and learn of this one if they had not.
                    self.queue_sync(oyip::seal::control::SyncMessage::StorageChanged)?;
                }
            }
            Err(error) => {
                // Asked again in an hour, not at every turn.
                self.state.own_roster_at = (self.clock)().saturating_sub(23 * HOUR_MS).max(1);
                self.note(format!("own roster: {error}"));
            }
        }
        self.persist()
    }

    /// Starts a session with the user's device from its bundle: PQXDH, against the account key's identity (spec 3.1).
    fn take_bundles(&mut self, user: &str, account_key: Key, bundles: &[api::Bundle]) -> Result<()> {
        let identity = signal::identity_of(&account_key)?;
        for bundle in bundles {
            let Some(slot) = self.devices_of(user).iter().find(|d| d.key == bundle.device_key).map(|d| d.slot) else {
                continue;
            };
            let address = self.address(user, slot)?;
            // Never a new session over one that could not be read.
            if self.records.usable_checked(&address)? {
                continue;
            }
            let key = |bytes: &[u8]| libsignal_protocol::PublicKey::deserialize(bytes);
            let parsed = (|| {
                PreKeyBundle::new(
                    bundle.registration_id,
                    DeviceId::new(slot).map_err(|_| SignalProtocolError::InvalidArgument("slot".into()))?,
                    match &bundle.one_time {
                        Some(one) => Some((one.id.into(), key(one.key.as_slice())?)),
                        None => None,
                    },
                    bundle.signed.id.into(),
                    key(bundle.signed.key.as_slice())?,
                    bundle.signed.signature.as_slice().to_vec(),
                    bundle.kyber.id.into(),
                    libsignal_protocol::kem::PublicKey::deserialize(bundle.kyber.key.as_slice())?,
                    bundle.kyber.signature.as_slice().to_vec(),
                    identity,
                )
            })();
            let started = parsed.and_then(|parsed| {
                self.records.trust(&address, identity);
                let local = self.local_address().map_err(|_| SignalProtocolError::InvalidArgument("me".into()))?;
                let records = &mut self.records;
                signal::now(process_prekey_bundle(
                    &address,
                    &local,
                    &mut records.sessions,
                    &mut records.identities,
                    &parsed,
                    SystemTime::now(),
                    &mut rand::rng(),
                ))
            });
            if let Err(error) = started {
                self.drop_one(format!("bundle: {error}"));
            }
        }
        Ok(())
    }

    /// Whether the user's known device has no session a message can go on now: none yet, or one gone stale.
    fn no_session(&self, user: &str) -> bool {
        self.missing_session(user, &[])
    }

    fn missing_session(&self, user: &str, audience: &[Key]) -> bool {
        self.devices_of(user)
            .iter()
            .filter(|d| audience.is_empty() || audience.contains(&d.key))
            .any(|d| self.address(user, d.slot).map_or(true, |a| !self.records.usable(&a)))
    }

    /// A recipient whose device is unknown (a group member never written to): looked up before encrypting.
    fn roster_unknown(&self, user: &str) -> bool {
        user != self.state.user_id && self.devices_of(user).is_empty()
    }

    /// A new session with the user's device from a bundle the hub hands out (a usable session is named as had, so no
    /// prekey is spent), its device taken in on the way.
    fn fetch_bundles(&mut self, user: &str) -> Result<()> {
        let mut have: Vec<Key> = Vec::new();
        for device in self.devices_of(user).iter() {
            let usable = match self.address(user, device.slot) {
                Ok(address) => self.records.usable_checked(&address)?,
                Err(_) => false,
            };
            if usable {
                have.push(device.key);
            }
        }
        if user == self.state.user_id {
            have.push(self.state.device_key);
        }
        let (found, username) = self.lookup(&Handle::user(&user_bytes(user)?), api::LOOKUP_PREKEYS, have)?;
        if hex(&found.user_id) != user {
            return Err(Error::Protocol("the hub answered for another user"));
        }
        self.read_before_roster(user, &found.devices)?;
        self.take_devices(user, found.account_key, &found.devices, username)?;
        if self.state.contacts.get(user).is_some_and(|c| c.unconfirmed) {
            return Err(Error::Unconfirmed);
        }
        self.take_bundles(user, found.account_key, &found.bundles)?;
        self.note_outdated(user);
        Ok(())
    }

    /// Notes whether the hub named a device of a contact it has no prekeys for: an app too old for sessions.
    fn note_outdated(&mut self, user: &str) {
        let outdated = self.no_session(user);
        let now = (self.clock)();
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.outdated_at = if outdated { now.max(1) } else { 0 };
        }
    }

    /// A contact noted as too old whose device has a session now (after its update) is not any more.
    fn note_updated(&mut self, user: &str) {
        if !self.no_session(user) {
            if let Some(contact) = self.state.contacts.get_mut(user).filter(|c| c.outdated_at > 0) {
                contact.outdated_at = 0;
            }
        }
    }

    /// One encryption per addressed device, advanced together in the caller's transaction: a payload each, with its
    /// one copy (spec 3.2, Signal's per-device message), and the roster they were made for.
    fn encrypt_for(
        &mut self,
        user: &str,
        plain: &[u8],
        plaintext: bool,
        audience: &[Key],
    ) -> Result<(Vec<DevicePayload>, Vec<Key>)> {
        let account_key = if user == self.state.user_id {
            self.my_account_key()
        } else {
            self.state.contacts.get(user).ok_or(Error::Protocol("user"))?.account_key
        };
        // The content's time, as Signal's envelope shows it: what a decryption error names (3.2).
        let sent_at = match plaintext {
            true => self.wall(),
            false => decode::<Plain>(plain)
                .ok()
                .and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok())
                .map_or(0, |m| m.sent_at_ms),
        };
        let told = match plaintext {
            true => None,
            false => self.reads_told(plain)?,
        };
        let mut payloads = Vec::new();
        let mut keys = Vec::new();
        for device in self.devices_of(user).to_vec() {
            if !audience.is_empty() && !audience.contains(&device.key) {
                continue;
            }
            // A device the contact's identity does not vouch for (spec 2.6) gets nothing, nor an own one gone before.
            let retired = user == self.state.user_id && self.state.siblings_retired.contains(&device.key);
            if retired || !self.vouched(user, &device.key) {
                continue;
            }
            let copy = if plaintext {
                ForDevice { device_key: device.key, kind: KIND_PLAINTEXT, message: plain.to_vec().into() }
            } else {
                let address = self.address(user, device.slot)?;
                self.records.trust(&address, signal::identity_of(&account_key)?);
                let local = self.local_address()?;
                let plain = told.as_deref().filter(|_| self.reads(user, &device.key).is_some()).unwrap_or(plain);
                let records = &mut self.records;
                let message = signal::now(message_encrypt(
                    plain,
                    &address,
                    &local,
                    &mut records.sessions,
                    &mut records.identities,
                    SystemTime::now(),
                    &mut rand::rng(),
                ))
                .map_err(signal::signal)?;
                ForDevice {
                    device_key: device.key,
                    kind: if message.message_type() == CiphertextMessageType::PreKey {
                        KIND_PREKEY
                    } else {
                        KIND_MESSAGE
                    },
                    message: message.serialize().to_vec().into(),
                }
            };
            let payload = Payload {
                account_key: self.my_account_key(),
                device_key: self.state.device_key,
                device_id: self.state.device_number,
                sent_at,
                copies: vec![copy],
            };
            keys.push(device.key);
            payloads.push(DevicePayload { device: device.slot, payload: encode(&payload) });
        }
        if payloads.is_empty() {
            return Err(Error::Protocol("no devices"));
        }
        if !plaintext {
            self.turned(user, &keys);
        }
        if !plaintext && audience.is_empty() && self.state.contacts.get(user).is_some_and(|c| c.trail_out) {
            self.take_trail(user)?;
        }
        if !plaintext && audience.is_empty() {
            if let Some(sent) = self.state.contacts.get_mut(user).and_then(|c| c.sent_devices.get_mut(&sent_at)) {
                *sent = keys;
            }
        }
        Ok((payloads, self.roster_keys(user)))
    }

    /// Pins a contact's account key; another key is an identity change: its device and session go.
    fn pin(&mut self, user: &str, account_key: Key, handle: Option<String>) {
        // Stateless (a service's, spec 4.3): the hub's key is taken as it comes (server trust), with no hold and no
        // warning; the session goes as for anyone, since it was with the key of before.
        let stateless = self.state.stateless;
        // First seen here: against the key the person checked on another device of the account, if any (spec 2.3).
        if self.state.contacts.get(user).is_none_or(|c| c.account_key == [0; 32]) {
            self.first_binding(user);
        }
        let contact =
            self.state.contacts.entry(user.to_owned()).or_insert_with(|| Contact { account_key, ..Contact::default() });
        if contact.account_key != account_key {
            let another = contact.has_key();
            let known = another && !stateless;
            contact.account_key = account_key;
            // A checked contact's new key is held until confirmed: the warning before the message (spec 2.3).
            // Stateless: a hold from before the flag goes too. A mark counts only for a key that is here; the first
            // key is no change, so nothing is held.
            let checked = known && (contact.verified || contact.code);
            contact.unconfirmed = !stateless && (contact.unconfirmed || checked);
            (contact.verified, contact.code) = (false, false);
            // The first key ends nothing: what waits here of theirs waited for it.
            if another {
                self.forget_device(user);
            }
            if known {
                self.push_event(Event::IdentityChanged { user: user.to_owned() });
            }
        }
        if let Some(handle) = handle {
            self.take_handle(user, handle);
        }
    }

    pub(crate) fn probe_service(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|c| c.probe_service && !c.chat)
    }

    /// A handle the hub says is this user's now: no other contact is known by it any more (it was theirs once).
    fn take_handle(&mut self, user: &str, shown: String) {
        if same_name(&shown, PROBE_HANDLE) {
            self.open_page_of(user);
            let added = self.state.lists.friend(user).is_some_and(|f| !f.removed.value);
            if let Some(contact) = self.state.contacts.get_mut(user) {
                contact.probe_service = true;
                contact.chat |= added;
                if !contact.chat {
                    contact.key_due = false;
                }
            }
        }
        // Only those that had the name change (each noted as changed).
        let had: Vec<String> =
            (self.state.contacts.indexed(&Ix::Name(oyip::net::handle::skeleton(&shown))).into_iter())
                .filter(|other| other != user)
                .collect();
        for other in had {
            if let Some(contact) = self.state.contacts.get_mut(&other) {
                contact.handles.retain(|h| !same_name(h, &shown));
            }
        }
        if let Some(contact) = self.state.contacts.get_mut(user) {
            note_handle(contact, shown);
        }
    }

    /// The user a handle names, if known: by id, or by a handle in any spelling ("yogpt" finds "YoGPT").
    fn known_user(&self, handle: &Handle) -> Option<String> {
        if handle.kind == KIND_USER {
            return Some(hex(handle.value.as_slice()));
        }
        let shown = handle.display();
        self.state.contacts.find(&Ix::Name(oyip::net::handle::skeleton(&shown))).map(|(user, _)| user)
    }

    /// The own handles: sending to them is sending to oneself.
    fn is_me(&self, handle: &Handle) -> bool {
        match handle.kind {
            KIND_USER => hex(handle.value.as_slice()) == self.state.user_id,
            KIND_USERNAME => self.state.username.as_deref().is_some_and(|mine| same_name(mine, &handle.display())),
            _ => false,
        }
    }

    fn has_chat(&self, user: &str) -> bool {
        !self.devices_of(user).is_empty()
    }

    /// `start_chat`, but past the hub's limit (`429`) a user known by id is written to all the same: the message waits
    /// in the saved outbox, which asks for their keys once the hub takes requests. A name has to be asked first: refused
    /// until then, without asking the hub.
    fn chat_or_wait(&mut self, handle: &Handle) -> Result<String> {
        let chat = self.start_chat(handle);
        if handle.kind != KIND_USER || !chat.as_ref().is_err_and(outbox::is_limit) {
            return chat;
        }
        let user = hex(handle.value.as_slice());
        self.state.contacts.entry(user.clone()).or_default();
        Ok(user)
    }

    /// Starts writing to whoever `handle` names (spec 3.1), with a bundle; returns the user id.
    fn start_chat(&mut self, handle: &Handle) -> Result<String> {
        self.asking(|c| c.start_chat_now(handle))
    }

    fn start_chat_now(&mut self, handle: &Handle) -> Result<String> {
        let (found, username) = self.lookup(handle, api::LOOKUP_PREKEYS, Vec::new())?;
        let peer = hex(&found.user_id);
        if handle.kind == KIND_USER && found.user_id.as_slice() != handle.value.as_slice() {
            return Err(Error::Protocol("the hub answered for another user"));
        }
        if peer == self.state.user_id {
            return Err(Error::Protocol("sending to oneself"));
        }
        if found.devices.is_empty() {
            return Err(Error::Protocol("no devices"));
        }
        // The name as its owner writes it; from a hub that does not tell, as it was typed.
        let shown = username.or_else(|| (handle.kind != KIND_USER).then(|| handle.display()));
        self.read_before_roster(&peer, &found.devices)?;
        self.pin(&peer, found.account_key, shown);
        if self.state.contacts.get(&peer).is_some_and(|c| c.unconfirmed) {
            return Err(Error::Unconfirmed);
        }
        self.atomic(|c| {
            c.take_devices(&peer, found.account_key, &found.devices, None)?;
            c.take_bundles(&peer, found.account_key, &found.bundles)?;
            c.note_outdated(&peer);
            let contact = c.state.contacts.get_mut(&peer).ok_or(Error::Internal("contact"))?;
            contact.chat |= !contact.probe_service;
            // Added from here: accepted, and told this account's profile key (spec 3.3).
            if !contact.accepted {
                contact.accepted = true;
                contact.key_due = true;
            }
            c.persist()
        })?;
        Ok(peer)
    }

    /// Device-local content timestamps, also used for replay and resend.
    fn next_sent_at(&mut self) -> u64 {
        let (wall, floor) = (self.wall(), self.state.last_sent_ms);
        let at = if floor >= wall + SIGN_AHEAD_MS { wall } else { wall.max(floor + 1) };
        self.state.last_sent_ms = at;
        at
    }

    /// Queues a message for a user: one path with a group's messages (`queue`).
    fn send_message(&mut self, user: &str, content: C) -> Result<()> {
        if self.state.contacts.get(user).is_some_and(|c| c.unconfirmed) {
            return Err(Error::Unconfirmed);
        }
        let shown = shown(&content) && !self.probe_service(user);
        self.queue(&[user.to_owned()], None, content)?;
        if shown {
            self.accept_writing(user);
            if let Some(contact) = self.state.contacts.get_mut(user) {
                contact.chat = true;
            }
            self.keep_friend(user);
        }
        Ok(())
    }

    /// Writing to someone accepts them (spec 3.3): they get this account's profile key.
    fn accept_writing(&mut self, user: &str) {
        // Looked at first: one not changed is not noted (each noted is written again).
        let new = |c: &Contact| !(c.accepted && c.written_to) && (!c.probe_service || c.chat);
        if !self.state.contacts.get(user).is_some_and(|c| new(&c)) {
            return;
        }
        let accepted = self.state.contacts.get(user).is_some_and(|c| c.accepted);
        self.said_yes(user).key_due |= !accepted;
    }

    // ---- what the app calls ----

    pub fn send_ping(&mut self, to: &str) -> Result<Vec<Event<C>>> {
        self.send(to, C::default())
    }

    /// Explicitly adding or writing to the probe service makes it an ordinary contact.
    pub(crate) fn promote_contact(&mut self, user: &str) {
        // Looked at first: one not changed is not noted (each noted is written again).
        if !self.state.contacts.get(user).is_some_and(|c| c.probe_service && !c.chat) {
            return;
        }
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.chat = true;
            contact.accepted = true;
            contact.key_due = true;
            let key = contact.profile_key;
            if key.is_some() {
                self.store_key(user, key);
            }
        }
    }

    /// Sends a message: starts writing to the user if this device has not yet (spec 3.1).
    pub fn send(&mut self, to: &str, content: C) -> Result<Vec<Event<C>>> {
        let pinned = self.pinned_contact(to);
        let mut result = self.send_inner(to, content.clone());
        // A pinned contact's name whose account the hub no longer knows (its handles forgotten): the name may be
        // someone else's now, so it is asked of the hub once (spec 3.1).
        if result.is_err() && pinned.is_some() && self.name_left(to, pinned.as_deref()) {
            result = self.send_inner(to, content);
        }
        self.finish_sent(result)
    }

    /// Whether a typed name that resolved locally to `pinned` no longer does, its account gone: `shared::send` and
    /// `send` then ask the hub for it once (spec 3.1).
    pub fn name_left(&self, to: &str, pinned: Option<&str>) -> bool {
        pinned.is_some_and(|user| {
            self.state.contacts.get(user).is_some_and(|c| c.gone) && self.pinned_contact(to).as_deref() != Some(user)
        })
    }

    /// `finish` for a send: queued and saved before it went (3.2), so a later failed save does not make it unsent
    /// (`Save` would make the app send a second message).
    pub(crate) fn finish_sent(&mut self, result: Result<()>) -> Result<Vec<Event<C>>> {
        let queued = result.is_ok();
        match self.finish(result) {
            Err(Error::Save(_)) if queued => Ok(Vec::new()),
            other => other,
        }
    }

    /// Answers a Yo just received by sync, before its deferred maintenance. No inbox fetch.
    pub fn echo_ping(&mut self, user: &str) -> Result<Vec<Event<C>>> {
        if Handle::parse(user)?.kind != KIND_USER {
            return Err(Error::Protocol("echo requires a user id"));
        }
        let result = self.send_inner(user, C::default());
        self.finish_sent(result)
    }

    fn send_inner(&mut self, to: &str, content: C) -> Result<()> {
        if self.replaced.get() {
            return Err(Error::Replaced);
        }
        let handle = Handle::parse(to)?;
        if self.is_me(&handle) {
            return Err(Error::Protocol("sending to oneself"));
        }
        if !shown(&content) {
            return Err(Error::Protocol("not content to send"));
        }
        let user = self.send_target(&handle)?;
        // Their page of the storage, if kept unopened: a block of theirs holds before anything goes.
        if let Some(user) = &user {
            self.page_of_opened(user)?;
        }
        self.check_sendable(user.as_deref())?;
        let peer = match user.filter(|u| self.has_chat(u)) {
            Some(user) => user,
            None => self.chat_or_wait(&handle)?,
        };
        // A user known only now (a lookup): their page, and so their block, before anything goes.
        self.page_of_opened(&peer)?;
        self.check_sendable(Some(&peer))?;
        // Writing back accepts a request.
        self.promote_contact(&peer);
        self.accept_writing(&peer);
        // Saved with the message and the due profile key ahead of it, or not made at all (spec 3.2); its envelope is
        // made in the same step, so one save precedes its leaving.
        self.atomic(|c| {
            c.queue_key(&peer)?;
            c.send_message(&peer, content)?;
            c.encrypt_waiting(&peer);
            c.persist()
        })?;
        self.refused_for_good.remove(&peer);
        self.deliver_now()?;
        self.refused_send(&peer)?;
        // The hub knows the user no more: the message went nowhere. Its app too old: the message waits for it.
        self.check_sendable(Some(&peer))?;
        match self.state.contacts.get(&peer) {
            Some(contact) if contact.outdated_at > 0 => Err(Error::Outdated),
            _ => Ok(()),
        }
    }

    /// The pinned contact a typed name names, with a chat to it: resolved locally, like picking it from the list
    /// (spec 3.1); a changed device list comes back as `409 Devices` on delivery (3.2).
    fn pinned_user(&self, handle: &Handle) -> Option<String> {
        if handle.kind == KIND_USER || self.is_me(handle) {
            return None;
        }
        self.known_user(handle).filter(|u| self.has_chat(u))
    }

    /// `pinned_user` of a typed name: `None` for a user id, a name no pinned contact has, or no name.
    pub fn pinned_contact(&self, to: &str) -> Option<String> {
        Handle::parse(to).ok().and_then(|handle| self.pinned_user(&handle))
    }

    /// The user a send goes to: a pinned contact's name locally (`pinned_user`), any other username asked of the hub
    /// now (without spending a prekey). `None`: no contacts yet, the first lookup asks.
    pub(crate) fn send_target(&mut self, handle: &Handle) -> Result<Option<String>> {
        if handle.kind == KIND_USER {
            return Ok(Some(hex(handle.value.as_slice())));
        }
        if let Some(user) = self.pinned_user(handle) {
            return Ok(Some(user));
        }
        if self.state.contacts.is_empty() {
            return Ok(None);
        }
        let (found, username) = self.asking(|c| c.lookup(handle, 0, Vec::new()))?;
        let id = hex(&found.user_id);
        if id == self.state.user_id {
            return Err(Error::Protocol("sending to oneself"));
        }
        if self.state.contacts.contains_key(&id) {
            self.take_handle(&id, username.unwrap_or_else(|| handle.display()));
        }
        Ok(Some(id))
    }

    /// Whether a message may go to a contact: not blocked, not waiting for a confirmation, not gone.
    fn check_sendable(&self, user: Option<&str>) -> Result<()> {
        match user.and_then(|u| self.state.contacts.get(u)) {
            Some(contact) if contact.gone => Err(Error::NoSuchAccount),
            Some(contact) if contact.blocked => Err(Error::Blocked),
            Some(contact) if contact.unconfirmed => Err(Error::Unconfirmed),
            _ => Ok(()),
        }
    }

    /// `send` in three steps, so a caller sharing the client behind a lock need not hold it while the message travels:
    /// `send_begin` (locked) encrypts and takes what can go, `Deliveries::send` (unlocked) posts, `send_end` (locked)
    /// takes the answers. Only to a sendable contact with a session, and with a group's endorsement if it needs one;
    /// `None`, with nothing changed: `send` instead.
    pub fn send_begin(&mut self, to: &str, content: C) -> Option<Deliveries> {
        if self.replaced.get() {
            return None;
        }
        let handle = Handle::parse(to).ok()?;
        // A typed name is discovery; bindings resolve it through whois.
        if handle.kind != KIND_USER || self.is_me(&handle) || !shown(&content) {
            return None;
        }
        let user = self.known_user(&handle)?;
        let contact = self.state.contacts.get(&user)?;
        if contact.blocked
            || contact.unconfirmed
            || contact.gone
            || contact.devices.is_empty()
            || self.no_session(&user)
            || self.endorsements_first(&user)
            || self.listed_first(&user)
        {
            return None;
        }
        self.atomic(|c| {
            c.promote_contact(&user);
            c.accept_writing(&user);
            c.queue_key(&user)?;
            c.send_message(&user, content)?;
            c.encrypt_waiting(&user); // its envelope in the same save
            c.persist()
        })
        .ok()?;
        self.refused_for_good.remove(&user);
        let mut deliveries = self.deliveries().unwrap_or_else(|_| self.no_deliveries());
        deliveries.to = Some(user);
        Some(deliveries)
    }

    /// A delivery to `user` the hub refused for good since the send began: that send's answer (Oy#2).
    fn refused_send(&mut self, user: &str) -> Result<()> {
        match self.refused_for_good.remove(user) {
            Some(status) => Err(Error::Refused(status)),
            None => Ok(()),
        }
    }

    fn no_deliveries(&self) -> Deliveries {
        Deliveries {
            transport: self.transport.clone(),
            items: Vec::new(),
            to: None,
            certificate: None,
            awaited: false,
            again: 0,
            last_seq: 0,
            _going: Default::default(),
        }
    }

    /// Users whose envelopes are on their way to the hub.
    pub(crate) fn on_their_way(&self) -> BTreeSet<String> {
        self.delivering.iter().filter(|(_, going)| going.strong_count() > 0).map(|(user, _)| user.clone()).collect()
    }

    /// Whether envelopes to `user` are on their way to the hub.
    pub(crate) fn on_its_way(&self, user: &str) -> bool {
        self.delivering.get(user).is_some_and(|going| going.strong_count() > 0)
    }

    /// The outbox without the client, like `send_begin` without a message. Ended with `send_end`.
    pub fn deliver_begin(&mut self) -> Result<Deliveries> {
        if self.replaced.get() {
            return Err(Error::Replaced);
        }
        // Whatever it changes, saved or not: answers to questions under way are for the state before.
        self.saves += 1;
        self.prepare()?;
        let mut deliveries = self.next_deliveries()?;
        // The hub is asked anyway: a certificate due soon is renewed beside it.
        if deliveries.certificate.is_none() {
            deliveries.certificate = self.certificate_ask(false);
        }
        Ok(deliveries)
    }

    /// Deliveries whose answers were never taken (`shared::Locked::forget`): their users are no longer on their way.
    pub fn forget_deliveries(&mut self, deliveries: &Deliveries) {
        for item in &deliveries.items {
            self.delivering.remove(&item.user);
            item.once.iter().for_each(|(user, _)| drop(self.delivering.remove(user)));
        }
        if deliveries.certificate.is_some() {
            self.certificate_unasked();
        }
    }

    /// Takes the answers to deliveries: `More` when the hub took them all and more can go now; else what `send`
    /// returns. What the hub did not take waits in the outbox.
    pub fn send_end(&mut self, deliveries: &Deliveries, answers: Vec<Option<Answer>>) -> Sent<C> {
        let certified = self.certified(deliveries, &answers);
        let all_taken = answers.len() == deliveries.answers()
            && answers
                .iter()
                .zip(&deliveries.items)
                .all(|(answer, item)| matches!(answer, Some(Ok(r)) if settled(r.status, item)));
        // What waited for the certificate goes with it; a renewal that failed holds nothing back.
        let more = if deliveries.awaited { matches!(certified, Ok(true)) } else { all_taken };
        let result = match self.delivered(deliveries, answers).map(|again| again || self.listed_due()) {
            // In rounds the way of what goes again is the caller's too.
            // So often only, as `deliver`: then it waits. Made and not sent, its users would stay marked as on their way.
            Ok(true) if self.line.is_some() && deliveries.again >= DEVICE_ROUNDS => Ok(()),
            Ok(true) if self.line.is_some() => match self.prepare().and_then(|()| self.next_deliveries()) {
                Ok(mut again) if !again.is_empty() => {
                    (again.to, again.again) = (deliveries.to.clone(), deliveries.again + 1);
                    return Sent::More(again);
                }
                again => again.map(drop),
            },
            Ok(true) => self.deliver(),
            Ok(false) if more && self.check_sendable(deliveries.to.as_deref()).is_ok() => match self.deliveries() {
                Ok(mut more) if !more.is_empty() => {
                    more.to = deliveries.to.clone();
                    return Sent::More(more);
                }
                Ok(_) => Ok(()),
                Err(error) => Err(error),
            },
            Ok(false) => certified.map(drop),
            Err(error) => Err(error),
        };
        let result = result.and_then(|()| self.still_listed());
        // As `send`: what was queued waits, it is not told as unsent (the app would send it a second time).
        let result = outbox::queued(result).and_then(|()| match deliveries.to.as_deref() {
            Some(to) => self.refused_send(to).and_then(|()| self.check_sendable(Some(to))),
            None => Ok(()),
        });
        Sent::Done(self.finish_sent(result))
    }

    /// What another process (the notification service) received and saved for the app, handed out now.
    pub fn saved_for_app(&mut self) -> Result<Vec<Event<C>>> {
        if self.state.events.is_empty() {
            return Ok(Vec::new());
        }
        self.finish(Ok(()))
    }

    /// Waits up to `wait_s` seconds for mail and processes it. Returns once it is saved; the hub's ack and the work
    /// after it wait for `after_sync` or the next call.
    pub fn sync(&mut self, wait_s: u64) -> Result<Vec<Event<C>>> {
        let wait = self.sync_begin(wait_s)?;
        let response = wait.send();
        self.sync_end(&wait, response)
    }

    /// `sync` in three steps, so the client's lock is not held through the long poll: `sync_begin` (locked) delivers
    /// and signs, `InboxWait::send` (unlocked) waits, `sync_end` (locked) processes the answer against the state as it
    /// is then. The hub checks the signature's time before the wait, so signing early is fine.
    pub fn sync_begin(&mut self, wait_s: u64) -> Result<InboxWait> {
        Ok(self.sync_begin_with(wait_s, true, true)?.0)
    }

    /// `sync_begin` for a client shared behind a lock (the bindings' turn): the outbox is only taken, as
    /// `deliver_begin`; its way to the hub is the caller's, without the lock (`Deliveries::send`, then `send_end`). The
    /// turn is then not held while envelopes travel, so the other processes on the state (the notification service) do
    /// not wait for them. `None`: nothing to take (a guest leaves the outbox to the app).
    pub fn sync_begin_shared(&mut self, wait_s: u64) -> Result<(InboxWait, Option<Deliveries>)> {
        self.sync_begin_with(wait_s, false, true)
    }

    /// Like `sync_begin_shared`, but also leaves inbox acknowledgements to the caller (`ack_begin` →
    /// `InboxAck::send` → `ack_end`) so a slow cross-region `POST /v1/inbox/ack` never blocks under the client lock.
    pub fn sync_begin_shared_no_ack(&mut self, wait_s: u64) -> Result<(InboxWait, Option<Deliveries>)> {
        self.sync_begin_with(wait_s, false, false)
    }

    /// Signs a `POST /v1/inbox/ack` for up to `MAX_ACK` saved inbox ids so the caller can send it outside the client
    /// lock via `InboxAck::send` and finish with `ack_end`. The ids stay queued in memory until `ack_end` sees `204`,
    /// so a dropped or failed send loses nothing; call `ack_begin` again to retry with a fresh signature or drain the
    /// next batch.
    pub fn ack_begin(&mut self) -> Option<InboxAck> {
        if self.unacked.is_empty() {
            return None;
        }
        self.unacked.sort_unstable();
        self.unacked.dedup();
        let ids: Vec<u64> = self.unacked.iter().copied().take(oyip::net::limits::MAX_ACK).collect();
        let body = encode(&api::Ack { ids: ids.clone() });
        let (headers, _) = self.sign("POST", api::INBOX_ACK, &body);
        Some(InboxAck { transport: self.transport.clone(), headers, body, ids })
    }

    /// Applies the hub's answer to `InboxAck::send`: removes only the acknowledged ids on `204` (keeping any added
    /// while the ack was in flight), adjusts the clock on `401`, and reports `Error::Replaced` on `410` (preserving
    /// the inactive-device reason). Returns `Ok(true)` when acknowledged, `Ok(false)` when the ids remain queued for
    /// retry via a fresh `ack_begin`.
    pub fn ack_end(&mut self, ack: &InboxAck, response: std::result::Result<Response, String>) -> Result<bool> {
        match response {
            Ok(response) if response.status == status::NO_CONTENT => {
                self.unacked.retain(|id| !ack.ids.contains(id));
                Ok(true)
            }
            Ok(response) if response.status == status::GONE => {
                self.replaced.set(true);
                if response.body.as_slice() == hub::REMOVED_INACTIVE {
                    self.removed_inactive.set(true);
                }
                self.unacked.clear();
                Err(Error::Replaced)
            }
            Ok(response) if response.status == status::UNAUTHORIZED => {
                self.hub_told_time(&response);
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn sync_begin_with(&mut self, wait_s: u64, deliver: bool, ack: bool) -> Result<(InboxWait, Option<Deliveries>)> {
        self.refresh_own_roster()?;
        self.not_read = None;
        // What the last sync left (`after_sync`), then the outbox; a guest leaves the outbox to the app.
        let before = self.after_sync_inner(deliver, ack).and_then(|()| match self.guest_events {
            Some(_) => Ok(()),
            None if deliver => self.deliver().and_then(|()| self.refresh_certificate()),
            None => Ok(()),
        });
        if let Err(error) = before {
            if !retryable(&error) {
                self.persist()?;
                return Err(error);
            }
        }
        // Tried just now: the hub may have asked for a pause.
        if let Some(error) = self.not_read.take() {
            return Err(error);
        }
        // The inbox's answer is processed in `sync_end`, without `receive_all`: the storage first.
        self.storage_fetched()?;
        // No longer than until what is parked, or a friend's new key, is worth another try.
        let due = self.deferred_due().into_iter().chain(self.key_due()).min();
        let wait_s = due.map_or(wait_s, |ms| wait_s.min(ms.div_ceil(1000)));
        let path = receive::inbox_path(wait_s, self.asks_missed());
        let (headers, time) = self.sign("GET", &path, &[]);
        // Idempotent GET: a signature collision after a crash is retried by sync_end.
        let mut wait = InboxWait { transport: self.transport.clone(), path, headers, time, certificate: None };
        if self.guest_events.is_some() {
            wait.certificate = self.certificate_ask(false).map(certificate::Beside::new);
        }
        // Taken last: nothing after it may fail and leave its users marked as on their way.
        let deliveries = match self.guest_events {
            Some(_) => None,
            None if deliver => None,
            None => match self.deliver_begin() {
                Ok(deliveries) => Some(deliveries).filter(|d| !d.is_empty()),
                Err(error) if retryable(&error) => None,
                Err(error) => {
                    self.persist()?;
                    return Err(error);
                }
            },
        };
        Ok((wait, deliveries))
    }

    /// Processes what `InboxWait::send` brought and fetches the rest; saves and hands out the events. The hub is
    /// acknowledged only what was saved, and the rest of the work waits for `after_sync` or the next `sync_begin`.
    pub fn sync_end(
        &mut self,
        wait: &InboxWait,
        response: std::result::Result<Response, String>,
    ) -> Result<Vec<Event<C>>> {
        let mut saved_later = Vec::new();
        (self.guest_more, self.guest_left) = (false, false);
        let mut left = false;
        if let Some(answer) = wait.certificate.as_ref().and_then(certificate::Beside::answer) {
            // Not taken in: asked for again with the next request (a `410` the inbox says as well).
            let _ = self.certificate_answered(&answer);
        }
        let received = response
            .map_err(Error::Network)
            .and_then(|response| match response.status {
                // As `signed`: the same signature seen before (another process of this device), or a time outside the
                // hub's window (its time kept): asked anew.
                status::UNAUTHORIZED => {
                    self.hub_told_time(&response);
                    self.receive_all(0).map(|()| false)
                }
                _ => self.inbox(response, wait.time, true).map(|(more, ids)| {
                    saved_later = ids;
                    more
                }),
            })
            .and_then(|more| match more {
                // Handed out now, the rest with the next sync.
                true if self.in_parts => {
                    left = true;
                    Ok(())
                }
                true => self.receive_all(0),
                false => Ok(()),
            });
        self.guest_more = left || self.guest_events.is_some() && (self.guest_left || received.is_err());
        if matches!(received, Err(Error::Replaced)) {
            self.replaced.set(true);
        }
        if received.is_ok() && !left && !self.guest_late() {
            self.refresh_groups_quietly();
        }
        // A guest does none of the work after (the app does): it only acknowledges. Nor is it due between two parts.
        if received.is_ok() && !left && self.guest_events.is_none() {
            self.after_due = true;
        }
        if received.is_ok()
            && saved_later.is_empty()
            && self.received_ids.is_empty()
            && self.state.events.is_empty()
            && self.state.deferred.is_empty()
        {
            // Only GET signing and maintenance hints changed.
            return Ok(Vec::new());
        }
        let events = self.finish_receiving(received);
        // Handed out only once saved: from now on the hub may forget them. Not saved yet: with the others, at the save.
        if events.is_ok() {
            match self.hand_unsaved {
                true => self.received_ids.extend(saved_later),
                false => self.unacked.extend(saved_later),
            }
        }
        events
    }

    /// Whether the last `sync` or `maintenance` left envelopes at the hub: in parts (`receive_in_parts`), or a guest its rest (it takes in
    /// one answer a call, `GUEST_BATCH` at a time). It syncs again for them, a guest as long as it has time. The turn is
    /// free between, and nothing piles up.
    pub fn inbox_more(&self) -> bool {
        self.guest_more
    }

    /// From now on a sync (and `maintenance`) hands out one full answer of the inbox (100 envelopes) at a time, for a listener that shows
    /// what it has and syncs again: a device off for long shows its first Yos at once, not all after minutes.
    /// `inbox_more` says whether there is more; receipts and the like go after the last part. Off, a sync reads to
    /// the inbox's end, as one that has a single call to show all (a push's pass) needs.
    pub fn receive_in_parts(&mut self, on: bool) {
        self.in_parts = on;
    }

    /// A guest begins no more requests of an inbox answer after `time` from now (an extension's time is short): what
    /// is left then waits (`inbox_more`).
    pub fn read_inbox_for(&mut self, time: std::time::Duration) {
        self.guest_until = Some(std::time::Instant::now() + time);
    }

    /// Whether a guest's time to read is over (`read_inbox_for`).
    fn guest_late(&self) -> bool {
        self.guest_events.is_some() && self.guest_until.is_some_and(|until| std::time::Instant::now() >= until)
    }

    /// `sync_end`, its events handed out before they are saved, for a caller that shows or answers them first (a
    /// single process: Android, a bot's listener; never one that shares the database with another process, which may
    /// replace the unsaved state). Nothing of it is acknowledged at the hub until it is saved, by `save_handed` or any
    /// later save: a process that dies first gets the envelopes again and processes them anew, the same keys, so it
    /// shows them once more. An answer sent meanwhile is saved with them before it leaves, as every send is.
    pub fn sync_end_unsaved(
        &mut self,
        wait: &InboxWait,
        response: std::result::Result<Response, String>,
    ) -> Result<Vec<Event<C>>> {
        self.hand_unsaved = self.guest_events.is_none();
        let events = self.sync_end(wait, response);
        self.hand_unsaved = false;
        events
    }

    /// Saves what `sync_end_unsaved` handed out; from then on the hub may forget it. Not saved: the hub sends it again
    /// (acknowledged with the next save that succeeds).
    pub fn save_handed(&mut self) -> Result<()> {
        if !self.handed_pending {
            return Ok(());
        }
        self.persist()?;
        self.handed_pending = false;
        let received = std::mem::take(&mut self.received_ids);
        self.unacked.extend(received);
        Ok(())
    }

    /// The rest of a `sync`: acknowledges at the hub what was saved and, for the app, sends receipts and decryption
    /// errors, refills prekeys, delivers, writes the storage.
    pub fn after_sync(&mut self) -> Result<()> {
        let result = self.after_sync_inner(true, true);
        let saved = self.persist();
        result.and(saved)
    }

    /// `profile_keys`, the outbox left to the caller (`shared::keys_out`): "not now" leaves it for later.
    pub(crate) fn profile_keys_shared(&mut self) -> Result<()> {
        match self.profile_keys_until(false, false) {
            Err(error) if !retryable(&error) => Err(error),
            _ => self.persist(),
        }
    }

    /// Whether the hub has this account's key; how far the contacts were given it (none: all of them), and whether it is
    /// on its way to some.
    pub(crate) fn keys_told(&self) -> (bool, Option<String>, bool) {
        (self.key_at_hub(), self.state.key_walk.clone(), self.key_words_leaving())
    }

    /// `after_sync`, the outbox left to the caller (`shared::after_sync`).
    pub(crate) fn after_sync_shared(&mut self) -> Result<()> {
        let result = self.after_sync_inner(false, true);
        let saved = self.persist();
        result.and(saved)
    }

    /// `deliver` false: the outbox is left to the caller (`sync_begin_shared`).
    /// `ack` false: inbox acks are also left to the caller (`sync_begin_shared_no_ack` + `ack_begin`/`ack_end`).
    fn after_sync_inner(&mut self, deliver: bool, ack: bool) -> Result<()> {
        if ack {
            self.acknowledge_inbox()?;
        }
        self.close_shared_media();
        if !self.after_due {
            return Ok(());
        }
        // Due until all of it is done: a step that fails leaves it for the next call, not only the next receive.
        self.answer_due()?;
        self.refresh_groups_quietly();
        self.refill()?;
        self.profile_keys_with(deliver)?;
        if deliver {
            self.deliver()?;
            self.refresh_certificate()?;
        }
        if self.puts_off() {
            return Ok(());
        }
        self.vault_step_quietly()?;
        self.sync_storage_quietly()?;
        // What the step left for a later one is due still.
        self.after_due = self.left_in_step() || self.key_at_hub() && !self.state.access_key_told;
        Ok(())
    }

    /// Writes a storage change (friends, blocks, the icon) to the hub now. Quietly: "not now" leaves it for later.
    pub fn write_storage(&mut self) -> Result<()> {
        if self.puts_off() {
            return self.persist();
        }
        let result = self.vault_step_quietly().and_then(|()| self.sync_storage_quietly()).and_then(|()| {
            if self.state.outbox.iter().any(|item| item.user == self.state.user_id) {
                self.deliver_now()?;
            }
            Ok(())
        });
        let saved = self.persist();
        result.and(saved)
    }

    /// What the app runs when it comes to the foreground: receive, answer, refill prekeys, deliver.
    pub fn maintenance(&mut self) -> Result<Vec<Event<C>>> {
        self.maintenance_with(true)
    }

    /// `maintenance` for a client shared behind a lock (the bindings' turn): the outbox is left to the caller
    /// (`deliver_begin`, sent without the lock, before and after), as `sync_begin_shared` leaves it; a key queued for
    /// contacts goes with it and the hub is told in a later round.
    pub fn maintenance_shared(&mut self) -> Result<Vec<Event<C>>> {
        self.maintenance_with(false)
    }

    fn maintenance_with(&mut self, deliver: bool) -> Result<Vec<Event<C>>> {
        self.refresh_own_roster()?;
        // All of the work after a sync is done here.
        self.after_due = false;
        self.guest_more = false;
        let result = (|| {
            if deliver {
                self.deliver()?;
            }
            if self.receive_pages(0, self.in_parts)? {
                // Shown first: the rest comes with the next sync, and the work here after it.
                (self.guest_more, self.after_due) = (true, true);
                return Ok(());
            }
            self.answer_due()?;
            self.refresh_groups_quietly();
            // Without a new one it is asked for beside the next delivery.
            if !self.puts_off() {
                self.refresh_certificate()?;
            }
            self.refill()?;
            self.profile_keys_with(deliver)?;
            if deliver {
                self.deliver()?;
            }
            if self.puts_off() {
                return Ok(());
            }
            self.close_shared_media();
            self.vault_step_quietly()?;
            self.sync_storage_quietly()
        })();
        self.finish_receiving(result)
    }

    // ---- contacts and requests (spec 3.3) ----

    /// This account's profile key: made once, its check told to the hub, sent to every contact due it.
    fn profile_keys(&mut self) -> Result<()> {
        self.profile_keys_with(true)
    }

    /// `deliver` false: the keys queued go with the caller's outbox, and the hub is told in a later round, after them.
    fn profile_keys_with(&mut self, deliver: bool) -> Result<()> {
        self.profile_keys_until(deliver, true)
    }

    /// The hub took the present key, though what another device told it meanwhile may not be read yet (`told_last`).
    pub(crate) fn key_at_hub(&self) -> bool {
        let now = (self.state.profile_key, self.state.requests_open);
        let unread = self.state.access_key_unread.is_some_and(|(key, open, _)| (Some(key), open) == now);
        self.state.access_key_told || unread
    }

    /// `read` false: somebody waits for the hub to have the key (`shared::set_blocked`); what is read after that is left to
    /// the next step, in a process of its own too (`State::access_key_unread`).
    fn profile_keys_until(&mut self, deliver: bool, read: bool) -> Result<()> {
        if !self.state.written_noted {
            self.note_written_before();
            self.persist()?;
        }
        if self.state.profile_key.is_none() {
            // A new phone goes on with the key in the storage (spec 4.3): fetched first. Not now: later, also while this
            // device is not let into the vault yet and cannot open it.
            match self.storage_fetched() {
                Err(error) if retryable(&error) => return Ok(()),
                other => other?,
            }
            if self.state.storage_locked && !self.state.siblings.is_empty() {
                return Ok(());
            }
        }
        if self.state.profile_key.is_none() {
            self.state.profile_key = Some(new_profile_key());
            self.state.profile_key_gen += 1;
            self.state.profile_key_taken = false;
            self.store_own_key();
            self.key_due_to_all();
            self.persist()?;
        }
        self.take_over_rotation();
        self.key_due_again();
        self.forget_blocks();
        // The account's other devices first: one key of two made at once stays (`record_met`), and after a block whichever
        // runs next goes on should this one be gone (`take_over_rotation`). Then every contact; then the hub (spec 3.3):
        // whoever is refused with the old key has the new one in the inbox, also two who make a new one at the same time.
        // Also before someone new is given the key: a device taken out right after leaves the others knowing of them.
        let (told, promised) = (self.state.access_key_told, self.storage_pending() && self.promises_unsaved());
        let first = promised || !told && self.state.storage_dirty;
        if first && !self.state.storage_locked {
            match self.sync_storage() {
                // A limit of the hub's keeps nobody waiting for the key.
                Err(error) if told && self.limited(&error) => {}
                Err(error) if retryable(&error) => return Ok(()),
                Err(Error::Replaced) => return Err(Error::Replaced),
                // Never written (a storage full): the block holds all the same, only without that safety.
                Err(error) => self.drop_one(format!("storage: {error}")),
                Ok(()) if self.state.storage_dirty && !self.state.storage_locked && !self.key_words_late() => {
                    return Ok(())
                }
                Ok(()) => {}
            }
        }
        // Whom the account's other devices blocked is read before the key goes to anyone (`blocks_known`).
        if !self.state.storage_fetched {
            match self.storage_fetched() {
                Err(error) if retryable(&error) && self.key_words_late() => {}
                Err(error) if retryable(&error) => return Ok(()),
                other => other?,
            }
        }
        // A rotation's walk, a page at a time, each saved and delivered before the next.
        while self.state.key_walk.is_some() {
            self.key_walk_step();
            let queued = self.queue_due_keys()?;
            self.persist()?;
            if !deliver {
                break;
            }
            // Nothing queued by this step (the walk's end): no delivery of its own; what waits goes as it waits
            // (a refused one is not sent again at once).
            if !queued {
                continue;
            }
            match self.deliver() {
                Err(error) if retryable(&error) && self.key_words_late() => break,
                Err(error) if retryable(&error) => return Ok(()),
                other => other?,
            }
        }
        let queued = self.queue_due_keys()?;
        // Another device gives the contacts this key, and tells the hub after them; one that is off did not when it had
        // to at the latest. Told twice changes nothing, and whoever has the new key already is let in.
        let elsewhere = self.rotation_elsewhere()
            && !passed((self.clock)(), self.state.storage.profile_key_gen.at, 2 * KEY_WORDS_FIRST_MS);
        if !self.state.access_key_told && !elsewhere {
            if self.state.key_walk.is_some() && !self.key_words_late() {
                return Ok(());
            }
            if queued || self.key_words_leaving() {
                if deliver {
                    match self.deliver() {
                        Err(error) if retryable(&error) && self.key_words_late() => {}
                        Err(error) if retryable(&error) => return Ok(()),
                        other => other?,
                    }
                }
                // Held back after a break of the line, or by a limit: not told yet.
                if self.key_words_leaving() && !self.key_words_late() {
                    return Ok(());
                }
            }
            let (key, open) = (self.state.profile_key.expect("made above"), self.state.requests_open);
            // Noted before the storage is asked: behind a lock the step runs again with its answer.
            let told = match self.state.access_key_unread {
                Some((told, with, at)) if told == key && with == open => Some(at),
                _ => match self.tell_access_key(&key) {
                    Ok(response) if response.status == status::NO_CONTENT => {
                        let at = self.wall();
                        self.state.block_access_due = false;
                        self.state.access_key_unread = Some((key, open, at));
                        Some(at)
                    }
                    Ok(response) => {
                        self.note(format!("profile key: {}", response.status));
                        None
                    }
                    Err(error) if retryable(&error) => None,
                    Err(error) => return Err(error),
                },
            };
            if let Some(at) = told {
                if !read && !self.own_audience().is_empty() {
                    self.after_due = true;
                    return self.persist();
                }
                let read = self.told_last()?;
                if !read {
                    // Noted still: read before anything is received (`read_what_is_due`), and with the next sync.
                    self.after_due = true;
                    return self.persist();
                }
                self.state.access_key_unread = None;
                if self.state.profile_key != Some(key) || self.state.requests_open != open {
                    return self.profile_keys_with(deliver);
                }
                self.state.access_key_told = true;
                self.state.access_key_told_ms = at;
                self.persist()?;
            }
        }
        self.tell_keys_of_before()?;
        let open = self.state.storage.profile_key_delivered.value.clone();
        self.finish_rotation();
        if self.state.storage.profile_key_delivered.value != open {
            self.persist()?;
        }
        Ok(())
    }

    /// The hub was just told of a key. Another device of the account may have told it of a later one before that: such a
    /// one is in the storage before the hub hears of it, so the storage is read once more, and what is there holds.
    /// `false`: not read now, so it is due still.
    fn told_last(&mut self) -> Result<bool> {
        if self.own_audience().is_empty() || self.state.storage_locked {
            return Ok(true);
        }
        match self.read_storage_whole() {
            Err(error) if retryable(&error) => {
                self.not_read = Some(error);
                Ok(false)
            }
            Err(error @ (Error::Replaced | Error::Save(_))) => Err(error),
            Err(error) => {
                self.drop_one(format!("storage: {error}"));
                Ok(true)
            }
            Ok(()) => Ok(true),
        }
    }

    /// What `profile_keys_until` left to be read after the hub took a new key.
    pub(crate) fn read_what_is_due(&mut self) -> Result<()> {
        let Some((_, _, at)) =
            self.state.access_key_unread.filter(|_| !self.state.access_key_told && self.key_at_hub())
        else {
            return Ok(());
        };
        match self.read_storage_whole() {
            Err(error) if retryable(&error) || matches!(error, Error::Replaced | Error::Save(_)) => return Err(error),
            Err(error) => self.drop_one(format!("storage: {error}")),
            Ok(()) => {}
        }
        // Another one there: told anew (`key_told_anew`).
        if self.key_at_hub() {
            (self.state.access_key_told, self.state.access_key_told_ms) = (true, at);
            self.state.access_key_unread = None;
        }
        self.persist()
    }

    /// The present key told, the hub hears of those of before it never did, as such: whoever has only one of them gets
    /// the word of their own through (`word_key`).
    fn tell_keys_of_before(&mut self) -> Result<()> {
        while let Some(before) = self.state.access_keys_untold.first().copied().filter(|_| self.state.access_key_told) {
            match self.signed("PUT", api::ACCESS_KEY_EARLIER, &api::access_check(&access_key(&before))) {
                Err(error) if retryable(&error) => return Ok(()),
                Err(error @ (Error::Save(_) | Error::Replaced)) => return Err(error),
                // Not now: with the next sync. A hub of before this does not know it: let go.
                Ok(response) if response.status == status::RATE_LIMITED || response.status >= 500 => return Ok(()),
                _ => drop(self.state.access_keys_untold.remove(0)),
            }
            self.persist()?;
        }
        Ok(())
    }

    fn tell_access_key(&mut self, key: &[u8; 32]) -> Result<Response> {
        let me = libsignal_protocol::Aci::from_uuid_bytes(user_bytes(&self.state.user_id)?);
        let commitment = zkgroup::profiles::ProfileKey::create(*key).get_commitment(me);
        let body = encode(&api::AccessKey {
            check: api::access_check(&access_key(key)),
            requests_open: self.state.requests_open as u8,
            commitment: zkgroup::serialize(&commitment).into(),
        });
        self.signed("PUT", api::ACCESS_KEY, &body)
    }

    /// Whether someone is given this account's key for the first time while other devices of the account may not know them.
    fn promises_unsaved(&self) -> bool {
        !self.state.stateless
            && !self.own_audience().is_empty()
            && self.state.contacts.indexed(&Ix::KeyDue).iter().any(|user| {
                *user != self.state.user_id
                    && self.state.contacts.get(user).is_some_and(|c| c.accepted && c.key_given_gen == 0 && !c.blocked)
            })
    }

    /// Whether the hub is told of the present key now, though not every contact could be told yet.
    fn key_words_late(&self) -> bool {
        passed((self.clock)(), self.state.storage.profile_key_gen.at, KEY_WORDS_FIRST_MS)
    }

    /// Whether this device knows if another one of the account blocked `user`: the storage read, and their page of it open.
    /// A device just linked does not yet, and gives this account's key to nobody before.
    pub(crate) fn blocks_known(&mut self, user: &str) -> bool {
        self.state.storage_fetched
            && !self.state.storage_locked
            && self.open_page_of(user)
            && !self.state.storage_unread.contains_key(&self.state.page_of(user))
    }

    /// Queues this account's key for the contacts it is due to (the index names them, never every contact); whether any.
    fn queue_due_keys(&mut self) -> Result<bool> {
        let me = self.state.user_id.clone();
        let due = self.state.contacts.indexed(&Ix::KeyDue).into_iter().filter(|user| *user != me).collect::<Vec<_>>();
        let mut any = false;
        for user in &due {
            any |= self.queue_key(user)?;
        }
        Ok(any)
    }

    /// Whether another device of the account made the key and has not given it to every contact yet.
    pub(crate) fn rotation_elsewhere(&self) -> bool {
        let Some(stored) = self.stored_own_key() else { return false };
        let (generation, delivered) =
            (self.state.storage.profile_key_gen.value, &self.state.storage.profile_key_delivered);
        let begun = !delivered.unset() && delivered.value != (generation, oyip::seal::storage::key_tag(&stored));
        let mine = self.state.profile_key_gen == generation && self.state.profile_key == Some(stored);
        // Walked here (its deliveries may still wait in the outbox): this device's own.
        begun && mine && self.state.key_walk_gen != generation
    }

    /// The next page of the walk (`key_due_to_all`): each contact there owed the key if accepted and written with or
    /// a friend. Done: the storage notes the generation delivered, so no other device takes the walk over.
    fn key_walk_step(&mut self) {
        let Some(after) = self.state.key_walk.clone() else { return };
        let page = self.state.contacts.users_after(Some(after.as_str()).filter(|a| !a.is_empty()), KEY_WALK_PAGE);
        let Some(last) = page.last().cloned() else {
            // Not read (the database failed): tried again, never taken for the end.
            if !self.state.contacts.unreadable() {
                self.state.key_walk = None;
            }
            return;
        };
        // Members of the groups joined get it too, in their page (once each).
        let members: BTreeSet<&String> =
            (self.state.groups.values()).filter(|g| g.accepted && !g.left).flat_map(|g| &g.members).collect();
        let members: BTreeSet<String> = page.iter().filter(|user| members.contains(user)).cloned().collect();
        for user in &page {
            let friend = self.state.lists.friend(user).is_some_and(|f| !f.removed.value);
            let member = members.contains(user);
            let Some(contact) = self.state.contacts.get_mut(user) else { continue };
            (contact.key_given, contact.key_resent_at) = (false, 0);
            (contact.key_tries, contact.key_unheard) = (0, Vec::new());
            let owed = contact.key_due || member || contact.accepted && (contact.chat || friend);
            contact.key_due = owed && !contact.blocked && !contact.gone;
        }
        self.state.key_walk = Some(last);
    }

    /// A build of before did not note whom this device wrote to (`Contact::written_to`), nor whose devices its key went
    /// to: a message it sent them says so. Looked at once, for the contacts whose key is not here.
    pub(crate) fn note_written_before(&mut self) {
        if self.state.written_noted {
            return;
        }
        let (mut written, mut read) = (Vec::new(), true);
        let store = self.store.as_ref().map(|(store, _)| store);
        self.state.contacts.each(|user, c| {
            if !c.accepted || c.written_to || c.profile_key.is_some() {
                return true;
            }
            // Read only, one contact's at a time: `take_trail` would hold them all until the save, and write them again.
            let sent = match (c.trail_out, store.map(|store| store.trail(user))) {
                (false, _) => c.sent.clone(),
                (true, Some(Ok(Some(trail)))) => trail.sent,
                _ => {
                    read = false;
                    return true;
                }
            };
            let shown = |m: Message<C>| m.group.is_none() && shown(&m.content);
            if sent.iter().any(|sent| Message::<C>::decode(sent).is_ok_and(shown)) {
                written.push(user.to_owned());
            }
            true
        });
        for user in written {
            if let Some(contact) = self.state.contacts.get_mut(&user) {
                contact.written_to = true;
                if contact.key_unheard.is_empty() {
                    contact.key_unheard = contact.devices.iter().map(|d| d.key).collect();
                }
            }
        }
        // Not read (the database failed): looked at again.
        self.state.written_noted = read && !self.state.contacts.unreadable();
    }

    /// A walk done and its keys delivered (none waits in the outbox for anyone else): the storage notes the generation
    /// delivered, so no other device takes it over.
    fn finish_rotation(&mut self) {
        let generation = self.state.key_walk_gen;
        // A profile key still in the outbox (any other message may wait for days: it holds nothing back).
        let waiting = self.state.outbox.iter().any(|item| {
            item.device.is_none()
                && oyip::decode::<Plain>(&item.plain)
                    .ok()
                    .and_then(|p| Message::<C>::decode(p.content.as_slice()).ok())
                    .is_some_and(|m| matches!(m.content.control(), Some(Control::ProfileKey(_))))
        });
        // Delivered is the storage's key, if it is the one this device walked.
        let Some(key) = self.state.profile_key.filter(|key| Some(*key) == self.stored_own_key()) else { return };
        let done = (generation, oyip::seal::storage::key_tag(&key));
        let storage = &mut self.state.storage;
        let open = storage.profile_key_gen.value == generation && storage.profile_key_delivered.value != done;
        if self.state.key_walk.is_none() && generation > 0 && open && !waiting {
            let at = wall_ms().max(storage.profile_key_delivered.at + 1);
            storage.profile_key_delivered.set(done, at);
            self.state.storage_dirty = true;
        }
    }

    /// This account's profile key as the storage has it.
    pub(crate) fn stored_own_key(&self) -> Option<[u8; 32]> {
        self.state.storage.profile_key.value.as_deref().and_then(oyip::seal::storage::decode_key)
    }

    /// A rotation another device of the account began and has not finished (`Storage::profile_key_delivered` not the
    /// storage's key) a while on: that device may be gone, so this one walks it. Only a rotation a device of this
    /// build began says so (one of before sets no `pd`).
    ///
    /// A build before the walk leaves its own key looking like another device's, and does not say either that it took one
    /// from elsewhere. So one not known as taken is given out from here at once: else all the account's devices would
    /// wait for each other. At worst a contact hears of it twice.
    pub(crate) fn take_over_rotation(&mut self) {
        let made_at = self.state.storage.profile_key_gen.at;
        // The account's only device: whoever began it left, perhaps before this one read of it (`retire_sibling`).
        let alone = self.state.own_roster_known && self.own_audience().is_empty();
        let late = (self.clock)() >= made_at.saturating_add(ROTATION_TAKEOVER_MS);
        let due = !self.state.profile_key_taken || alone || late;
        if due && self.state.key_walk.is_none() && self.rotation_elsewhere() {
            self.note("profile key: a rotation another device or a build of before began, delivered from here".into());
            self.key_due_to_all();
        }
    }

    /// Queues the profile key for `user` if due, ahead of what waits for them, so their answer comes as a contact's,
    /// not a request (spec 3.3). Without a key yet, `profile_keys` sends it later.
    fn queue_key(&mut self, user: &str) -> Result<bool> {
        let (Some(key), generation) = (self.state.profile_key, self.state.profile_key_gen) else { return Ok(false) };
        if user == self.state.user_id
            || !self.state.contacts.get(user).is_some_and(|c| c.key_due && !c.blocked && !c.gone)
        {
            return Ok(false);
        }
        if !self.blocks_known(user) || self.blocked(user) {
            return Ok(false);
        }
        // Signed only to whom the person wrote from here: another device that wrote to them gave them the key. Else it
        // stays due until it can go sealed: signed, it would name the two for nothing, perhaps to a friend by now. A
        // fellow member's waits in the outbox for the group's endorsement.
        let written = self.state.contacts.get(user).is_some_and(|c| c.written_to);
        if !written && !self.in_joined_group(user) && !self.sealable(user) && !self.word_way(user) {
            return Ok(false);
        }
        // Added again: that sent it once. Signed once more only ahead of what the person writes.
        let told = |c: &Contact| c.added_again > 0 && c.profile_key.is_none() && c.key_sent_at >= c.added_again;
        if self.state.contacts.get(user).is_some_and(|c| told(&c)) && !self.in_joined_group(user) {
            let wrote =
                |i: &state::Outgoing| i.user == user && urgent::<C>(&i.plain, i.non_urgent || i.device.is_some());
            if !self.state.outbox.iter().any(wrote) {
                return Ok(false);
            }
        }
        // One word of it waits for them, never two.
        let waits = self.state.outbox.iter().any(|i| i.user == user && key_word::<C>(i) == Some(key));
        if waits {
            if let Some(contact) = self.state.contacts.get_mut(user) {
                (contact.key_due, contact.key_given) = (false, true);
                contact.key_given_gen = generation;
            }
            return Ok(false);
        }
        self.queue(&[user.to_owned()], None, C::from_control(Control::ProfileKey(key)))?;
        // Ahead of what waits for them: a key never waits behind a request's limit.
        if let Some(first) = self.state.outbox.iter().position(|item| item.user == user) {
            let as_request = self.state.outbox[first].as_request;
            if let Some(item) = self.state.outbox.pop_back() {
                self.state.outbox.insert(first, Outgoing { as_request, ..item });
            }
        }
        if let Some(contact) = self.state.contacts.get_mut(user) {
            (contact.key_due, contact.key_given) = (false, true);
            contact.key_given_gen = generation;
        }
        Ok(true)
    }

    /// A member of a group this account is in and said yes to: no request, though perhaps no contact.
    pub(crate) fn in_joined_group(&self, user: &str) -> bool {
        self.state.groups.values().any(|g| g.accepted && !g.left && g.members.iter().any(|m| m == user))
    }

    /// Neither an accepted contact nor a member of a group joined: whom a request comes from (spec 3.3).
    pub(crate) fn stranger(&self, user: &str) -> bool {
        !self.in_joined_group(user) && self.state.contacts.get(user).is_none_or(|c| !c.accepted)
    }

    /// The current key is to go to every accepted contact written with and every member of a group joined.
    /// Every contact is walked a page at a time (`key_walk_step`, from `profile_keys`), never all in memory at once.
    pub(crate) fn key_due_to_all(&mut self) {
        self.state.key_walk = Some(String::new());
        self.state.key_walk_gen = self.state.profile_key_gen;
    }
}

#[cfg(test)]
mod handle_tests {
    use super::*;
    type C = crate::demo::Demo;
    #[allow(dead_code)]
    type Client<X = C> = crate::Client<X>;
    #[allow(dead_code)]
    type State<X = C> = crate::state::State<X>;
    #[allow(dead_code)]
    type Event<X = C> = crate::Event<X>;
    #[allow(dead_code)]
    type Message<X = C> = crate::Message<X>;
    #[allow(unused_imports)]
    use crate::demo::Demo;
    #[allow(unused_imports)]
    use oyip::seal::control::Control;

    #[test]
    fn urgency_is_only_visible_content_and_never_sync_or_control() {
        use oyip::seal::control::GroupTag;
        use oyip::seal::media::Media;
        let tag = GroupTag { key: [1; 32], revision: 1 };
        let media = Media { id: [1; 16], key: [2; 32], sha256: [3; 32], size: 32, width: 1, height: 1 };
        let cases = vec![
            (Demo::Ping, true),
            (Demo::Media(media.clone()), true),
            (Demo::Control(Control::Receipt), false),
            (Demo::Control(Control::ProfileKey([4; 32])), false),
            (Demo::Control(Control::Profile { name: "TEST".into() }), false),
            (Demo::Control(Control::Group(tag)), false),
            (Demo::Unknown(999), false),
        ];
        for (content, expected) in cases {
            for group in [None, Some(tag)] {
                // Only Yo/media can carry a group tag on the wire.
                if group.is_some() && !content.shown() {
                    continue;
                }
                let message = if let Demo::Unknown(kind) = content {
                    let mut bytes = Message { sent_at_ms: 1, group: None, content: Demo::Ping }.encode().unwrap();
                    bytes[10..12].copy_from_slice(&kind.to_be_bytes());
                    bytes
                } else {
                    Message { sent_at_ms: 1, group, content: content.clone() }.encode().unwrap()
                };
                for to in [None, Some([5; 16])] {
                    let plain = encode(&oyip::seal::envelope::Plain { to, content: message.clone().into() });
                    assert_eq!(urgent::<C>(&plain, false), expected && to.is_none(), "{content:?}, {to:?}");
                    assert!(!urgent::<C>(&plain, true), "control reply or own-account copy, including group sync");
                }
            }
        }
        assert!(!urgent::<C>(&[255], false));
    }

    /// A stateless account takes a contact's new account key from the hub as it comes: no hold, no warning. A
    /// person's holds a verified contact's and warns.
    #[test]
    fn a_stateless_account_takes_a_new_identity_without_a_hold() {
        for stateless in [true, false] {
            let mut client =
                Client::<C>::registering(Arc::new(Offline), "TRUST", None, None, None, Push::none(), None).unwrap();
            client.state.stateless = stateless;
            let user = "ab".repeat(16);
            client.state.contacts.insert(
                user.clone(),
                Contact { account_key: [1; 32], verified: true, unconfirmed: true, ..Contact::default() },
            );
            client.pin(&user, [2; 32], None);
            let contact = &client.state.contacts[&user];
            assert_eq!(contact.account_key, [2; 32]);
            assert_eq!(contact.unconfirmed, !stateless, "held, stateless {stateless}");
            let warned = client.state.events.iter().any(|e| matches!(e, Event::IdentityChanged { .. }));
            assert_eq!(warned, !stateless, "warned, stateless {stateless}");
        }
    }

    /// Turning stateless lifts an identity hold from before, without another key change.
    #[test]
    fn turning_stateless_lifts_a_hold_from_before() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "HOLD", None, None, None, Push::none(), None).unwrap();
        let user = "ab".repeat(16);
        client.state.contacts.insert(user.clone(), Contact { unconfirmed: true, ..Contact::default() });
        client.set_stateless().unwrap();
        assert!(!client.state.contacts[&user].unconfirmed);
    }

    #[test]
    fn decryption_error_resends_remain_silent_after_reload() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "RESEND", None, None, None, Push::none(), None).unwrap();
        let message = Message { sent_at_ms: 1, group: None, content: Demo::Ping }.encode().unwrap();
        let plain = encode(&oyip::seal::envelope::Plain { to: None, content: message.into() });
        client.enqueue_with_urgency("other", plain, true);
        let item = client.state.outbox.back().unwrap();
        let value = serde_json::to_value(item).unwrap();
        let restored: Outgoing = serde_json::from_value(value.clone()).unwrap();
        assert!(restored.non_urgent);
        assert!(!urgent::<C>(&restored.plain, restored.non_urgent));
        let mut old = value;
        old.as_object_mut().unwrap().remove("non_urgent");
        let restored: Outgoing = serde_json::from_value(old).unwrap();
        assert!(!restored.non_urgent, "older outboxes still deserialize");
        assert!(urgent::<C>(&restored.plain, restored.non_urgent));
    }

    #[test]
    fn a_failed_member_name_lookup_is_retried_for_the_next_sender() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct FailedLookup(AtomicUsize);
        impl Transport for FailedLookup {
            fn request(
                &self,
                _: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                assert_eq!(path, api::LOOKUP);
                self.0.fetch_add(1, Ordering::SeqCst);
                Err("offline".into())
            }
        }
        let transport = Arc::new(FailedLookup(AtomicUsize::new(0)));
        let mut client =
            Client::<C>::registering(transport.clone(), "RETRY", None, None, None, Push::none(), None).unwrap();
        let user = hex(&[7; 16]);
        let key = [8; 32];
        client.state.contacts.insert(user.clone(), Contact { account_key: key, ..Contact::default() });
        // Each Yo taken in asks for its sender's name; a failed lookup must not suppress the next.
        let payload = Payload { device_key: key, device_id: 1, account_key: key, sent_at: 1, copies: Vec::new() };
        let opened = [&[0; 16][..], &encode(&payload)].concat();
        for expected in 1..=2 {
            client.learn_name(&opened);
            assert_eq!(transport.0.load(Ordering::SeqCst), expected);
        }
    }

    /// A hub that answers every signed request `410` with its body (a device gone; `inactive`: removed as dormant).
    struct GoneHub(&'static [u8]);
    impl Transport for GoneHub {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            Ok(Response { status: status::GONE, body: self.0.to_vec() })
        }
    }

    #[test]
    fn a_device_removed_as_dormant_says_so_one_replaced_does_not() {
        for (body, inactive) in [(&b"inactive"[..], true), (&b""[..], false)] {
            let transport = Arc::new(GoneHub(body));
            let mut client = Client::<C>::registering(transport, "GONE", None, None, None, Push::none(), None).unwrap();
            assert!(!client.removed_as_inactive());
            assert!(matches!(client.set_push(Push::none()), Err(Error::Replaced)));
            assert_eq!(client.removed_as_inactive(), inactive, "{body:?}");
        }
    }

    /// A hub that checks only the time of a signed request against its own clock (spec 4.1): outside the window
    /// `401` telling its time (the second field added: a hub that keeps telling a time that will not do), else `204`.
    struct ClockHub(std::sync::Mutex<Vec<u64>>, i64);
    impl Transport for ClockHub {
        fn request(
            &self,
            _: &str,
            _: &str,
            headers: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<Response, String> {
            let time: u64 = headers.iter().find(|(n, _)| n == HEADER_TIME).unwrap().1.parse().unwrap();
            self.0.lock().unwrap().push(time);
            let now = wall_ms();
            match now.abs_diff(time) > oyip::net::limits::MAX_SKEW_MS || self.1 != 0 {
                true => Ok(Response {
                    status: status::UNAUTHORIZED,
                    body: oyip::net::request::clock_body(now.saturating_add_signed(self.1)),
                }),
                false => Ok(Response { status: status::NO_CONTENT, body: Vec::new() }),
            }
        }
    }

    #[test]
    fn a_clock_off_by_an_hour_is_corrected_by_the_hubs_time() {
        let transport = Arc::new(ClockHub(std::sync::Mutex::new(Vec::new()), 0));
        let mut client =
            Client::<C>::registering(transport.clone(), "CLOCK", None, None, None, Push::none(), None).unwrap();
        for skew in [3_600_000i64, -3_600_000, 0] {
            client.set_clock_skew(skew);
            let before = transport.0.lock().unwrap().len();
            client.set_push(Push::none()).unwrap();
            let sent = transport.0.lock().unwrap()[before..].to_vec();
            // Asked twice: refused (the offset learned before is wrong now), then by the hub's time.
            assert_eq!(sent.len(), 2, "{skew}: {sent:?}");
            assert!(sent.last().unwrap().abs_diff(wall_ms()) < 5_000, "{skew}: signed by the hub's time");
            assert!((client.hub_offset_for_tests() + skew).abs() < 5_000);
            // Once learned, the next goes at once.
            let before = transport.0.lock().unwrap().len();
            client.set_push(Push::none()).unwrap();
            assert_eq!(transport.0.lock().unwrap().len() - before, 1, "{skew}");
        }
        // A hub whose time never fits: no silent `401`, the typed error the apps show, and "try again later".
        let lying = Arc::new(ClockHub(std::sync::Mutex::new(Vec::new()), 3_600_000));
        let mut client = Client::<C>::registering(lying, "LIAR", None, None, None, Push::none(), None).unwrap();
        let error = client.set_push(Push::none()).unwrap_err();
        assert_eq!(error, Error::Clock);
        assert!(retryable(&error));
    }

    #[test]
    fn opening_an_old_outbox_discards_only_profiles() {
        let mut state = State::<C>::default();
        for content in [Demo::Control(Control::Profile { name: "OLD".into() }), Demo::Ping] {
            let bytes = Message { sent_at_ms: 1, group: None, content }.encode().unwrap();
            let plain = encode(&oyip::seal::envelope::Plain { to: None, content: bytes.into() });
            state.outbox.push_back(Outgoing { seq: state.outbox.len() as u64, plain, ..Default::default() });
        }
        assert!(state.discard_profiles());
        assert_eq!(state.outbox.len(), 1);
        assert_eq!(state.outbox[0].seq, 1);
    }

    #[test]
    fn unknown_content_is_dropped_and_legacy_profiles_still_name() {
        let transport = Arc::new(ClockHub(std::sync::Mutex::new(Vec::new()), 0));
        let mut client = Client::<C>::registering(transport, "SILENT", None, None, None, Push::none(), None).unwrap();
        let user = hex(&[7; 16]);
        client.state.contacts.insert(user.clone(), Contact::default());
        let message = Message { sent_at_ms: 1, group: None, content: Demo::Unknown(999) };
        client.received(&user, &[8; 32], b"message", message).unwrap();
        assert!(!client.state.contacts[&user].chat);
        assert!(client.state.events.is_empty());
        assert_eq!(client.dropped(), 1);
        // An app from before sends its name as a Profile: still taken, no chat opened.
        let message =
            Message { sent_at_ms: 1, group: None, content: Demo::Control(Control::Profile { name: "OLD".into() }) };
        client.received(&user, &[8; 32], b"message", message).unwrap();
        assert!(!client.state.contacts[&user].chat);
        assert_eq!(client.state.contacts[&user].name.as_deref(), Some("OLD"));
    }

    #[test]
    fn what_waits_in_memory_is_timed_by_the_monotonic_clock() {
        let transport = Arc::new(ClockHub(std::sync::Mutex::new(Vec::new()), 0));
        let mut client = Client::<C>::registering(transport, "MONO", None, None, None, Push::none(), None).unwrap();
        let user = hex(&[9; 16]);
        client.state.request_wait.insert(user.clone(), (client.monotonic() + 60_000, false));
        // The phone's clock set back an hour during the wait: it ends after the wait all the same.
        client.set_clock(Arc::new(|| wall_ms() - 3_600_000));
        client.set_clock_skew(-3_600_000);
        assert!(client.request_holds(&user, client.monotonic()));
        client.pass_time_for_tests(61_000);
        assert!(!client.request_holds(&user, client.monotonic()));
        // Saved wall times ahead of the clock (set back) count as passed: nothing waits for the clock to catch up.
        assert!(passed(1_000, 5_000, HOUR_MS));
        assert!(!passed(5_000 + HOUR_MS - 1, 5_000, HOUR_MS));
        assert!(passed(5_000 + HOUR_MS, 5_000, HOUR_MS));
    }

    #[test]
    fn a_long_poll_cut_off_is_asked_again_at_once_signed_anew() {
        // Back in front the app cuts off the wait from before the suspension and asks again with no wait: the core
        // keeps no retry state of its own, so the next sync goes out at once, with a signature the hub has not seen.
        type Seen = Vec<(String, Vec<(String, String)>)>;
        struct CutOff(std::sync::Mutex<Seen>);
        impl Transport for CutOff {
            fn request(
                &self,
                _: &str,
                path: &str,
                headers: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                self.0.lock().unwrap().push((path.to_owned(), headers.to_vec()));
                Err("cancelled".into())
            }
        }
        let transport = Arc::new(CutOff(std::sync::Mutex::new(Vec::new())));
        let mut client =
            Client::<C>::registering(transport.clone(), "CUTOFF", None, None, None, Push::none(), None).unwrap();
        client.state.storage_fetched = true;
        client.set_clock(Arc::new(|| 1_000));
        let error = client.sync(25).unwrap_err();
        assert!(matches!(error, Error::Network(_)) && retryable(&error), "{error:?}");
        assert!(client.sync(0).is_err());
        let polls: Vec<_> =
            transport.0.lock().unwrap().iter().filter(|(path, _)| path.starts_with(api::INBOX)).cloned().collect();
        assert_eq!(
            polls.iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>(),
            [receive::inbox_path(25, true), receive::inbox_path(0, true)]
        );
        assert_ne!(polls[0].1, polls[1].1, "signed anew, never the cut-off request's signature again");
    }

    #[test]
    fn short_sync_and_receive_all_process_both_inbox_answers() {
        struct Split;
        impl Transport for Split {
            fn request(
                &self,
                _: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                let (status, id) = match path {
                    "/v1/inbox?wait=0&split=1&missed=1" => (206, 1),
                    "/v1/inbox?wait=0&split=2&missed=1" => (200, 2),
                    _ => return Err("offline".into()),
                };
                let items = vec![api::InboxItem { id, received_ms: 0, envelope: Vec::new().into() }];
                Ok(Response { status, body: encode(&api::Inbox { items, prekeys_left: 10 }) })
            }
        }
        let mut client =
            Client::<C>::registering(Arc::new(Split), "SPLIT", None, None, None, Push::none(), None).unwrap();
        client.state.storage_fetched = true;
        client.sync(0).unwrap();
        assert_eq!(client.unacked, [1, 2]);
        client.receive_all(0).unwrap();
        assert_eq!(client.received_ids, [1, 2]);
    }

    /// The hub says that messages were left out: the app is told once, and the hub then that it was. Not reached, it is
    /// told later; another node's word a moment after is the same.
    #[test]
    fn messages_left_out_are_told_once() {
        struct Hub(std::sync::Mutex<Vec<String>>, std::sync::atomic::AtomicBool);
        impl Transport for Hub {
            fn request(
                &self,
                method: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                self.0.lock().unwrap().push(format!("{method} {path}"));
                let inbox = || encode(&api::Inbox { items: Vec::new(), prekeys_left: 10 });
                match (method, path) {
                    ("GET", p) if p.starts_with("/v1/inbox?") => {
                        let status = if p.ends_with("&missed=1") { status::MISSED } else { status::OK };
                        Ok(Response { status, body: inbox() })
                    }
                    ("DELETE", api::INBOX_MISSED) if self.1.load(std::sync::atomic::Ordering::Relaxed) => {
                        Ok(Response { status: status::NO_CONTENT, body: Vec::new() })
                    }
                    _ => Err("offline".into()),
                }
            }
        }
        let hub = Arc::new(Hub(Default::default(), Default::default()));
        let mut client = Client::<C>::registering(hub.clone(), "MISSED", None, None, None, Push::none(), None).unwrap();
        client.state.storage_fetched = true;
        assert!(!client.take_missed().unwrap(), "nothing said yet");
        client.sync(0).unwrap();
        assert!(client.take_missed().is_err(), "the hub does not know yet");
        // Known, not told yet: not asked again, or a listener would be answered at once each time.
        client.sync(25).unwrap();
        assert!(client.missed());
        hub.1.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(client.take_missed().unwrap());
        client.sync(0).unwrap();
        assert!(!client.take_missed().unwrap(), "once");
        let asked = |sent: &&String| sent.ends_with("&missed=1");
        assert_eq!(hub.0.lock().unwrap().iter().filter(asked).count(), 1);
        let told = |sent: &str| sent.starts_with("DELETE");
        assert_eq!(hub.0.lock().unwrap().iter().filter(|s| told(s)).count(), 2);
    }

    #[test]
    fn inbox_ack_runs_outside_lock_preserves_new_ids_retries_and_reports_410() {
        type Sent = Vec<(String, Vec<(String, String)>, Vec<u8>)>;
        struct Scripted(std::sync::Mutex<Vec<std::result::Result<Response, String>>>, std::sync::Mutex<Sent>);
        impl Transport for Scripted {
            fn request(
                &self,
                method: &str,
                path: &str,
                headers: &[(String, String)],
                body: &[u8],
            ) -> std::result::Result<Response, String> {
                self.1.lock().unwrap().push((format!("{method} {path}"), headers.to_vec(), body.to_vec()));
                self.0.lock().unwrap().remove(0)
            }
        }
        let responses = vec![
            Err("timeout".into()),
            Ok(Response { status: status::UNAUTHORIZED, body: b"clock 9000000".to_vec() }),
            Ok(Response { status: status::NO_CONTENT, body: Vec::new() }),
            Ok(Response { status: status::NO_CONTENT, body: Vec::new() }),
            Ok(Response { status: status::GONE, body: hub::REMOVED_INACTIVE.to_vec() }),
        ];
        let transport = Arc::new(Scripted(std::sync::Mutex::new(responses), std::sync::Mutex::new(Vec::new())));
        let mut client =
            Client::<C>::registering(transport.clone(), "ACK", None, None, None, Push::none(), None).unwrap();
        client.state.storage_fetched = true;
        client.state.own_roster_at = wall_ms();
        client.set_clock(Arc::new(|| 1_000));

        assert!(client.ack_begin().is_none());
        client.unacked = vec![2, 1, 2];

        // sync_begin_shared_no_ack must not post POST /v1/inbox/ack synchronously under &mut Client.
        let (_wait, _) = client.sync_begin_shared_no_ack(25).unwrap();
        assert!(transport.1.lock().unwrap().is_empty(), "no synchronous HTTP during sync_begin_shared_no_ack");

        // ack_begin signs deduplicated ids [1, 2] without removing them yet.
        let ack = client.ack_begin().expect("ack");
        assert_eq!(ack.ids(), &[1, 2]);
        assert_eq!(client.unacked, [1, 2]);

        // New id arrives while ack is in flight.
        client.unacked.push(3);

        // 1) Network error: keeps all ids [1, 2, 3] for retry.
        let resp = ack.send();
        assert!(!client.ack_end(&ack, resp).unwrap());
        assert_eq!(client.unacked, [1, 2, 3]);

        // 2) 401 clock on a fresh ack_begin: updates clock offset and keeps all ids.
        let ack_retry = client.ack_begin().expect("ack_retry");
        assert_eq!(ack_retry.ids(), &[1, 2, 3]);
        let resp = ack_retry.send();
        assert!(!client.ack_end(&ack_retry, resp).unwrap());
        assert!(client.hub_offset_ms.get() != 0, "clock offset adjusted on 401");
        assert_eq!(client.unacked, [1, 2, 3]);

        // 3) 204 No Content on a freshly signed ack after clock update: drops only ack'd ids, keeping newly arrived [4].
        let ack_ok = client.ack_begin().expect("ack_ok");
        client.unacked.push(4);
        let resp = ack_ok.send();
        assert!(client.ack_end(&ack_ok, resp).unwrap());
        assert_eq!(client.unacked, [4]);

        // Verify the wire bodies and that retries carried distinct signatures/timestamps.
        let sent = transport.1.lock().unwrap();
        assert_eq!(sent[0].0, format!("POST {}", api::INBOX_ACK));
        assert_eq!(decode::<api::Ack>(&sent[0].2).unwrap().ids, vec![1, 2]);
        assert_ne!(sent[1].1, sent[2].1, "re-signed with fresh timestamp after 401 clock");
        drop(sent);

        // 4) Batch cap: > MAX_ACK pending ids are drained in MAX_ACK chunks without hitting 413.
        let cap = oyip::net::limits::MAX_ACK;
        client.unacked = (1..=(cap as u64 + 5)).collect();
        let batch = client.ack_begin().expect("capped batch");
        assert_eq!(batch.ids().len(), cap);
        let resp = batch.send();
        assert!(client.ack_end(&batch, resp).unwrap());
        assert_eq!(client.unacked.len(), 5);

        // 5) 410 GONE marks device replaced, preserves inactive reason, and clears unacked.
        let ack_gone = client.ack_begin().expect("ack_gone");
        let resp = ack_gone.send();
        assert!(matches!(client.ack_end(&ack_gone, resp), Err(Error::Replaced)));
        assert!(client.replaced.get() && client.removed_as_inactive());
        assert!(client.unacked.is_empty());
    }

    struct Offline;
    impl Transport for Offline {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            Err("offline".into())
        }
    }

    #[test]
    fn outbox_retention_survives_restore_and_keeps_recipients_separate() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "RETENTION", None, None, None, Push::none(), None).unwrap();
        client.set_clock(Arc::new(|| 100));
        client.enqueue("other", vec![2]);
        for n in 0..OUTBOX_PER_RECIPIENT + 3 {
            client.enqueue("recipient", n.to_be_bytes().to_vec());
        }
        assert_eq!(client.state.outbox.len(), OUTBOX_PER_RECIPIENT + 1);
        assert_eq!(client.state.outbox[1].plain, 3usize.to_be_bytes());
        assert_eq!(client.dropped(), 3);
        // Copies that wait for the signed roster fill a cap of their own, push out nothing and are no work left.
        let own = client.state.user_id.clone();
        client.state.vault_enforced = true;
        let contents = Default::default();
        client.state.vault = Some(vault::Held { key: [0; 32], serial: 1, contents, admitting: vec![] });
        client.state.siblings = vec![Slot { key: [7; 32], slot: 7 }, Slot { key: [8; 32], slot: 8 }];
        client.state.roster_devices = vec![([7; 32], 7)];
        let before = (client.state.outbox.clone(), client.waiting());
        for (to, count) in [([7; 32], OUTBOX_PER_RECIPIENT), ([8; 32], OUTBOX_PER_RECIPIENT + 3)] {
            for seq in 0..count as u64 {
                let (user, plain) = (own.clone(), vec![1]);
                let seq = 10_000 * u64::from(to[0]) + seq;
                let copy = Outgoing { queued_at: 100, seq, user, plain, audience: vec![to], ..Default::default() };
                client.state.outbox.push_back(copy);
            }
        }
        client.settle();
        let to = |key: [u8; 32]| client.state.outbox.iter().filter(|i| i.audience == [key]).count();
        assert_eq!((to([7; 32]), to([8; 32])), (OUTBOX_PER_RECIPIENT, OUTBOX_PER_RECIPIENT));
        assert_eq!(client.waiting(), before.1 + OUTBOX_PER_RECIPIENT);
        client.state.vault = None;
        client.state.siblings.clear();
        client.state.outbox = before.0;
        let mut client = Client::<C>::restore(Arc::new(Offline), &client.saved()).unwrap();
        client.set_clock(Arc::new(|| 100 + OUTBOX_KEPT_MS));
        assert!(!client.settle(), "exactly 30 days is kept");
        client.enqueue("fresh", vec![3]);
        client.set_clock(Arc::new(|| 101 + OUTBOX_KEPT_MS));
        client.settle();
        assert_eq!(client.state.outbox.len(), 1);
        assert_eq!(client.state.outbox[0].user, "fresh");
        assert_eq!(client.state.events, [], "nothing the user sent");
        // A Yo that waited to its end is told, whatever it waited for.
        client.enqueue("friend", yo());
        client.set_clock(Arc::new(|| 102 + 2 * OUTBOX_KEPT_MS));
        let way = Arc::new(());
        client.delivering.insert("friend".into(), Arc::downgrade(&way));
        client.settle();
        assert!(client.state.outbox.iter().any(|i| i.user == "friend"), "on its way: it may be there already");
        client.delivering.clear();
        assert!(client.settle());
        let told = |e: &Event<C>| matches!(e, Event::NotSent { user, group: None, .. } if user == "friend");
        assert!(client.state.events.len() == 1 && told(&client.state.events[0]), "{:?}", client.state.events);
    }

    /// A round that wrote to the hub and could not be saved after is not taken back: what it asked for goes with it all
    /// the same, and nobody hands in the answer.
    #[test]
    fn a_certificate_asked_for_in_a_round_that_failed_is_asked_for_again() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "UNASKED", None, None, None, Push::none(), None).unwrap();
        let ended = client.round(&mut line::Line::default(), |c| {
            _ = c.on_line(false, "POST", "/v1/any", &[], &[]);
            c.certificate_asked_for_tests();
            c.fail_round(&Error::Save("no turn".into()));
            Ok(())
        });
        assert!(ended.is_err() && client.certificate_unasked_for_tests());
    }

    #[test]
    fn permanent_delivery_rejections_leave_the_outbox_but_transient_ones_wait() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "REFUSALS", None, None, None, Push::none(), None).unwrap();
        for status in [202, 400, 403, 404, 413, 429, 500, 503, 507] {
            client.state.outbox.clear();
            client.enqueue("recipient", vec![]);
            let deliveries = Deliveries {
                transport: Arc::new(Offline),
                to: None,
                certificate: None,
                awaited: false,
                again: 0,
                last_seq: 0,
                items: vec![Delivery {
                    word: false,
                    access: None,
                    endorsed: false,
                    sealed: false,
                    seq: client.state.next_seq,
                    user: "recipient".into(),
                    path: String::new(),
                    headers: vec![],
                    envelope: vec![],
                    once: Vec::new(),
                }],
                _going: Default::default(),
            };
            client.delivered(&deliveries, vec![Some(Ok(Response { status, body: vec![] }))]).unwrap();
            assert_eq!(client.state.outbox.is_empty(), matches!(status, 202 | 400 | 403 | 404 | 413), "{status}");
        }
    }

    /// A transport that answers `202` with the path after a moment, notes how many requests it had at once and the
    /// paths in the order they came; a path `/panic/…` panics.
    struct Slow {
        now: std::sync::atomic::AtomicUsize,
        most: std::sync::atomic::AtomicUsize,
        paths: Mutex<Vec<String>>,
    }

    impl Transport for Slow {
        fn request(
            &self,
            _: &str,
            path: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<Response, String> {
            use std::sync::atomic::Ordering::SeqCst;
            assert!(!path.starts_with("/panic/"), "a failing chain");
            let now = self.now.fetch_add(1, SeqCst) + 1;
            self.most.fetch_max(now, SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(5));
            self.paths.lock().unwrap().push(path.to_owned());
            self.now.fetch_sub(1, SeqCst);
            Ok(Response { status: 202, body: path.as_bytes().to_vec() })
        }
    }

    /// A bot's round to thousands (a new device of it, its first maintenance): each user's envelopes in order, every
    /// one answered, but never a thread each: past a service's tasks (spec 4.5) a refused spawn ended its process.
    #[test]
    fn a_round_to_many_users_takes_few_threads() {
        let slow = Arc::new(Slow { now: Default::default(), most: Default::default(), paths: Default::default() });
        // User 7's chain fails (a panic): only theirs stay unanswered.
        let item = |user: usize, seq: u64| Delivery {
            word: false,
            access: None,
            endorsed: false,
            sealed: true,
            seq,
            user: format!("{user:032x}"),
            path: format!("/{}/{user}/{seq}", if user == 7 { "panic" } else { "u" }),
            headers: vec![],
            envelope: vec![],
            once: Vec::new(),
        };
        let items: Vec<Delivery> = (0..400).flat_map(|u| [item(u, 2 * u as u64), item(u, 2 * u as u64 + 1)]).collect();
        let paths: Vec<String> = items.iter().map(|i| i.path.clone()).collect();
        let deliveries = Deliveries {
            transport: slow.clone(),
            to: None,
            items,
            certificate: None,
            awaited: false,
            again: 0,
            last_seq: 0,
            _going: Default::default(),
        };
        let answers = deliveries.send();
        assert_eq!(answers.len(), 800);
        for (answer, path) in answers.iter().zip(&paths) {
            match answer {
                None => assert!(path.starts_with("/panic/"), "{path} unanswered"),
                Some(answer) => assert_eq!(answer.as_ref().unwrap().body, path.as_bytes(), "each its own answer"),
            }
        }
        // Each user's in order.
        let sent = slow.paths.lock().unwrap().clone();
        for u in [0, 1, 399] {
            let theirs: Vec<&String> = sent.iter().filter(|p| p.starts_with(&format!("/u/{u}/"))).collect();
            assert_eq!(theirs, [&format!("/u/{u}/{}", 2 * u), &format!("/u/{u}/{}", 2 * u + 1)]);
        }
        let most = slow.most.load(std::sync::atomic::Ordering::SeqCst);
        assert!(most <= DELIVERY_THREADS, "{most} at once");
    }

    fn one_delivery(client: &Client, user: &str, access: Option<[u8; 32]>) -> Deliveries {
        let seq = client.state.outbox.iter().rev().find(|o| o.user == user).unwrap().seq;
        Deliveries {
            transport: Arc::new(Offline),
            to: None,
            certificate: None,
            awaited: false,
            again: 0,
            last_seq: 0,
            items: vec![Delivery {
                word: false,
                access,
                endorsed: false,
                sealed: access.is_some(),
                seq,
                user: user.into(),
                path: String::new(),
                headers: vec![],
                envelope: vec![],
                once: Vec::new(),
            }],
            _going: Default::default(),
        }
    }

    fn yo() -> Vec<u8> {
        let message = Message { sent_at_ms: 1, group: None, content: Demo::Ping }.encode().unwrap();
        encode(&oyip::seal::envelope::Plain { to: None, content: message.into() })
    }

    /// Who claims ever new devices makes this one ask the hub a few times, then once a minute, ten times a day in all;
    /// messages that do not open, which anyone can send in a friend's name, leave the friend's own what they need.
    #[test]
    fn a_flood_of_unknown_devices_costs_few_lookups_and_nobody_elses() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "FLOODED", None, None, None, Push::none(), None).unwrap();
        let now = Arc::new(std::sync::atomic::AtomicU64::new(100 * 24 * HOUR_MS));
        let at = now.clone();
        client.set_clock(Arc::new(move || at.load(std::sync::atomic::Ordering::Relaxed)));
        let pass = |ms: u64| now.fetch_add(ms, std::sync::atomic::Ordering::Relaxed);
        let (friend, other) = (hex(&[2; 16]), hex(&[3; 16]));
        // Each claims another device.
        let asked = |c: &mut Client<C>, user: &str, opened| {
            (0..100).filter(|_| c.may_ask_roster(user, &identity::random(), opened)).count()
        };
        assert_eq!(asked(&mut client, &friend, false), 3, "at once");
        assert_eq!(asked(&mut client, &friend, true), 3, "the friend's own beside them");
        assert_eq!(asked(&mut client, &friend, true), 0);
        client.state.deferred.push_back(vec![1]);
        assert_eq!(client.deferred_due(), Some(ROSTER_ASK_EVERY_MS));
        pass(ROSTER_ASK_EVERY_MS);
        assert_eq!(asked(&mut client, &friend, true), 1, "one a minute");
        assert_eq!(asked(&mut client, &other, false), 0, "half of the day's are only for what opened");
        assert_eq!(asked(&mut client, &other, true), 3, "another user's own");
        pass(HOUR_MS);
        assert_eq!(asked(&mut client, &friend, true), 0, "ten in a day");
        assert_eq!(client.deferred_due(), Some(23 * HOUR_MS - ROSTER_ASK_EVERY_MS), "with the next day");
        pass(23 * HOUR_MS);
        assert_eq!(asked(&mut client, &friend, true), 3);
        // One device, read again and again: asked after once a minute, and the others may still be.
        client.state.recovery_lookups = (0, 0);
        let (third, one) = (hex(&[4; 16]), [7; 32]);
        let again = |c: &mut Client<C>| (0..100).filter(|_| c.may_ask_roster(&third, &one, true)).count();
        assert_eq!((again(&mut client), again(&mut client)), (1, 0));
        assert_eq!(asked(&mut client, &third, true), 2);
        pass(ROSTER_ASK_EVERY_MS);
        assert_eq!(again(&mut client), 1);
        // A build of before saved when it asked last, and a clock set back holds up nothing.
        client.state.roster_asked =
            BTreeMap::from([(friend.clone(), 100 * 24 * HOUR_MS), (other.clone(), u64::MAX / 2)]);
        client.state.recovery_lookups = (0, 0);
        assert!(client.may_ask_roster(&friend, &one, false) && client.may_ask_roster(&other, &one, false));
    }

    /// What waits for a friend's new key ends only once the inbox was read to its end, on every node and with nothing
    /// parked, and not while a group's endorsement is still to be asked for.
    #[test]
    fn what_waits_ends_only_once_the_inbox_was_really_read() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "READFIRST", None, None, None, Push::none(), None).unwrap();
        let friend = hex(&[2; 16]);
        let refused = Contact { accepted: true, key_refused_at: 1, ..Contact::default() };
        client.state.contacts.insert(friend.clone(), refused);
        client.set_clock(Arc::new(|| 1));
        let group = |n: u8| {
            let members = vec![hex(&[1; 16]), hex(&[2; 16])];
            state::Group { key: hex(&[n; 32]), revision: 1, accepted: true, members, ..Default::default() }
        };
        let answer = |status| {
            let empty = api::Inbox { prekeys_left: 100, items: vec![] };
            Response { status, body: encode(&empty) }
        };
        client.enqueue(&friend, yo());
        client.set_clock(Arc::new(|| 25 * HOUR_MS));
        assert!(client.inbox(answer(206), 1, true).is_err(), "the other nodes' half did not come");
        assert_eq!(client.state.outbox.len(), 1);
        client.state.deferred.push_back(vec![1]);
        client.inbox_read(false).unwrap();
        assert_eq!(client.state.outbox.len(), 1, "something parked: it may be the key");
        client.state.deferred.clear();
        let ids = [groups::group_id_of(&[8; 32]), groups::group_id_of(&[9; 32])];
        for (id, n) in ids.iter().zip([8, 9]) {
            client.state.groups.insert(id.clone(), group(n));
        }
        client.inbox(answer(200), 2, true).unwrap();
        assert_eq!(client.state.outbox.len(), 1, "a group stands for it: its endorsements are asked for first");
        // Neither group gives any: it ends, but not before the time of a group's.
        client.beside.endorse_none = ids.iter().map(|id| (id.clone(), u64::MAX)).collect();
        client.inbox(answer(200), 3, true).unwrap();
        assert_eq!(client.state.outbox.len(), 1);
        client.set_clock(Arc::new(|| 73 * HOUR_MS));
        client.inbox(answer(200), 4, true).unwrap();
        assert_eq!(client.state.outbox.len(), 0);
        client.state.groups.clear();
        client.enqueue(&friend, yo());
        client.set_clock(Arc::new(|| 98 * HOUR_MS));
        client.inbox(answer(200), 5, true).unwrap();
        assert_eq!(client.state.outbox.len(), 0, "no group: after a day");
    }

    /// What proves that a device has this account's key: anything sealed since its word that the hub took once it knew the
    /// new key alone; with a group in common, that could stand for it, a receipt.
    #[test]
    fn a_device_has_the_key_once_it_showed_so() {
        let (user, device) = (hex(&[2; 16]), [5; 32]);
        for (at, receipt, group, proof) in [
            (301 + 60_000, true, true, true),
            (300 + 60_000, true, false, false),
            (300 + 60_000, false, false, false),
            (301 + 60_000, false, false, true),
            (301 + 60_000, false, true, false),
        ] {
            let mut client =
                Client::<C>::registering(Arc::new(Offline), "PROOF", None, None, None, Push::none(), None).unwrap();
            let contact = Contact { accepted: true, key_unheard: vec![device], key_sent_ms: 100, ..Contact::default() };
            client.state.contacts.insert(user.clone(), contact);
            (client.state.access_key_told, client.state.access_key_told_ms) = (true, 300);
            if group {
                let members = vec![user.clone()];
                let group =
                    state::Group { key: hex(&[8; 32]), revision: 1, accepted: true, members, ..Default::default() };
                client.state.groups.insert(groups::group_id_of(&[8; 32]), group);
            }
            client.key_heard(&user, &device, at, receipt);
            let heard = client.state.contacts.get(&user).unwrap().key_unheard.is_empty();
            assert_eq!(heard, proof, "at {at}, receipt {receipt}, group {group}");
        }
    }

    /// Whom this device wrote to, looked up once after an update: saved though nothing else is to save, no message taken
    /// in for it. A database that failed meanwhile: looked at again.
    #[test]
    fn whom_a_build_of_before_wrote_to_is_looked_up_once() {
        let dir = std::env::temp_dir().join(format!("oy-written-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.db");
        let open = || Arc::new(statedb::StateDb::open_fresh(&path, [7; 32], Arc::new(|_| {})).unwrap());
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "WRITTEN", None, None, None, Push::none(), None).unwrap();
        let yo = Message { sent_at_ms: 1, group: None, content: C::default() }.encode().unwrap();
        for i in 1..=2 {
            let sent = std::iter::once(yo.clone()).collect();
            let devices = vec![state::Slot { key: [i; 32], slot: 1 }];
            client
                .state
                .contacts
                .insert(hex(&[i; 16]), Contact { accepted: true, sent, devices, ..Contact::default() });
        }
        (client.state.written_noted, client.state.profile_key) = (false, Some([1; 32]));
        (client.state.access_key_told, client.state.storage_fetched) = (true, true);
        client.persist_to(Arc::new(statedb::DbStore::new(open(), None, None)), [7; 32]).unwrap();
        let again = || Client::<C>::open_backed(Arc::new(Offline), open(), [7; 32]).unwrap();

        /// Its database fails as soon as one contact's messages were read.
        struct Fails(Arc<dyn Store<C>>, std::path::PathBuf);
        impl Store<C> for Fails {
            fn save_state(&self, _: &State<C>, _: signal::Entries) -> std::result::Result<(), String> {
                Err("gone".into())
            }
            fn trail(&self, user: &str) -> std::result::Result<Option<state::Trail>, String> {
                let trail = self.0.trail(user);
                let db = rusqlite::Connection::open(&self.1).unwrap();
                let _ = db.execute_batch("ALTER TABLE rows RENAME TO away");
                trail
            }
        }
        let mut client = again();
        let (store, key) = client.store.clone().unwrap();
        client.store = Some((Arc::new(Fails(store, path.clone())), key));
        client.note_written_before();
        assert!(!client.state.written_noted, "not all were read");
        drop(client);
        rusqlite::Connection::open(&path).unwrap().execute_batch("ALTER TABLE away RENAME TO rows").unwrap();

        let mut client = again();
        client.note_written_before();
        assert!(client.beside.trails.is_empty(), "no message is held or written again");
        let mut client = again();
        client.profile_keys_with(true).unwrap();
        let client = again();
        assert!(client.state.written_noted, "saved");
        for i in 1..=2 {
            let contact = client.state.contacts.get(&hex(&[i; 16])).unwrap();
            assert!(contact.written_to && contact.key_unheard == [[i; 32]]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The vault's key, made by another device, is taken as the storage's is: a block here the hub was not told of makes a
    /// new one, as the blocked one may have been given that; and words of the key before go no more.
    #[test]
    fn a_key_from_the_vault_never_undoes_a_block() {
        for blocked in [false, true] {
            let mut client =
                Client::<C>::registering(Arc::new(Offline), "VAULTKEY", None, None, None, Push::none(), None).unwrap();
            let friend = hex(&[2; 16]);
            let contact = Contact { accepted: true, written_to: true, ..Contact::default() };
            client.state.contacts.insert(friend.clone(), contact);
            (client.state.profile_key, client.state.profile_key_gen) = (Some([1; 32]), 2);
            client.state.block_access_due = blocked;
            client.profile_key_due(std::slice::from_ref(&friend));
            client.queue_key(&friend).unwrap();
            assert_eq!(client.state.outbox.len(), 1);
            let mut contents = oyip::seal::vault::Contents::default();
            (contents.profile_key, contents.profile_key_gen) = (Some([3; 32].to_vec()), 3);
            client.take_vault_profile_key(&contents);
            let own = client.state.profile_key.unwrap();
            assert_eq!((own == [3; 32], client.state.profile_key_gen), (!blocked, 3 + u32::from(blocked)));
            assert!(own != [1; 32] && client.state.key_walk.is_some() == blocked && client.state.outbox.is_empty());
        }
    }

    /// Whether a friend's key was refused may be on their page of the storage: while that does not open, what goes to
    /// them waits, not signed.
    #[test]
    fn a_friend_whose_page_does_not_open_is_not_written_to_signed() {
        for opens in [true, false] {
            let mut client =
                Client::<C>::registering(Arc::new(Offline), "NOPAGE", None, None, None, Push::none(), None).unwrap();
            client.state.user_id = hex(&[1; 16]);
            let friend = hex(&[2; 16]);
            let account_key = client.my_account_key();
            client.state.contacts.insert(friend.clone(), Contact { accepted: true, account_key, ..Contact::default() });
            client.enqueue(&friend, yo());
            client.state.outbox[0].payloads = vec![state::DevicePayload { device: 1, payload: vec![1] }];
            if !opens {
                client.state.storage_unopened = (0..=u16::MAX).collect();
            }
            assert_eq!(client.deliveries().unwrap().items.len(), usize::from(opens));
        }
    }

    /// A friend is whom this account said yes to, however this device learned it; and a key a build of before forgot
    /// after a refusal is awaited like one refused here.
    #[test]
    fn a_friend_whose_key_was_refused_is_awaited_however_this_device_knows_them() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "ANYWAY", None, None, None, Push::none(), None).unwrap();
        // Refused in a build that kept no note of it: only the storage's forgotten key tells.
        let shipped = hex(&[2; 16]);
        client.state.contacts.insert(shipped.clone(), Contact { accepted: true, ..Contact::default() });
        assert!(!client.key_awaited(&shipped), "no key ever came");
        client.state.insert_key_for_tests(&shipped, oyip::seal::storage::Field { value: None, at: 7 });
        assert!(client.key_awaited(&shipped));
        // Accepted on another device, whose word of it came before the storage did.
        let sibling = hex(&[3; 16]);
        let contact = Contact { accepted: true, chat: true, profile_key: Some([1; 32]), ..Contact::default() };
        client.state.contacts.insert(sibling.clone(), contact);
        assert!(!client.state.lists.has_friend(&sibling));
        client.their_key_refused(&sibling, [1; 32]);
        assert!(client.key_awaited(&sibling));
        client.state.stateless = true;
        client.state.contacts.get_mut(&sibling).unwrap().key_refused_at = 0;
        assert!(!client.is_friend(&sibling), "a stateless account has none");
    }

    /// The banner stayed on though every Yo went: a bot's echo queues a receipt, on its way (or waiting) just as the
    /// next send asked whether something waits.
    #[test]
    fn a_receipt_or_a_yo_on_its_way_is_no_waiting_banner() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "INFLIGHT", None, None, None, Push::none(), None).unwrap();
        let receipt =
            Message { sent_at_ms: 1, group: None, content: Demo::Control(Control::Receipt) }.encode().unwrap();
        client.enqueue("bot", encode(&oyip::seal::envelope::Plain { to: None, content: receipt.into() }));
        assert_eq!((client.waiting(), client.waiting_unheld()), (1, 0), "a receipt is nothing the user sent");
        client.enqueue("friend", yo());
        let way = Arc::new(());
        client.delivering.insert("friend".into(), Arc::downgrade(&way));
        assert_eq!((client.waiting(), client.waiting_unheld()), (2, 0), "on its way");
        client.delivering.clear();
        assert_eq!(client.waiting_unheld(), 1, "not taken: the banner");
    }

    /// A Yo the hub refuses for good (`400`: a hub before Oy#2 so answered a wrapped request whose clock was off) is
    /// dropped, and its send says so, never "sent" (Oy#2). One refused while another user's send went is counted only.
    #[test]
    fn a_delivery_refused_for_good_answers_its_send_not_sent() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "REFUSED", None, None, None, Push::none(), None).unwrap();
        let refused = || vec![Some(Ok(Response { status: status::BAD_REQUEST, body: vec![] }))];
        client.enqueue("bad", yo());
        let mut deliveries = one_delivery(&client, "bad", None);
        deliveries.to = Some("bad".into());
        let sent = client.send_end(&deliveries, refused());
        assert!(matches!(sent, Sent::Done(Err(Error::Refused(status::BAD_REQUEST)))));
        assert_eq!((client.waiting(), client.dropped()), (0, 1));
        client.enqueue("other", yo());
        let deliveries = one_delivery(&client, "other", None);
        assert!(matches!(client.send_end(&deliveries, refused()), Sent::Done(Ok(_))));
        assert_eq!((client.waiting(), client.dropped()), (0, 2));
    }

    /// An inner `503` with the hub's time (a request dated outside its window, Oy#2) is the phone's clock, any other
    /// `503` is the hub's trouble.
    #[test]
    fn a_503_telling_the_hubs_time_is_the_clock() {
        let told = Response { status: 503, body: oyip::net::request::clock_body(1_700_000_000_000) };
        assert!(matches!(refused(&told), Error::Clock));
        assert!(matches!(refused(&Response { status: 503, body: vec![] }), Error::Refused(503)));
        assert!(matches!(refused(&Response { status: 400, body: told.body }), Error::Refused(400)));
    }

    /// One friend's full inbox (`507`, a phone off for weeks) is said on their row, not with every send to others.
    #[test]
    fn a_full_inbox_waits_on_its_row() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "FULL", None, None, None, Push::none(), None).unwrap();
        client.enqueue("full", yo());
        for status in [507, 503] {
            let deliveries = one_delivery(&client, "full", None);
            client.delivered(&deliveries, vec![Some(Ok(Response { status, body: vec![] }))]).unwrap();
            assert_eq!(client.waiting(), 1, "kept");
            assert_eq!(client.request_held("full"), status == 507, "{status}");
            assert_eq!(client.waiting_unheld(), usize::from(status != 507), "{status}");
        }
    }

    /// A recipient whose session cannot be had: not looked up again with every send and sync (each a lookup of the
    /// day's, then a `429`), and no banner for everyone else's Yos. Nothing is lost.
    #[test]
    fn a_session_that_cannot_be_had_is_not_asked_for_with_every_send() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Refusing(AtomicUsize);
        impl Transport for Refusing {
            fn request(
                &self,
                _: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                if path == api::LOOKUP {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Response { status: status::BAD_REQUEST, body: vec![] })
            }
        }
        let transport = Arc::new(Refusing(AtomicUsize::new(0)));
        let mut client =
            Client::<C>::registering(transport.clone(), "SESSIONS", None, None, None, Push::none(), None).unwrap();
        let user = hex(&[7; 16]);
        client.enqueue(&user, yo());
        client.prepare().unwrap();
        client.prepare().unwrap();
        assert_eq!(transport.0.load(Ordering::SeqCst), 1, "asked once");
        assert_eq!((client.waiting(), client.waiting_unheld()), (1, 0));
        assert!(client.request_held(&user), "its row says so");
        client.pass_time_for_tests(OUTDATED_RETRY_MS);
        client.prepare().unwrap();
        assert_eq!(transport.0.load(Ordering::SeqCst), 2, "asked again later");
    }

    /// Yos of many new senders under a `429`: who they are is asked once, then not for its time.
    #[test]
    fn new_senders_are_not_asked_for_under_a_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Limited(AtomicUsize);
        impl Transport for Limited {
            fn request(
                &self,
                _: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                if path == api::LOOKUP {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Response { status: status::RATE_LIMITED, body: b"device".to_vec() })
            }
        }
        let transport = Arc::new(Limited(AtomicUsize::new(0)));
        let mut client =
            Client::<C>::registering(transport.clone(), "SENDERS", None, None, None, Push::none(), None).unwrap();
        for n in 0..300u16 {
            let sender = client.sender([n as u8; 32]);
            assert!(matches!(sender, Err(Error::Refused(status::RATE_LIMITED))), "parked, not dropped");
        }
        assert_eq!(transport.0.load(Ordering::SeqCst), 1, "one 429, then none asked for its time");
        client.pass_time_for_tests(LOOKUP_LIMIT_WAIT_MS);
        assert!(client.sender([1; 32]).is_err());
        assert_eq!(transport.0.load(Ordering::SeqCst), 2, "asked again after it");
    }

    /// What is parked is acknowledged, so dropping it loses it: as many as the hub lets strangers send at once have
    /// room, and past it a contact's stays while the stranger with the most loses their oldest.
    #[test]
    fn strangers_do_not_push_a_contacts_parked_message_out() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "PARKED", None, None, None, Push::none(), None).unwrap();
        let payload = |account: u8, n: u16| {
            let payload = Payload {
                device_id: 1,
                sent_at: n.into(),
                account_key: [account; 32],
                device_key: [account; 32],
                copies: vec![],
            };
            [&[0; 16][..], &encode(&payload)].concat()
        };
        client.state.contacts.insert(hex(&[1; 16]), Contact { account_key: [1; 32], ..Contact::default() });
        client.park(payload(1, 0), 0);
        client.park(payload(2, 0), 0);
        for n in 0..DEFERRED as u16 + 1 {
            client.park(payload(3, n), 0);
        }
        assert_eq!((client.parked.len(), client.dropped), (DEFERRED, 3));
        assert!(client.parked.contains(&payload(1, 0)), "the contact's");
        assert!(client.parked.contains(&payload(2, 0)), "nor another stranger's");
        assert!(
            !client.parked.contains(&payload(3, 2)) && client.parked.contains(&payload(3, 3)),
            "the flood's oldest"
        );
    }

    /// Everybody's account key can be looked up. So whoever it names, one known here (a contact, this account) is not
    /// believed for the name alone: that would push out what of theirs is parked.
    #[test]
    fn no_known_account_is_believed_by_its_name() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "NAMED", None, None, None, Push::none(), None).unwrap();
        client.state.user_id = hex(&[3; 16]);
        let contact = [1; 32];
        client.state.contacts.insert(hex(&[1; 16]), Contact { account_key: contact, ..Contact::default() });
        let (own, unknown) = (client.my_account_key(), [2; 32]);
        for (who, account_key, waits) in
            [("a contact", contact, false), ("own", own, false), ("unknown", unknown, true)]
        {
            for kind in [KIND_PREKEY, KIND_MESSAGE, KIND_PLAINTEXT] {
                let copy = oyip::seal::envelope::ForDevice {
                    device_key: client.state.device_key,
                    kind,
                    message: vec![7; 200].into(),
                };
                let payload =
                    Payload { device_id: 1, sent_at: 1, account_key, device_key: [9; 32], copies: vec![copy] };
                let forged = [&[0; 16][..], &encode(&payload)].concat();
                assert_eq!(client.proven(&forged), waits, "{who}, kind {kind}");
            }
        }
    }

    /// Of a parked payload only this device's copy is kept, and all of them within what an iOS extension can open.
    #[test]
    fn what_is_parked_stays_small() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "SMALL", None, None, None, Push::none(), None).unwrap();
        let mine = client.state.device_key;
        let payload = |account: u8, size: usize, devices: &[Key]| {
            let copy = |d: &Key| oyip::seal::envelope::ForDevice {
                device_key: *d,
                kind: 1,
                message: vec![account; size].into(),
            };
            let payload = Payload {
                device_id: 1,
                sent_at: 1,
                account_key: [account; 32],
                device_key: [account; 32],
                copies: devices.iter().map(copy).collect(),
            };
            [&[0; 16][..], &encode(&payload)].concat()
        };
        client.park(payload(1, 2000, &[[8; 32], mine, [9; 32]]), 0);
        assert_eq!(client.parked, [payload(1, 2000, &[mine])]);
        client.state.contacts.insert(hex(&[1; 16]), Contact { account_key: [1; 32], ..Contact::default() });
        for _ in 0..5 {
            client.park(payload(9, 200, &[mine]), 0);
        }
        for n in 0..100 {
            client.park(payload(10 + n % 60, 30_000, &[mine]), 0);
        }
        let bytes: usize = client.parked.iter().map(Vec::len).sum();
        assert!((900 << 10..=1 << 20).contains(&bytes), "{bytes}");
        assert!(client.parked.contains(&payload(1, 2000, &[mine])), "the contact's stays");
        let small = client.parked.iter().filter(|p| **p == payload(9, 200, &[mine])).count();
        assert_eq!(small, 5, "whoever takes the most bytes loses theirs, not who sent many small ones");
    }

    /// A `429` to the outbox's lookups holds them for a minute: not asked again with the next send or sync.
    #[test]
    fn a_limited_lookup_is_not_asked_again_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Limited(AtomicUsize);
        impl Transport for Limited {
            fn request(
                &self,
                _: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                if path == api::LOOKUP {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Response { status: status::RATE_LIMITED, body: vec![] })
            }
        }
        let transport = Arc::new(Limited(AtomicUsize::new(0)));
        let mut client =
            Client::<C>::registering(transport.clone(), "LOOKUPS", None, None, None, Push::none(), None).unwrap();
        client.enqueue(&hex(&[7; 16]), vec![]);
        client.enqueue(&hex(&[8; 16]), vec![]);
        client.prepare().unwrap();
        client.prepare().unwrap();
        assert_eq!(transport.0.load(Ordering::SeqCst), 1, "one 429, then none asked for its time");
        client.pass_time_for_tests(LOOKUP_LIMIT_WAIT_MS);
        client.prepare().unwrap();
        assert_eq!(transport.0.load(Ordering::SeqCst), 2, "asked again after it");
        assert_eq!(client.waiting(), 2, "kept: not now is not never");
        // Who a name is has to be asked before anything can wait: refused for as long, without asking.
        assert!(matches!(client.send("somebody", Demo::Ping), Err(Error::Limited(_))));
        assert_eq!(transport.0.load(Ordering::SeqCst), 2, "a name is not asked meanwhile either");
        client.pass_time_for_tests(LOOKUP_LIMIT_WAIT_MS);
        client.state.outbox.clear();
        assert!(matches!(client.send("somebody", Demo::Ping), Err(Error::Refused(status::RATE_LIMITED))));
        assert!(matches!(client.send("somebody", Demo::Ping), Err(Error::Limited(_))));
        assert_eq!(transport.0.load(Ordering::SeqCst), 3, "asked again after it, once");
    }

    /// Lookups alone are held (a device's `429` to one): a Yo to someone new waits, or is refused by name, and what goes
    /// to everyone else goes on. The hub is asked no more meanwhile, contacts here or not.
    #[test]
    fn held_lookups_hold_no_delivery_and_ask_no_name() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Limited(AtomicUsize);
        impl Transport for Limited {
            fn request(
                &self,
                _: &str,
                path: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                match path == api::LOOKUP {
                    true => _ = self.0.fetch_add(1, Ordering::SeqCst),
                    false => return Err("offline".into()),
                }
                Ok(Response { status: status::RATE_LIMITED, body: vec![] })
            }
        }
        let transport = Arc::new(Limited(AtomicUsize::new(0)));
        let mut client =
            Client::<C>::registering(transport.clone(), "HELDONLY", None, None, None, Push::none(), None).unwrap();
        client.state.contacts.insert(hex(&[2; 16]), Contact::default());
        assert!(matches!(client.send("somebody", Demo::Ping), Err(Error::Refused(status::RATE_LIMITED))));
        for _ in 0..2 {
            assert!(matches!(client.send("somebody", Demo::Ping), Err(Error::Limited(_))), "not asked, so refused");
        }
        assert_eq!(transport.0.load(Ordering::SeqCst), 1, "one 429, then none asked for its time");
        client.send(&hex(&[7; 16]), Demo::Ping).expect("it waits");
        assert!(client.held_until.deliveries <= client.monotonic(), "nobody else waits for it");
        assert_eq!((client.waiting(), transport.0.load(Ordering::SeqCst)), (1, 1));
        client.pass_time_for_tests(LOOKUP_LIMIT_WAIT_MS);
        assert!(matches!(client.send("somebody", Demo::Ping), Err(Error::Refused(status::RATE_LIMITED))));
    }

    /// What a contact's own state holds (a key to confirm, an app too old) waits quietly: its row says so, the global
    /// banner does not stay on for it while everyone else's Yos go.
    #[test]
    fn what_a_contact_holds_waits_without_the_banner() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "QUIET", None, None, None, Push::none(), None).unwrap();
        client.state.contacts.insert("changed".into(), Contact { unconfirmed: true, ..Contact::default() });
        client.state.contacts.insert("old".into(), Contact { outdated_at: 5, ..Contact::default() });
        client.enqueue("changed", yo());
        client.enqueue("old", yo());
        assert_eq!((client.waiting(), client.waiting_unheld()), (2, 0));
        client.enqueue("other", yo());
        assert_eq!(client.waiting_unheld(), 1, "what the hub should have taken still shows");
    }

    /// A `429` holds what shares its limit for the time it names (4.1), or 5 s: never posted again at once (the
    /// storm of `429`s a client hammering a limit makes), then it goes by itself.
    #[test]
    fn a_rate_limit_holds_for_its_time_and_never_at_once() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "LIMITED", None, None, None, Push::none(), None).unwrap();
        let limited = |body: &str| Some(Ok(Response { status: 429, body: body.as_bytes().to_vec() }));
        client.enqueue("a", vec![]);
        let deliveries = one_delivery(&client, "a", None);
        client.delivered(&deliveries, vec![limited("ip")]).unwrap();
        let now = client.monotonic();
        assert!(client.held_until.deliveries >= now + LIMIT_WAIT_MS - 1_000, "no time named");
        assert_eq!(client.waits_for("a", 0).0, OutboxReason::RateLimited);
        client.pass_time_for_tests(LIMIT_WAIT_MS * 5 / 4);
        assert!(client.held_until.deliveries <= client.monotonic(), "then it goes, by chance up to a quarter later");
        client.delivered(&deliveries, vec![limited("device 90")]).unwrap();
        assert!(client.held_until.signed >= client.monotonic() + 89_000, "the time named");
        // A contact's delivery past the recipient's bytes: that contact's wait, though their key is here.
        client.state.contacts.insert("b".into(), Contact { profile_key: Some([1; 32]), ..Contact::default() });
        client.enqueue("b", vec![]);
        let deliveries = one_delivery(&client, "b", Some([1; 32]));
        client.delivered(&deliveries, vec![limited("recipient 600")]).unwrap();
        assert!(client.contact_wait["b"] >= client.monotonic() + 599_000);
        assert!(client.request_held("b"), "that row alone says it waits");
    }

    /// A group Yo under a `429` of the address (one phone of many on a Wi-Fi): taken all the same, though the group's
    /// endorsements are of yesterday and nobody in it was written to; asked once, then nothing until its time. A photo
    /// is not uploaded meanwhile: for how many devices is not known.
    #[test]
    fn a_group_yo_under_an_address_limit_waits_and_asks_no_more() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Limited(AtomicUsize);
        impl Transport for Limited {
            fn request(
                &self,
                _: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Response { status: status::RATE_LIMITED, body: b"ip 30".to_vec() })
            }
        }
        let transport = Arc::new(Limited(AtomicUsize::new(0)));
        let mut client =
            Client::<C>::registering(transport.clone(), "WIFI", None, None, None, Push::none(), None).unwrap();
        let secret = zkgroup::ServerSecretParams::generate([7; 32]);
        client.set_zk_params(&zkgroup::serialize(&secret.get_public_params())).unwrap();
        client.state.user_id = hex(&[1; 16]);
        let key = [9; 32];
        let id = groups::group_id_of(&key);
        let members = (1..=5).map(|i| hex(&[i; 16])).collect();
        client.state.groups.insert(
            id.clone(),
            state::Group { key: hex(&key), revision: 3, accepted: true, keyed: true, members, ..Default::default() },
        );
        assert!(matches!(client.open_group(&id), Err(Error::Limited(30_000))), "no photo now");
        let asked = transport.0.load(Ordering::SeqCst);
        client.pass_time_for_tests(31_000);
        client.send_group(&id, C::default()).expect("taken: it waits, it is not lost");
        assert_eq!(client.waiting(), 4, "for everyone, asked about or not");
        assert_eq!(transport.0.load(Ordering::SeqCst), asked + 1, "one 429, then nothing");
        assert_eq!(client.endorsements_due().len(), 4, "the endorsements first, once the hub takes requests");
        let (reason, at) = client.waits_for(&hex(&[2; 16]), 1000);
        assert_eq!(reason, OutboxReason::RateLimited);
        assert!((25_000..=31_000).contains(&(at.unwrap())), "{at:?}");
        assert!(client.deliver_begin().unwrap().is_empty());
        assert_eq!(transport.0.load(Ordering::SeqCst), asked + 1);
        client.pass_time_for_tests(31_000);
        assert!(client.deliver_begin().unwrap().is_empty());
        assert_eq!(transport.0.load(Ordering::SeqCst), asked + 2, "asked again after its time, once");
        assert_eq!(client.waiting(), 4);
        // The limit on every request is the banner's; one on requests to a stranger is the group's row's.
        assert!(!client.request_held(&id) && client.waiting_unheld() == 4);
        for i in 4..=5 {
            let until = client.monotonic() + 3_600_000;
            client.state.request_wait.insert(hex(&[i; 16]), (until, false));
        }
        assert!(client.request_held(&id), "it still waits for two members");
        assert!(client.request_held(&hex(&[4; 16])) && !client.request_held(&hex(&[2; 16])));
        client.pass_time_for_tests(3_600_001);
        assert!(!client.request_held(&id), "it goes at the hub's time");
        // This account's key to a member is the group's too: signed, it would name this account all the same.
        client.state.outbox.clear();
        let member = hex(&[3; 16]);
        client.state.profile_key = Some([1; 32]);
        client.state.contacts.insert(member.clone(), Contact { key_due: true, ..Contact::default() });
        client.queue_key(&member).unwrap();
        assert_eq!(client.waiting(), 1);
        assert_eq!(client.endorsements_due().into_iter().collect::<Vec<_>>(), [(member.clone(), id.clone())]);
        // Another group both are in, when the hub gives none for the first; whatever the message is.
        let other = groups::group_id_of(&[10; 32]);
        let group = state::Group { key: hex(&[10; 32]), ..client.state.groups[&id].clone() };
        client.state.groups.insert(other.clone(), group);
        let key = || Demo::from_control(Control::ProfileKey([1; 32]));
        for (none, asked) in [(&id, &other), (&other, &id)] {
            client.beside.endorse_none = BTreeMap::from([(none.clone(), u64::MAX)]);
            for content in [key(), Demo::Ping, Demo::from_control(Control::Receipt)] {
                client.state.outbox.clear();
                client.queue(std::slice::from_ref(&member), None, content).unwrap();
                let due: Vec<_> = client.endorsements_due().into_iter().collect();
                assert_eq!(due, [(member.clone(), asked.clone())]);
            }
        }
    }

    /// What a step that failed changed in memory about the state is taken back with the state, each field of it.
    #[test]
    fn a_step_taken_back_takes_back_what_memory_says_of_the_state() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "BESIDE", None, None, None, Push::none(), None).unwrap();
        let some = |name: &str| BTreeSet::from([name.to_owned()]);
        let full = |name: &str, on: bool| Beside::<C> {
            refused_until_read: some(name),
            unsure: on,
            endorse_none: BTreeMap::from([(name.to_owned(), 1)]),
            inbox_read_at: on.then_some(5),
            key_unheard_next: u64::from(on),
            envelopes_unsaved: std::cell::Cell::new(on),
            probe_requests: vec![ProbeRequest { user: name.into(), token: [1; 32], inbox: None }],
            app_requests: vec![(name.into(), Demo::Ping)],
            storage_read: on,
            trails: vec![name.into()],
            keys_tried: BTreeMap::from([(name.to_owned(), [u8::from(on); 32])]),
            save_due: on,
        };
        for before in [Beside::default(), full("before", true), full("before", false)] {
            client.beside = before.clone();
            let failing = |c: &mut Client<C>| {
                let failed = c.atomic(|c| {
                    c.beside = full("after", !before.storage_read);
                    Err::<(), _>(Error::Internal("taken back"))
                });
                assert!(failed.is_err());
                assert_eq!(c.beside, before);
            };
            failing(&mut client);
            // Also a step of its own inside one that stands.
            let stands = client.atomic(|c| {
                failing(c);
                Ok(())
            });
            stands.unwrap();
        }
    }

    /// The `429` to the inbox read first is the answer for the chat as well: the hub is not asked again at once.
    #[test]
    fn opening_a_chat_past_the_limit_asks_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Limited(AtomicUsize);
        impl Transport for Limited {
            fn request(
                &self,
                _: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Response { status: status::RATE_LIMITED, body: b"ip 30".to_vec() })
            }
        }
        let transport = Arc::new(Limited(AtomicUsize::new(0)));
        let mut client =
            Client::<C>::registering(transport.clone(), "OPENING", None, None, None, Push::none(), None).unwrap();
        client.state.storage_fetched = true;
        assert!(matches!(client.open_chat(&hex(&[7; 16])), Err(Error::Limited(_))));
        assert_eq!(transport.0.load(Ordering::SeqCst), 1);
    }

    /// A Yo queued, then a `429` to what its delivery's answer asks for (the inbox read after a `403`): it waits, and
    /// its send is never told as failed, or the app sends it a second time.
    #[test]
    fn a_limit_after_the_yo_was_queued_is_no_failed_send() {
        struct Limited;
        impl Transport for Limited {
            fn request(
                &self,
                _: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                Ok(Response { status: status::RATE_LIMITED, body: b"ip 30".to_vec() })
            }
        }
        let mut client =
            Client::<C>::registering(Arc::new(Limited), "TWICE", None, None, None, Push::none(), None).unwrap();
        let user = hex(&[2; 16]);
        client.state.contacts.insert(user.clone(), Contact { profile_key: Some([1; 32]), ..Contact::default() });
        client.enqueue(&user, yo());
        let mut deliveries = one_delivery(&client, &user, Some([1; 32]));
        deliveries.to = Some(user.clone());
        let refused = Some(Ok(Response { status: status::FORBIDDEN, body: vec![] }));
        let sent = client.send_end(&deliveries, vec![refused]);
        assert!(matches!(sent, Sent::Done(Ok(_))), "it waits, it did not fail");
        assert_eq!(client.waiting(), 1);
    }

    /// Before the app gave its group params no group can be fetched: what is held for one stays held.
    #[test]
    fn without_group_params_nothing_held_is_given_up() {
        let mut client =
            Client::<C>::registering(Arc::new(Offline), "NOPARAMS", None, None, None, Push::none(), None).unwrap();
        client.zk = None;
        let key = [9; 32];
        let id = groups::group_id_of(&key);
        client.state.groups.insert(id.clone(), state::Group { key: hex(&key), ..Default::default() });
        let held = Event::GroupMessage { group: id.clone(), user: hex(&[2; 16]), sent_at_ms: 1, content: Demo::Ping };
        client.state.group_held.push((id.clone(), held));
        client.fetch_held().unwrap();
        assert_eq!(client.state.group_held.len(), 1);
        assert!(client.state.groups.contains_key(&id));
    }

    /// The hub refuses the fetch of a group held Yos wait for, and says nothing of being a member: one this device is in
    /// stays as it is, with its pause (spec 3.4); only what is held of it goes, so the inbox does not stop for it. One
    /// never fetched is forgotten.
    #[test]
    fn a_held_group_the_hub_refuses_is_not_left() {
        struct Refusing;
        impl Transport for Refusing {
            fn request(
                &self,
                _: &str,
                _: &str,
                _: &[(String, String)],
                _: &[u8],
            ) -> std::result::Result<Response, String> {
                Ok(Response { status: 400, body: vec![] })
            }
        }
        let mut client =
            Client::<C>::registering(Arc::new(Refusing), "HELDIN", None, None, None, Push::none(), None).unwrap();
        let params = zkgroup::ServerSecretParams::generate([7; 32]).get_public_params();
        client.set_zk_params(&zkgroup::serialize(&params)).unwrap();
        for (n, revision) in [(8, 3), (9, 0)] {
            let key = [n; 32];
            let id = groups::group_id_of(&key);
            let group =
                state::Group { key: hex(&key), revision, named: 4, accepted: revision > 0, ..Default::default() };
            client.state.groups.insert(id.clone(), group);
            let held =
                Event::GroupMessage { group: id.clone(), user: hex(&[2; 16]), sent_at_ms: 1, content: Demo::Ping };
            client.state.group_held.push((id.clone(), held));
            client.state.held_from.push(state::HeldFrom {
                group: id,
                user: hex(&[2; 16]),
                device: [3; 32],
                new_session: false,
            });
        }
        client.fetch_held().unwrap();
        let known = &client.state.groups[&groups::group_id_of(&[8; 32])];
        assert!(!known.left && known.accepted, "in it still: the hub did not say otherwise");
        assert!(known.check.pause > 0, "not asked again at once");
        assert!(!client.state.groups.contains_key(&groups::group_id_of(&[9; 32])));
        assert!(client.state.group_held.is_empty(), "room again");
        assert!(client.state.held_from.is_empty(), "nor whose they were");
    }

    /// A contact renamed again and again is remembered by its newest few names, the latest last, not by every one.
    #[test]
    fn a_contact_keeps_only_its_newest_names() {
        let mut contact = Contact::default();
        for i in 0..20 {
            note_handle(&mut contact, format!("NAME{i}"));
        }
        assert_eq!(contact.handles, ["NAME16", "NAME17", "NAME18", "NAME19"]);
        note_handle(&mut contact, "name19".into());
        assert_eq!(contact.handles.last().map(String::as_str), Some("name19"), "a spelling replaces its name");
    }
}
