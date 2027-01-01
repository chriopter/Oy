//! The hub's configuration: everything main.rs reads from the environment, and what tests set directly.

use crate::db::Reserved;
use oyip::seal::control::GROUP_SIZE;
use std::path::PathBuf;

/// The app of accounts, names, groups and help threads from before apps (schema 12, the Murmur import), and of
/// requests that name none (a `Yo-App` of `PLATFORM/BUILD`).
pub const DEFAULT_APP: &str = "yo";

/// Limits (spec 4.1): sign-ups, requests and messages to strangers, each a token bucket of this many per window,
/// refilled evenly; the rest are sizes. An operator sets those of `LimitsSection`. The type's `MAX` is no limit.
#[derive(Debug, Clone)]
pub struct Limits {
    /// New accounts by address a day, at every node together. Attempts, and failed fetches of a backup or by a door,
    /// count as `COSTLY` of the address's requests.
    pub accounts_per_ip_per_day: u32,
    /// Per app and address. Keep any stricter cap from an older configuration.
    pub expensive_per_ip_hour: u32,
    /// Requests by address, a minute, each counted once, where it arrives (`Hub::limit_request`): one bucket for all
    /// apps, as large as the largest any of them names.
    pub requests_per_ip_minute: u32,
    /// Signed requests of one device, all routes, a minute.
    pub requests_per_device_minute: u32,
    /// Envelopes a device holds before deliveries to its user are refused, in all nodes of a mesh together (three
    /// times the 5000 each node of three allowed by itself: no device gets less); no rate a stranger could spend.
    pub max_pending_per_device: u32,
    /// Envelope bytes sealed deliveries bring one recipient, from everyone, as Signal's inbound message bytes: so many
    /// at once, as many back an hour (spec 4.1); beyond, `429` with `Retry-After` for that recipient only. It bounds the inflow, never what waits nor fetching: a phone off for a
    /// week still gets everything. Blobs count by their own upload limits.
    pub recipient_bytes_per_hour: u64,
    /// Pushes are paced (spec 4.2, `Hub::push_window`); off: each at once.
    pub paced_pushes: bool,
    /// Deliveries are refused (`507`) while the database's disk has less than this free.
    pub db_min_free_bytes: u64,
    /// Messages to strangers (requests, spec 3.3), one number for all of it (`limiter::Requests`): so many new people a
    /// sender writes to a day, half as many to one (at most 10), fifty times as many to one from everyone (at most 1000).
    pub new_contacts_per_day: u64,
    pub envelope_ttl_days: u64,
    /// A blob not fetched by all its devices is deleted after this long (spec 4.3).
    pub blob_ttl_days: u64,
    /// UTC upload ceilings, independent of waiting bytes. Older files may specify tighter limits.
    pub blobs_per_user_day: u32,
    pub blob_bytes_per_user_day: u64,
    /// Bytes of one user's photos and videos waiting for their fetches, at any time.
    pub storage_per_user: u64,
    /// Requests with a body read and handled at once from one address (`admit`, of `READING_AT_ONCE`): beyond,
    /// `503` for that address only. The server's own services pass.
    pub reading_per_ip: u32,
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const UPLOADS_PER_DAY: u32 = 2000;
const UPLOAD_BYTES_PER_DAY: u64 = 2 * GIB;

impl Default for Limits {
    fn default() -> Self {
        Limits {
            accounts_per_ip_per_day: 10,
            expensive_per_ip_hour: 1200,
            requests_per_ip_minute: 3000,
            requests_per_device_minute: 1200,
            max_pending_per_device: 15_000,
            recipient_bytes_per_hour: 50 * MIB,
            paced_pushes: true,
            db_min_free_bytes: GIB,
            new_contacts_per_day: oyip::net::limits::NEW_RECIPIENTS as u64,
            envelope_ttl_days: 30,
            blob_ttl_days: 30,
            blobs_per_user_day: UPLOADS_PER_DAY,
            blob_bytes_per_user_day: UPLOAD_BYTES_PER_DAY,
            storage_per_user: GIB,
            reading_per_ip: 64,
        }
    }
}

impl Limits {
    pub fn blob_quota(&self) -> crate::db::BlobQuota {
        crate::db::BlobQuota {
            per_day: self.blobs_per_user_day,
            bytes_per_day: self.blob_bytes_per_user_day,
            stored: self.storage_per_user,
        }
    }

    /// No rate limit worth the name: for load tests from one address.
    pub fn unlimited() -> Self {
        Limits {
            accounts_per_ip_per_day: u32::MAX,
            expensive_per_ip_hour: u32::MAX,
            requests_per_ip_minute: u32::MAX,
            requests_per_device_minute: u32::MAX,
            recipient_bytes_per_hour: u64::MAX,
            // Every push at once: tests count them one by one (pacing has its own tests).
            paced_pushes: false,
            db_min_free_bytes: 0,
            new_contacts_per_day: u64::MAX,
            reading_per_ip: u32::MAX,
            ..Limits::default()
        }
    }
}

/// Where blobs live and how much room they may take (spec 4.3).
#[derive(Debug, Clone)]
pub struct BlobConfig {
    /// One file per blob in 256 directories, `tmp/` for uploads; not backed up: blobs are fleeting.
    pub dir: PathBuf,
    /// All blobs together, at most; uploads beyond are refused (`507`) until fetches and time have made room.
    pub budget_bytes: u64,
    /// Uploads are refused while the disk has less than this free (`507`), whatever the budget says.
    pub min_free_bytes: u64,
}

impl BlobConfig {
    pub const DEFAULT_BUDGET_BYTES: u64 = 16 * GIB;
    pub const DEFAULT_MIN_FREE_BYTES: u64 = 4 * GIB;

    /// A new directory of its own under the system's temporary one: for tests.
    pub fn for_tests() -> Self {
        let mut n = [0u8; 8];
        getrandom::fill(&mut n).expect("random");
        BlobConfig {
            dir: std::env::temp_dir().join(format!("oy-blobs-{}-{}", std::process::id(), u64::from_le_bytes(n))),
            budget_bytes: Self::DEFAULT_BUDGET_BYTES,
            min_free_bytes: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApnsConfig {
    /// The .p8 key, PEM.
    pub key_pem: String,
    pub key_id: String,
    pub team_id: String,
    /// The app's bundle id.
    pub topic: String,
}

#[derive(Debug, Clone)]
pub struct FcmConfig {
    /// The Firebase service account, JSON.
    pub service_account_json: String,
}

/// The Play Console response encryption and verification keys.
#[derive(Clone)]
pub struct PlayKeys {
    pub decrypt: [u8; 32],
    /// DER SubjectPublicKeyInfo of the P-256 key (checked at start).
    pub verify: Vec<u8>,
}

impl std::fmt::Debug for PlayKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlayKeys").finish_non_exhaustive()
    }
}

/// The fewest characters (grapheme clusters) of a new username when `YO_NAME_MIN` sets none (spec 2.2). Only the hub
/// has a least: the apps show its `400`.
pub const NAME_MIN: usize = 3;
/// The fewest characters of a new name with a valid attestation in `Register`, when `YO_NAME_ATTEST` is on.
pub const NAME_MIN_ATTESTED: usize = 4;
/// The fewest without one, when `YO_NAME_ATTEST` is on.
pub const NAME_MIN_UNATTESTED: usize = 8;

/// Configuration of the embedded Murmur node.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct MurmurConfig {
    pub config: PathBuf,
    pub join: Option<String>,
    #[serde(default)]
    pub new_mesh: bool,
    /// This node's number (`HubConfigFile::node_number`): none for a node named `hub-N` (its number is N).
    #[serde(default)]
    pub number: Option<u64>,
    /// How long deleted envelopes are collected (`HubConfigFile::collect_deletes`); zero: not at all.
    #[serde(default)]
    pub collect_deletes: std::time::Duration,
}

/// Operator settings read from hub.toml.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HubConfigFile {
    pub listen: Option<String>,
    /// This node's number, 0 through 1023: the lowest ten bits of every inbox id it gives (db/inbox.rs), unique in the
    /// mesh and never taken again (`node_number`). A node named `hub-N` has N without it (and only N); a node of
    /// another name (`hub-fra`) needs it. oy-deploy assigns it when it adds the node.
    pub node_number: Option<u64>,
    /// How many seconds envelopes that were fetched are collected before they leave the database file together
    /// (`HubConfigFile::collect_deletes`): 0 through 60, `COLLECT_DELETES_S` without it. 0: each at once.
    pub collect_deletes_s: Option<u64>,
    #[serde(deserialize_with = "server_limits")]
    pub limits: LimitsSection,
    pub attestation: AttestationSection,
    pub mail: Switch,
    pub push: PushSection,
    pub support: Switch,
    pub diag: Switch,
    pub killswitch: Switch,
    /// The apps this network serves, by name (`[apps.yo]`, `[apps.todo]`): each with accounts of its own, told apart
    /// by this alone. None: one app, `yo`, from the sections above and the environment, as before apps.
    pub apps: std::collections::BTreeMap<String, AppSection>,
    /// The services this node's operator lets run (spec 4.5), as `[services.NAME]` here or in `services.toml` of the
    /// pins directory.
    pub services: std::collections::BTreeMap<String, crate::services::Pin>,
    /// The services repository's checkout, with its `COMMIT` file.
    pub service_checkout: Option<PathBuf>,
    /// Where each instance keeps its state (default: `services` beside the Murmur data dir).
    pub service_state: Option<PathBuf>,
    /// How services are started (spec 4.5): `system` (default), `user` or `none`.
    pub service_sandbox: Option<crate::services::Sandbox>,
    /// Where the services' sockets are (default: `run` in `service_state`).
    pub service_runtime: Option<PathBuf>,
    /// Where their unit files are (default: the system's, or this user's runtime ones).
    pub service_units: Option<PathBuf>,
    /// Where the pin files are (default: beside this file).
    pub service_pins: Option<PathBuf>,
    /// The services' API host (spec 4.5), e.g. `api.example.org`: `/NAME/…` there is service NAME's web call.
    pub service_api_host: Option<String>,
    /// Where `/` on the services' API host leads (an `https://` address, e.g. the services' page); without it `404`.
    pub service_api_home: Option<String>,
    /// This node's own host name in front of it alone (spec 4.1 Relay): named to the apps as `Oy-Relay`.
    pub relay: RelaySection,
}

/// `collect_deletes_s` where hub.toml has none.
const COLLECT_DELETES_S: u64 = 10;

impl HubConfigFile {
    /// How long this node collects the envelopes devices have acknowledged before it takes them out of its database
    /// file, all in one commit: each page is then written once, not once for every acknowledgement. The first four
    /// within that time leave at once: a Yo here and there costs what it did. The others count as
    /// deleted at once, and nothing hands them out or counts them. Each node's own choice.
    pub fn collect_deletes(&self) -> Result<std::time::Duration, String> {
        match self.collect_deletes_s.unwrap_or(COLLECT_DELETES_S) {
            s @ 0..=60 => Ok(std::time::Duration::from_secs(s)),
            s => Err(format!("collect_deletes_s = {s}: 0 (each at once) through 60")),
        }
    }
}

/// `[relay]`: the host name that reaches this node alone, through the same proxy (spec 4.1 Relay). `host` names it;
/// else `domain` makes it the node's name under it (`hub-2` and `example.org`: `hub-2.example.org`), so every node's
/// file may say the same. `colo`: the IATA code of the proxy's data centre nearest the node (default its Murmur zone).
/// Without `host` and `domain` the node names no relay, and its answers carry no `Oy-Relay`.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelaySection {
    pub host: Option<String>,
    pub domain: Option<String>,
    pub colo: Option<String>,
}

impl RelaySection {
    /// A host name of letters, digits, `-` and `.` (a port after `:` for tests), a known data centre.
    pub fn check(&self) -> Result<(), String> {
        let name = |s: &str| {
            !s.is_empty()
                && s.len() <= 253
                && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
                && !s.starts_with(['.', '-'])
                && !s.ends_with(['.', '-'])
        };
        if let Some(host) = &self.host {
            let (bare, port) = host.split_once(':').unwrap_or((host, "1"));
            if !name(bare) || port.parse::<u16>().is_err() {
                return Err(format!("[relay] host {host:?}: a host name, lower case"));
            }
        }
        if let Some(domain) = self.domain.as_ref().filter(|d| !name(d)) {
            return Err(format!("[relay] domain {domain:?}: a domain name, lower case"));
        }
        if let Some(colo) = self.colo.as_ref().filter(|c| crate::colo::place(c).is_none()) {
            return Err(format!("[relay] colo {colo:?}: not a data centre of Cloudflare's list"));
        }
        Ok(())
    }

    /// This node's relay host: `host`, else its name under `domain` (none without a node name).
    pub fn host_of(&self, node: Option<&str>) -> Option<String> {
        self.host.clone().or_else(|| Some(format!("{}.{}", node?.to_ascii_lowercase(), self.domain.as_ref()?)))
    }
}

/// `[apps.NAME]`: what sets one app apart. Files are named relative to the configuration file.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppSection {
    /// Its requests are answered `410` (its data stays): an app that goes is disabled, never removed with accounts.
    pub disabled: bool,
    /// Its server key and certificate by the network's trust root (`oy trust-root server`), default `NAME/server.cert`.
    pub server_certificate: Option<PathBuf>,
    /// Its zkgroup `ServerSecretParams` (`oy zk new`), default `NAME/zk.params`.
    pub zk_params: Option<PathBuf>,
    /// The oldest build per platform, `PLATFORM/BUILD` each ("ios/202611140619"): older gets `426`.
    pub min_build: Vec<String>,
    /// Devices are added to an account (linking, spec 2.5) instead of replacing its one.
    pub link: bool,
    /// The account's vault, doors and signed roster (spec 2.6): its routes, registration only by a door or a
    /// signed-in device for an account with a vault, and the hub password. Off: those routes are `404` and nothing
    /// changes for anyone (apps migrate only once `/.well-known/yo-hub` says `vault`).
    pub vault: bool,
    /// New migrations offered (default on with `vault`); off: a pause, existing vaults stay served and protected.
    pub vault_offer: Option<bool>,
    /// The first build per platform that sees the vault at all (`PLATFORM/BUILD` each): an older one, or a request
    /// that names no build, is offered nothing and gets no identity proofs. A platform not listed sees it.
    pub vault_min_build: Vec<String>,
    /// The old path off (day X): registration only by a door or a signed-in device, removal only with a new vault
    /// key, the backup of before deleted, link v2. Off (the default): a silent dry run, the old path is the account's.
    pub vault_enforce: bool,
    /// A test network's app: `oy vault reset` may delete its vaults (for a new binding or roster format; each device
    /// makes its vault again with the same identity). Never on for an app of real people.
    pub vault_reset: bool,
    /// Messages to several accounts taken at once (spec 3.4), and for each platform the first build that reads them
    /// (`ios = 202612240000`): the devices of a platform not listed do not. Without the section (the default) none are
    /// taken; what waits is still handed out.
    pub group_send: Option<std::collections::BTreeMap<String, u64>>,
    pub names: NamesSection,
    pub limits: LimitsSection,
    pub totals: TotalsSection,
    pub retention: RetentionSection,
    pub push: PushSection,
    pub attestation: AttestationSection,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NamesSection {
    /// The fewest characters of a new username (default `NAME_MIN`).
    pub min: Option<usize>,
    /// The fewest depend on attestation: `min_attested` with, `min_unattested` without.
    pub attest: bool,
    /// With `attest`: the fewest for a client with a valid attestation (default `NAME_MIN_ATTESTED`).
    pub min_attested: Option<usize>,
    /// With `attest`: the fewest for everyone else (default `NAME_MIN_UNATTESTED`).
    pub min_unattested: Option<usize>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TotalsSection {
    /// Accounts the app may have at most: registrations beyond are `507`.
    pub accounts: Option<u64>,
    /// Bytes of the app's blobs waiting for their fetches, at most: uploads beyond are `507`. One app cannot fill the
    /// disk the others share.
    pub blob_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionSection {
    /// Envelopes not fetched are deleted after this many days (default 30).
    pub envelope_days: Option<u64>,
    /// Blobs not fetched by all their devices are deleted after this many days (default 30).
    pub blob_days: Option<u64>,
}

/// `[limits]`, the server's and every app's defaults, and `[apps.NAME.limits]` over them. The names of before are read
/// too; those of limits that are none any more (`GONE`) are passed over, any other is refused.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct LimitsSection {
    pub expensive_per_ip_hour: Option<u32>,
    pub accounts_per_ip_per_day: Option<u32>,
    #[serde(alias = "anonymous_per_ip_minute")]
    pub requests_per_ip_minute: Option<u32>,
    #[serde(alias = "signed_per_device_minute")]
    pub requests_per_device_minute: Option<u32>,
    #[serde(alias = "request_recipients_per_sender")]
    pub new_contacts_per_day: Option<u64>,
    // Legacy keys can only tighten the fixed daily limits.
    pub blobs_per_user_day: Option<u32>,
    pub blob_bytes_per_user_day: Option<u64>,
    #[serde(alias = "blob_bytes_stored_per_user")]
    pub storage_per_user: Option<u64>,
    pub max_pending_per_device: Option<u32>,
    /// The most members of one of an app's groups (2 to the protocol's `MAX_GROUP`, default `GROUP_SIZE`):
    /// clients follow it (`/.well-known/yo-hub`); ones from before that know 20 (spec 4.4, Kept).
    pub group_size: Option<usize>,
    /// What `GONE` names: read, and nothing kept.
    #[serde(flatten, deserialize_with = "gone")]
    pub gone: (),
}

fn server_limits<'de, D: serde::Deserializer<'de>>(input: D) -> Result<LimitsSection, D::Error> {
    use serde::{de::Error, Deserialize};
    let section = LimitsSection::deserialize(input)?;
    if section.group_size.is_some() {
        return Err(D::Error::custom("group_size belongs in [apps.NAME.limits]"));
    }
    Ok(section)
}

/// Limits up to 0.10 that follow from the others now, or are fixed.
const GONE: [&str; 9] = [
    "lookup_per_device_day",
    "recipient_bytes_burst",
    "recipient_bytes_per_hour",
    "push_window_contact_ms",
    "push_window_request_ms",
    "push_backlog",
    "push_backlog_interval_s",
    "requests_per_pair",
    "requests_per_recipient",
];

/// The keys of a `LimitsSection` that are none of its fields.
fn gone<'de, D: serde::Deserializer<'de>>(rest: D) -> Result<(), D::Error> {
    use serde::{de::Error, de::IgnoredAny, Deserialize};
    let rest = std::collections::BTreeMap::<String, IgnoredAny>::deserialize(rest)?;
    let names: Vec<&str> = rest.keys().map(String::as_str).collect();
    if let Some(name) = names.iter().find(|name| !GONE.contains(name)) {
        return Err(D::Error::custom(format!("unknown field `{name}`")));
    }
    if !names.is_empty() {
        eprintln!("oy: limits no longer set one by one, ignored: {}", names.join(", "));
    }
    Ok(())
}

impl LimitsSection {
    /// These limits over `limits`.
    pub fn apply(&self, limits: &mut Limits) {
        limits.accounts_per_ip_per_day = self.accounts_per_ip_per_day.unwrap_or(limits.accounts_per_ip_per_day);
        if let Some(per) = self.expensive_per_ip_hour {
            limits.expensive_per_ip_hour = per.min(1200);
        }
        limits.requests_per_ip_minute = self.requests_per_ip_minute.unwrap_or(limits.requests_per_ip_minute);
        limits.requests_per_device_minute =
            self.requests_per_device_minute.unwrap_or(limits.requests_per_device_minute);
        limits.new_contacts_per_day = self.new_contacts_per_day.unwrap_or(limits.new_contacts_per_day);
        if let Some(files) = self.blobs_per_user_day {
            limits.blobs_per_user_day = limits.blobs_per_user_day.min(files);
        }
        if let Some(bytes) = self.blob_bytes_per_user_day {
            limits.blob_bytes_per_user_day = limits.blob_bytes_per_user_day.min(bytes);
        }
        limits.storage_per_user = self.storage_per_user.unwrap_or(limits.storage_per_user);
        limits.max_pending_per_device = self.max_pending_per_device.unwrap_or(limits.max_pending_per_device);
    }
}

/// What an urgent push shows, and the marker of an FCM data message: an app's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushText {
    /// The APNs alert's body, shown as it is when the notification extension cannot read what came.
    pub alert: String,
    /// The APNs sound file in the app's bundle.
    pub sound: String,
    /// The APNs category (its notification actions).
    pub category: String,
    /// The key of an FCM data message (`{KEY: "1", "urgent": …}`).
    pub data_key: String,
}

impl PushText {
    /// Yo's, as before apps: what the Yo apps expect.
    pub fn yo() -> Self {
        PushText {
            alert: "You may have received a Yo".into(),
            sound: "yo.caf".into(),
            category: "yo".into(),
            data_key: "yo".into(),
        }
    }

    /// An app's that names none: the alert says no more than that something came.
    pub fn plain() -> Self {
        PushText {
            alert: "New message".into(),
            sound: "default".into(),
            category: String::new(),
            data_key: "oy".into(),
        }
    }
}

/// One app the network serves ([apps.NAME], spec "Apps"): everything that sets it apart. Apps differ by this only,
/// never by code: what their messages mean lives on their devices.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// `^[a-z][a-z0-9-]{1,15}$`: in the database (`account.app`), in `Yo-App` (`APP/PLATFORM/BUILD`) and in logs.
    pub name: String,
    pub disabled: bool,
    /// Its rates and quotas (the server-wide ones of `Config::limits` are not read from here).
    pub limits: Limits,
    pub group_size: usize,
    pub total_accounts: Option<u64>,
    pub total_blob_bytes: Option<u64>,
    /// The oldest build per platform: older gets `426` (spec 4.1).
    pub min_app: Vec<(String, u64)>,
    pub name_min: usize,
    pub name_attest: bool,
    /// With `name_attest`: the fewest for an attested client (`YO_NAME_MIN_ATTESTED`, `names.min_attested`).
    pub name_min_attested: usize,
    /// With `name_attest`: the fewest for everyone else (`YO_NAME_MIN_UNATTESTED`, `names.min_unattested`).
    pub name_min_unattested: usize,
    /// Devices are added to an account (linking, spec 2.5) instead of replacing its one.
    pub add_devices: bool,
    /// The vault (spec 2.6, `[apps.NAME] vault`).
    pub vault: bool,
    /// New migrations offered (`vault_offer`, default on).
    pub vault_offer: bool,
    /// The first build per platform that sees the vault (`vault_min_build`).
    pub vault_min_app: Vec<(String, u64)>,
    /// The old path off (`vault_enforce`); off: a silent dry run.
    pub vault_enforce: bool,
    /// `oy vault reset` may delete its vaults (`vault_reset`: a test network's app only).
    pub vault_reset: bool,
    /// Messages to several accounts taken, and the first build per platform that reads them (`group_send`).
    pub group_send: Option<Vec<(String, u64)>>,
    pub attest: bool,
    pub play_keys: Option<PlayKeys>,
    pub play_package: String,
    /// Its iOS app ids (`TEAMID.bundle.id`): passkeys for this domain, App Attest.
    pub apple_app_ids: Vec<String>,
    /// App Attest from development builds (AAGUID `appattestdevelop`: Xcode and re-signed dev builds) counts as
    /// attested. For a dev hub only (`YO_APPLE_ATTEST_DEVELOPMENT=1`, `attestation.apple_development`); off, only
    /// production (App Store, TestFlight) does.
    pub apple_development: bool,
    pub apns: Option<ApnsConfig>,
    pub fcm: Option<FcmConfig>,
    pub unifiedpush: bool,
    pub push_text: PushText,
    /// Its server key and certificate by the network's trust root (spec 4.1): its sender certificates. The key id
    /// is its own, so its devices accept no other app's certificate.
    pub server_certificate: Vec<u8>,
    /// Its zkgroup `ServerSecretParams` (spec 3.4): another app's credentials do not hold in its groups.
    pub zk_params: Vec<u8>,
}

/// An app's name: lower case letters, digits and dashes, 2 to 16, a letter first.
pub fn valid_app_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (2..=16).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

impl AppConfig {
    /// The old path goes off (`vault_enforce`) only with every build before the vault's first one turned away
    /// (`min_build` not below `vault_min_build` per platform): a build that never sees the vault could neither
    /// register nor take a device out once the account has one.
    pub fn check_vault(&self) -> Result<(), String> {
        if !self.vault_enforce {
            return Ok(());
        }
        for (platform, first) in &self.vault_min_app {
            let min = self.min_app.iter().find(|(p, _)| p == platform).map_or(0, |(_, b)| *b);
            if min < *first {
                return Err(format!(
                    "[apps.{}] vault_enforce: min_build for {platform} ({min}) is below vault_min_build ({first})",
                    self.name
                ));
            }
        }
        Ok(())
    }

    /// An app of the test hubs: no limits, the test trust root's certificate (key id 1) and the test zk params for
    /// `yo`; another name gets a certificate of its own key id and params of its own.
    pub fn for_tests(name: &str) -> Self {
        let (server_certificate, zk_params) = match name {
            DEFAULT_APP => (crate::certificate::test_file(), {
                static PARAMS: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
                PARAMS.get_or_init(crate::groups::test_params).clone()
            }),
            _ => {
                let key_id = 2 + name.bytes().map(u32::from).sum::<u32>() % 1000;
                let file = crate::certificate::server_file(&oyip::seal::envelope::TEST_TRUST_ROOT, key_id)
                    .expect("the test trust root");
                (file, crate::groups::new_params().0)
            }
        };
        AppConfig {
            name: name.into(),
            disabled: false,
            limits: Limits::unlimited(),
            group_size: GROUP_SIZE,
            total_accounts: None,
            total_blob_bytes: None,
            min_app: Vec::new(),
            name_min: NAME_MIN,
            name_attest: false,
            name_min_attested: NAME_MIN_ATTESTED,
            name_min_unattested: NAME_MIN_UNATTESTED,
            add_devices: false,
            vault: false,
            vault_offer: true,
            vault_min_app: Vec::new(),
            vault_enforce: false,
            vault_reset: false,
            group_send: None,
            attest: false,
            play_keys: None,
            play_package: "app.justyo.android".into(),
            apple_app_ids: Vec::new(),
            apple_development: false,
            apns: None,
            fcm: None,
            unifiedpush: false,
            push_text: if name == DEFAULT_APP { PushText::yo() } else { PushText::plain() },
            server_certificate,
            zk_params,
        }
    }
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PushSection {
    pub enabled: bool,
    pub apns_key_file: Option<PathBuf>,
    pub apns_key_id: Option<String>,
    pub apns_team_id: Option<String>,
    pub apns_topic: Option<String>,
    pub fcm_service_account_file: Option<PathBuf>,
    pub unifiedpush: bool,
    /// The urgent push's alert, sound and category, the FCM data key (`PushText`); an app's own, else Yo's for
    /// the app `yo` and a plain one for others.
    pub alert: Option<String>,
    pub sound: Option<String>,
    pub category: Option<String>,
    pub data_key: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AttestationSection {
    pub enabled: bool,
    pub play_decrypt_key_file: Option<PathBuf>,
    pub play_verify_key_file: Option<PathBuf>,
    pub play_package: Option<String>,
    /// In `[apps.NAME.attestation]`: the app's iOS ids (`TEAMID.bundle.id`); outside apps `YO_APPLE_APP_IDS`.
    pub apple_app_ids: Vec<String>,
    /// In `[apps.NAME.attestation]`: App Attest from development builds counts (a dev hub); outside apps
    /// `YO_APPLE_ATTEST_DEVELOPMENT=1`.
    pub apple_development: bool,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Switch {
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mail_enabled: bool,
    pub support_enabled: bool,
    pub diag_enabled: bool,
    pub push_enabled: bool,
    pub killswitch_enabled: bool,
    /// Shared admin credential; absent disables the admin route.
    pub admin_token: Option<String>,
    /// The SQLite file; ":memory:" for tests.
    pub db_path: String,
    pub murmur: Option<MurmurConfig>,
    /// Names to reserve at start, for tests and tools: the operator's live in the database.
    pub reserved: Vec<Reserved>,
    /// Take the client's address from `CF-Connecting-IP`: only behind Cloudflare.
    pub trust_cloudflare: bool,
    /// Addresses of test robots (`YO_ROBOT_RANGES`, default `ROBOT_RANGES`): their support messages, reports and
    /// diagnostics are answered `204` and dropped.
    pub robot_ranges: Vec<(std::net::IpAddr, u8)>,
    /// Digital Asset Links statements served at /.well-known/assetlinks.json.
    pub asset_links: Option<Vec<serde_json::Value>>,
    /// The server's own limits: what holds before a request's app is known (`reading_per_ip`), the disk's
    /// floor. An app's are its `AppConfig::limits`.
    pub limits: Limits,
    pub blobs: BlobConfig,
    /// The apps this network serves (at least one; `yo` as before apps when the file names none).
    pub apps: Vec<AppConfig>,
    /// The X25519 OHTTP keys (spec 4.1), current first, then the spare: key id and 32 bytes of key material
    /// (`YO_OHTTP_KEY_FILE` with `YO_OHTTP_KEY_ID`, default 1; `YO_OHTTP_SPARE_FILE` with `YO_OHTTP_SPARE_KEY_ID`,
    /// default 2). Accepted until the cutoff, when `YO_MIN_APP` leaves no app that pins only them.
    pub ohttp_keys: Vec<(u8, [u8; 32])>,
    /// The ML-KEM-1024 OHTTP keys (spec 4.1), the same way (`YO_OHTTP_PQ_KEY_FILE` with `YO_OHTTP_PQ_KEY_ID`, default
    /// 3; `YO_OHTTP_PQ_SPARE_FILE` with `YO_OHTTP_PQ_SPARE_KEY_ID`, default 4), from the service seed
    /// (`oy service-keys`). With neither kind, `/v1/ohttp` and `/.well-known/yo-ohttp` answer `404`.
    pub ohttp_pq_keys: Vec<(u8, [u8; 32])>,
    /// `YO_ADMIN_SOCKET`: a Unix socket (mode 0660, its directory's permissions decide who reaches it) serving the
    /// admin routes without the admin token, for the admin page on the same machine. Beside `admin_token` until the
    /// admin page uses it everywhere, then instead of it.
    pub admin_socket: Option<PathBuf>,
    /// `YO_LIVE_SOCKET`: a Unix socket (mode 0660, its directory deciding who reaches it) serving the live stream
    /// alone (`GET /v1/admin/live`: each Yo's kind and this node's name, nothing of who), for oy-node-stats to relay
    /// to the admin page; every other path `404`.
    pub live_socket: Option<PathBuf>,
    /// The operator's bot accounts (`YO_BOT_ACCOUNTS` "YoGPT:USERHEX,PING:USERHEX"), a stopgap: no rate limits per
    /// device or user, and what they send counted apart (`bot-yo`, `bot-media`, `bot-media:LABEL`), out of the Yo counts.
    pub bots: Vec<(String, oyip::UserId)>,
    /// The services this node may run and where (spec 4.5): `[services.NAME]` pins, `service_checkout`,
    /// `service_state`.
    pub services: crate::services::ServicesConfig,
    /// `[relay]` (spec 4.1 Relay).
    pub relay: RelaySection,
}

/// `YO_BOT_ACCOUNTS`: comma separated `LABEL:USER`, the label letters and digits (at most 16), the user id 32 hex.
pub fn parse_bots(text: &str) -> Result<Vec<(String, oyip::UserId)>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let bad = || format!("YO_BOT_ACCOUNTS: {s:?} is not LABEL:USER (32 hex)");
            let (label, user) = s.split_once(':').ok_or_else(bad)?;
            let label_ok = (1..=16).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphanumeric());
            let hex_ok = user.len() == 32 && user.bytes().all(|b| b.is_ascii_hexdigit());
            if !label_ok || !hex_ok {
                return Err(bad());
            }
            let mut id = [0u8; 16];
            for (i, byte) in id.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&user[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
            }
            Ok((label.to_owned(), id))
        })
        .collect()
}

/// Firebase Test Lab's devices (Google Play's pre-launch reports), as its documentation lists them
/// (firebase.google.com/docs/test-lab/android/get-started, "IP address blocks", 2026-11).
pub const ROBOT_RANGES: &str = "70.32.128.0/19,108.177.6.0/23,108.177.18.192/26,108.177.29.64/27,108.177.31.160/27,\
    199.36.156.8/29,199.36.156.16/28,209.85.131.0/27,2001:4860:1008::/48,2001:4860:1018::/48,2001:4860:1019::/48,\
    2001:4860:1020::/48,2001:4860:1022::/48,2001:4860:101d::/48,2001:4860:101e::/48,2001:4860:1031::/48,\
    70.32.128.48/28,70.32.150.192/27,108.177.6.0/27,108.177.24.160/27,108.177.29.0/27,108.177.25.128/27,\
    108.177.26.128/26,108.177.29.192/26,172.217.120.64/26,172.217.120.128/26,2001:4860:1037::/48,\
    2001:4860:1038::/48,2001:4860:103a::/48,34.68.194.64/29,34.69.234.64/29,34.73.34.72/29,34.73.178.72/29,\
    34.74.10.72/29,34.136.2.136/29,34.136.50.136/29,34.145.234.144/29,35.192.160.56/29,35.196.166.80/29,\
    35.196.169.240/29,35.203.128.0/28,35.234.176.160/28,35.243.2.0/27,35.245.243.240/29,199.192.115.0/30,\
    199.192.115.8/30,199.192.115.16/29";

/// `YO_ROBOT_RANGES`: comma separated `ADDRESS/BITS`.
pub fn parse_ranges(text: &str) -> Result<Vec<(std::net::IpAddr, u8)>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let bad = || format!("YO_ROBOT_RANGES: {s:?} is not ADDRESS/BITS");
            let (ip, bits) = s.split_once('/').ok_or_else(bad)?;
            let ip: std::net::IpAddr = ip.parse().map_err(|_| bad())?;
            let bits: u8 = bits.parse().map_err(|_| bad())?;
            match bits <= if ip.is_ipv4() { 32 } else { 128 } {
                true => Ok((ip, bits)),
                false => Err(bad()),
            }
        })
        .collect()
}

/// The address lies in one of the ranges.
pub fn in_ranges(ranges: &[(std::net::IpAddr, u8)], ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr::{V4, V6};
    let prefix = |a: u128, b: u128, bits: u8, width: u32| bits == 0 || (a ^ b) >> (width - bits as u32) == 0;
    ranges.iter().any(|&(net, bits)| match (net, ip) {
        (V4(net), V4(ip)) => prefix(u32::from(net).into(), u32::from(ip).into(), bits, 32),
        (V6(net), V6(ip)) => prefix(net.into(), ip.into(), bits, 128),
        _ => false,
    })
}

/// `[apps.NAME.group_send]`: a platform's name and a build each.
pub fn group_send(section: &std::collections::BTreeMap<String, u64>) -> Result<Vec<(String, u64)>, String> {
    let builds = section.iter().map(|(platform, first)| {
        // The numbers past SQLite's are told apart by nobody (db/shared.rs).
        app(&format!("{platform}/{first}"))
            .filter(|(_, first)| (1..i64::MAX as u64 - 1).contains(first))
            .ok_or_else(|| format!("group_send: {platform} = {first} is not a platform and a build"))
    });
    builds.collect()
}

/// `YO_MIN_APP`: comma separated `PLATFORM/BUILD`.
pub fn parse_min_app(text: &str) -> Result<Vec<(String, u64)>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| app(s).ok_or_else(|| format!("YO_MIN_APP: {s:?} is not PLATFORM/BUILD")))
        .collect()
}

/// `PLATFORM/BUILD` (a `Yo-App` header): the platform in lower case letters (at most 16), the build a number.
pub fn app(text: &str) -> Option<(String, u64)> {
    let (platform, build) = text.split_once('/')?;
    let platform_ok = (1..=16).contains(&platform.len()) && platform.bytes().all(|b| b.is_ascii_lowercase());
    if !platform_ok || build.is_empty() || !build.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((platform.to_owned(), build.parse().ok()?))
}

/// A `Yo-App` header (spec 4.1): `APP/PLATFORM/BUILD`, or `PLATFORM/BUILD` for the app `yo` (apps from before
/// apps), then optionally a space and the app's version ("yo/ios/202611241344 1.0.0-RC36"): the app's name if it names
/// one, its `PLATFORM/BUILD` and the version, if it is one (1 to 32 of `0-9A-Za-z.+-`; another is left out).
pub fn app_header(text: &str) -> Option<(Option<&str>, &str, Option<&str>)> {
    let (named, version) = match text.split_once(' ') {
        Some((named, version)) => (named, Some(version)),
        None => (text, None),
    };
    let (name, build) = match named.split_once('/') {
        Some((name, rest)) if rest.contains('/') => (Some(name), rest),
        _ => (None, named),
    };
    if name.is_some_and(|name| !valid_app_name(name)) {
        return None;
    }
    app(build)?;
    let version = version
        .filter(|v| (1..=32).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b)));
    Some((name, build, version))
}

/// The OHTTP key material of `Config::for_tests` and its key id: tests pin its config (`ohttp::key_config`).
pub const TEST_OHTTP_KEY: [u8; 32] = [0x4f; 32];
pub const TEST_OHTTP_KEY_ID: u8 = 1;
/// Its ML-KEM-1024 OHTTP key, beside it (`ohttp::pq_key_config`).
pub const TEST_OHTTP_PQ_KEY: [u8; 32] = [0x50; 32];
pub const TEST_OHTTP_PQ_KEY_ID: u8 = 3;

/// A key in a file: exactly 32 bytes.
pub fn read_key(path: &str) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    bytes.try_into().map_err(|_| format!("{path}: not 32 bytes"))
}

impl Config {
    /// The app of that name, for tests and tools to change.
    pub fn app_mut(&mut self, name: &str) -> &mut AppConfig {
        self.apps.iter_mut().find(|app| app.name == name).expect("an app of that name")
    }

    /// The app `yo`, for tests and tools to change.
    pub fn yo_mut(&mut self) -> &mut AppConfig {
        self.app_mut(DEFAULT_APP)
    }

    /// A hub for tests: in memory, no rate limits, no push services.
    pub fn for_tests() -> Self {
        Config {
            mail_enabled: true,
            support_enabled: true,
            diag_enabled: true,
            push_enabled: true,
            killswitch_enabled: false,
            db_path: ":memory:".into(),
            murmur: None,
            reserved: Vec::new(),
            admin_token: None,
            trust_cloudflare: false,
            robot_ranges: parse_ranges(ROBOT_RANGES).expect("the robot ranges"),
            asset_links: None,
            limits: Limits::unlimited(),
            blobs: BlobConfig::for_tests(),
            apps: vec![AppConfig::for_tests(DEFAULT_APP)],
            ohttp_keys: vec![(TEST_OHTTP_KEY_ID, TEST_OHTTP_KEY)],
            ohttp_pq_keys: vec![(TEST_OHTTP_PQ_KEY_ID, TEST_OHTTP_PQ_KEY)],
            admin_socket: None,
            live_socket: None,
            bots: Vec::new(),
            services: Default::default(),
            relay: RelaySection::default(),
        }
    }
}

/// A list of names, one per line, a note after `#` if any; blank lines and `#` lines skipped (tests and tools).
pub fn parse_reserved(text: &str) -> Vec<Reserved> {
    text.lines()
        .filter_map(|line| {
            let (name, note) = match line.split_once('#') {
                Some((name, note)) => (name, Some(note.trim()).filter(|n| !n.is_empty())),
                None => (line, None),
            };
            let name = name.trim().to_owned();
            (!name.is_empty()).then(|| Reserved { spelling: name, note: note.map(str::to_owned) })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file of before loads: its names for what is still set, those of limits that went passed over; a wrong one not.
    #[test]
    fn limits_load_by_their_names_of_before() {
        let read = |keys: &str| toml::from_str::<LimitsSection>(keys);
        assert!(toml::from_str::<HubConfigFile>("[limits]\ngroup_size = 50").is_err());
        let file: HubConfigFile =
            toml::from_str("[limits]\naccounts_per_ip_per_day = 30\n[apps.yo.limits]\nexpensive_per_ip_hour = 7")
                .unwrap();
        let mut limits = Limits::default();
        file.limits.apply(&mut limits);
        file.apps["yo"].limits.apply(&mut limits);
        assert_eq!((limits.accounts_per_ip_per_day, limits.expensive_per_ip_hour), (30, 7));
        let old = "accounts_per_ip_per_day = 30\nanonymous_per_ip_minute = 1\nsigned_per_device_minute = 2\n\
                   request_recipients_per_sender = 3\nblob_bytes_stored_per_user = 4\nmax_pending_per_device = 5\n\
                   group_size = 50\n";
        let new = "accounts_per_ip_per_day = 30\nrequests_per_ip_minute = 1\nrequests_per_device_minute = 2\n\
                   new_contacts_per_day = 3\nstorage_per_user = 4\nmax_pending_per_device = 5\ngroup_size = 50\n";
        let gone: String = GONE.iter().map(|name| format!("{name} = 9\n")).collect();
        for file in [old.to_owned(), new.to_owned(), format!("{old}{gone}")] {
            let section = read(&file).unwrap();
            let mut l = Limits::default();
            section.apply(&mut l);
            assert_eq!((l.accounts_per_ip_per_day, section.group_size), (30, Some(50)));
            assert_eq!((l.requests_per_ip_minute, l.requests_per_device_minute), (1, 2));
            assert_eq!((l.new_contacts_per_day, l.storage_per_user, l.max_pending_per_device), (3, 4, 5));
        }
        let mut kept = Limits::default();
        read("").unwrap().apply(&mut kept);
        assert_eq!((kept.requests_per_ip_minute, kept.new_contacts_per_day), (3000, 20), "none set: the defaults");
        assert!(read("anonymous_per_ip = 1").unwrap_err().to_string().contains("unknown field `anonymous_per_ip`"));
        assert!(read("requests_per_ip_minute = 1\nanonymous_per_ip_minute = 1").is_err(), "one limit, twice");
    }

    #[test]
    fn legacy_upload_quotas_can_only_tighten_the_daily_limits() {
        let file: HubConfigFile = toml::from_str(
            r#"
            [limits]
            storage_per_user = 104857600
            [apps.small.limits]
            blobs_per_user_day = 12
            blob_bytes_per_user_day = 4000000
            blob_bytes_stored_per_user = 3000000
            [apps.large.limits]
            blobs_per_user_day = 5000
            blob_bytes_per_user_day = 4294967296
        "#,
        )
        .unwrap();
        let mut defaults = Limits::default();
        file.limits.apply(&mut defaults);
        for (name, expected) in [("small", (12, 4_000_000, 3_000_000)), ("large", (2000, 2 * GIB, 100 * MIB))] {
            let mut limits = defaults.clone();
            file.apps[name].limits.apply(&mut limits);
            let quota = limits.blob_quota();
            assert_eq!((quota.per_day, quota.bytes_per_day, quota.stored), expected);
        }
        for wrong in ["blobs_per_user_day = -1", "blob_bytes_per_user_day = 'large'"] {
            assert!(toml::from_str::<LimitsSection>(wrong).is_err());
        }
    }

    #[test]
    fn apps_are_platform_and_build() {
        assert_eq!(app("ios/202611140619"), Some(("ios".into(), 202611140619)));
        for bad in ["", "ios", "ios/", "/1", "iOS/1", "ios/1a", "ios/-1", "a b/1", "ios/99999999999999999999"] {
            assert_eq!(app(bad), None, "{bad:?}");
        }
        assert_eq!(parse_min_app(" ios/5, android/7 ,").unwrap(), [("ios".into(), 5), ("android".into(), 7)]);
        assert!(parse_min_app("ios").is_err());
    }

    /// The old path goes off only with every build before the vault's first one turned away (issue #20).
    #[test]
    fn vault_enforce_needs_the_min_build_at_the_vaults_first() {
        let mut app = AppConfig::for_tests("yo");
        app.vault = true;
        app.vault_min_app = vec![("ios".into(), 100), ("android".into(), 7)];
        assert!(app.check_vault().is_ok(), "the dry run: any min_build");
        app.vault_enforce = true;
        app.min_app = vec![("ios".into(), 100)];
        assert!(app.check_vault().unwrap_err().contains("android"));
        app.min_app = vec![("ios".into(), 101), ("android".into(), 7)];
        assert!(app.check_vault().is_ok());
    }

    #[test]
    fn a_header_may_name_the_version() {
        assert_eq!(app_header("ios/202611241344"), Some((None, "ios/202611241344", None)));
        assert_eq!(app_header("ios/202611241344 1.0.0-RC36"), Some((None, "ios/202611241344", Some("1.0.0-RC36"))));
        assert_eq!(app_header("android/7 1.0.0"), Some((None, "android/7", Some("1.0.0"))));
        // The CLI (`cli/BUILD VERSION`): its own platform, for `min_build` ("cli/12") and the counts.
        assert_eq!(app_header("cli/12 1.0.4"), Some((None, "cli/12", Some("1.0.4"))));
        assert_eq!(app("cli/12"), Some(("cli".into(), 12)));
        assert_eq!(parse_min_app("cli/12").unwrap(), [("cli".into(), 12)]);
        // The watches: their own platforms, each with its own `min_build`.
        assert_eq!(
            app_header("yo/watchos/202612071200 1.0.0"),
            Some((Some("yo"), "watchos/202612071200", Some("1.0.0")))
        );
        assert_eq!(app_header("yo/wearos/202612071200"), Some((Some("yo"), "wearos/202612071200", None)));
        assert_eq!(parse_min_app("watchos/5, wearos/7").unwrap(), [("watchos".into(), 5), ("wearos".into(), 7)]);
        // A version that is not one is left out; the app still counts.
        for odd in ["ios/7 ", "ios/7 a b", "ios/7 <b>", &format!("ios/7 {}", "1".repeat(33))] {
            assert_eq!(app_header(odd), Some((None, "ios/7", None)), "{odd:?}");
        }
        assert_eq!(app_header("ios/7a 1.0.0"), None);
        assert_eq!(app_header(" 1.0.0"), None);
    }

    #[test]
    fn a_header_may_name_the_app() {
        assert_eq!(app_header("todo/ios/12"), Some((Some("todo"), "ios/12", None)));
        assert_eq!(app_header("yo/android/7 1.0.0"), Some((Some("yo"), "android/7", Some("1.0.0"))));
        for src in ["play", "fdroid", "github"] {
            let ver = format!("1.0.3+{src}");
            assert_eq!(
                app_header(&format!("yo/android/202612061200 {ver}")),
                Some((Some("yo"), "android/202612061200", Some(ver.as_str())))
            );
        }
        for bad in ["Todo/ios/12", "t/ios/12", "9x/ios/12", "todo/ios/1a", "todo//12", "a_b/ios/1"] {
            assert_eq!(app_header(bad), None, "{bad:?}");
        }
        assert!(valid_app_name("yo") && valid_app_name("to-do2") && !valid_app_name("y") && !valid_app_name("Yo"));
    }

    #[test]
    fn bot_accounts_are_labels_and_user_ids() {
        let bots =
            parse_bots(" YoGPT:000102030405060708090a0b0c0d0e0f, PING:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF ,").unwrap();
        assert_eq!(bots, [("YoGPT".into(), std::array::from_fn(|i| i as u8)), ("PING".into(), [255; 16])]);
        for bad in
            ["YoGPT", "YoGPT:0001", ":000102030405060708090a0b0c0d0e0f", "Yo GPT:000102030405060708090a0b0c0d0e0f"]
        {
            assert!(parse_bots(bad).is_err(), "{bad:?}");
        }
        assert!(parse_bots("").unwrap().is_empty());
    }

    #[test]
    fn unifiedpush_defaults_to_false_and_parses() {
        let off: HubConfigFile = toml::from_str("[apps.yo.push]\nenabled = true\n").unwrap();
        assert!(!off.apps["yo"].push.unifiedpush);
        let on: HubConfigFile = toml::from_str("[apps.yo.push]\nenabled = true\nunifiedpush = true\n").unwrap();
        assert!(on.apps["yo"].push.unifiedpush);
    }

    /// Yo's clients name the app (`yo/PLATFORM/BUILD VERSION`, spec 4.1); the form of before apps still names `yo`
    /// until the minimum builds exclude it (spec 4.4, Kept). A development build's minute after a 0 is digits too.
    #[test]
    fn yos_headers_with_and_without_the_app() {
        for (header, app, build, version) in [
            ("yo/ios/202612071200 1.0.4", Some("yo"), "ios/202612071200", Some("1.0.4")),
            ("yo/android/202612071200 1.0.4+play", Some("yo"), "android/202612071200", Some("1.0.4+play")),
            ("yo/android/0202612071200", Some("yo"), "android/0202612071200", None),
            ("yo/cli/202612071200 1.0.4", Some("yo"), "cli/202612071200", Some("1.0.4")),
            ("android/202612071200 1.0.3+fdroid", None, "android/202612071200", Some("1.0.3+fdroid")),
            ("ios/202611241344", None, "ios/202611241344", None),
        ] {
            assert_eq!(app_header(header), Some((app, build, version)), "{header:?}");
        }
        assert_eq!(super::app("android/0202612071200"), Some(("android".into(), 202612071200)));
        assert_eq!(app_header("yo/android/dev202612071200"), None, "a build is digits");
    }
}
