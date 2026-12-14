//! oy: reads its configuration (oy.toml, see oy.example.toml: the server and one [apps.NAME] per app it serves) and
//! the environment, and serves. Without [apps.*] it serves the one app `yo` from the variables below, as before
//! apps. `oy reload` (and SIGHUP) reads [apps.*] again.
//!
//!   YO_LISTEN             address, default 127.0.0.1:8080 (behind a Cloudflare Tunnel); a socket from systemd
//!                         (LISTEN_FDS, `oy.socket`) goes first. Relay default 127.0.0.1:8090, comma-separated
//!                         for several
//!   YO_DB                 SQLite file, default yo-hub.sqlite
//!   YO_TRUST_CLOUDFLARE   1: take the client address from CF-Connecting-IP
//!   YO_ROBOT_RANGES       ADDRESS/BITS, comma-separated: test robots, whose support messages, reports and
//!                         diagnostics are answered 204 and dropped; default Firebase Test Lab's (config::ROBOT_RANGES)
//!   YO_APPLE_APP_IDS      TEAMID.bundle.id, comma-separated: apps that may make passkeys for this hub's domain
//!   YO_ATTEST             1: measure device attestation; off by default
//!   YO_APPLE_ATTEST_DEVELOPMENT  1: App Attest from development builds (Xcode, re-signed dev builds) counts as
//!                         attested; a dev hub only, off by default (production builds only)
//!   YO_NAME_ATTEST        on: new names YO_NAME_MIN_ATTESTED+ (default 4) with attestation in Register,
//!                         YO_NAME_MIN_UNATTESTED+ (default 8) without; off (default): YO_NAME_MIN
//!   YO_PLAY_INTEGRITY_DECRYPT_KEY, YO_PLAY_INTEGRITY_VERIFY_KEY, YO_PLAY_PACKAGE (see README)
//!   YO_APNS_KEY_FILE, YO_APNS_KEY_ID, YO_APNS_TEAM_ID, YO_APNS_TOPIC
//!   YO_FCM_SERVICE_ACCOUNT_FILE, YO_ASSET_LINKS_FILE
//!   YO_RESERVED_FILE      deprecated: accepted but ignored; names live in the database.
//!   YO_BLOB_DIR           photos and videos (spec 4.3), one file each; default `blobs` beside YO_DB. Not for the
//!                         database's backup: blobs are fleeting.
//!   YO_BLOB_BUDGET_MB     all blobs together at most, default 16384 (16 GiB); uploads beyond are refused (507)
//!   YO_BLOB_MIN_FREE_MB   uploads are refused while the disk has less free, default 4096 (4 GiB)
//!   YO_HUB_KEY_FILE       the hub's Curve25519 private key (32 bytes, `oy hub-key new`), which signs answers handing
//!                         out keys to direct clients (spec 4.1, XEdDSA); its public half is pinned in the apps.
//!                         Required (default hub.key) until YO_DIRECT_GONE=1; after it, without the file, none
//!   YO_SERVER_CERT_FILE   required: the server key and its certificate by the trust root (spec 4.1), which sign the
//!                         devices' sender certificates; the trust root's public key is pinned in the apps
//!   YO_OHTTP_KEY_FILE     optional: 32 bytes of key material for the OHTTP key (spec 4.1), key id
//!                         YO_OHTTP_KEY_ID (default 1); YO_OHTTP_SPARE_FILE and YO_OHTTP_SPARE_KEY_ID (default 2)
//!                         the spare. Its key config is pinned in the apps. X25519: accepted until the cutoff.
//!   YO_OHTTP_PQ_KEY_FILE  optional: 32 bytes of key material for the ML-KEM-1024 OHTTP key (`oy service-keys hub`),
//!                         key id YO_OHTTP_PQ_KEY_ID (default 3); YO_OHTTP_PQ_SPARE_FILE and YO_OHTTP_PQ_SPARE_KEY_ID
//!                         (default 4) the spare's. Beside the X25519 key on /v1/ohttp, the key id selecting. With
//!                         neither kind of key, /v1/ohttp is off.
//!   YO_DIRECT_GONE        1: after the OHTTP cutoff the direct OyIP routes answer 426 (apps before it update)
//!   YO_MINUTE_MS          tests only: the hub's minute (its counters' flushes, into the mesh too) this short
//!   YO_MESH_STATS         tests only: 0 writes nothing into the mesh's statistics (a node of an older release)
//!   YO_ADMIN_SOCKET       a Unix socket (0660) serving the admin routes, no token: the node is the admin (its user,
//!                         root, and YO_ADMIN_SOCKET_GID, the admin page's group on its node); `oy admin` uses it
//!   YO_ADMIN_TOKEN        going (YoAgain/yo#20): the admin routes' token over TCP (Yo-Admin-Token), still accepted
//!                         during the change to the socket, then removed from the environment
//!   YO_LIVE_SOCKET        a Unix socket (0660) serving only the live stream (each Yo's kind and this node's name),
//!                         for oy-node-stats to relay to the admin page
//!   YO_ZK_PARAMS_FILE     required: the zkgroup ServerSecretParams of its groups (spec 3.4); their public half is
//!                         pinned in the apps
//!
//! Sender-certificate keys (Signal's: a trust root kept offline, a server certificate on the hub):
//!   oy trust-root new ROOT_FILE                     a new trust root (its private key, 32 bytes, 0600); prints
//!                                                       its public key, base64url, for the apps
//!   oy trust-root server ROOT_FILE KEY_ID OUT_FILE  a new server key with its certificate by that root: the hub's
//!                                                       YO_SERVER_CERT_FILE (0600)
//!
//! The hub key (signed answers, spec 4.1):
//!   oy hub-key new FILE                             a new hub key (its private key, 32 bytes, 0600): the hub's
//!                                                       YO_HUB_KEY_FILE; prints its public key, base64url, for the apps
//!   oy hub-key public FILE                          prints it again
//!
//! Group keys (Signal's zkgroup server params, spec 3.4):
//!   oy zk new FILE                                  new ServerSecretParams (0600), the hub's YO_ZK_PARAMS_FILE;
//!                                                       prints the public params, base64url, for the apps
//!   oy zk public FILE                               prints them again
//!
//! Apps (spec 4.4):
//!   oy reload [--config DIR]                        the running server reads [apps.*] of its oy.toml again; a
//!                                                       configuration that does not check is refused
//!
//! Admin (the node is the admin, YoAgain/yo#20):
//!   oy admin [--socket PATH] METHOD /v1/admin/... [-]
//!                                                   one admin request through the hub's admin socket (default
//!                                                       /run/oy/admin.sock), the body from stdin with `-`
//!
//! OHTTP keys (spec 4.1):
//!   oy ohttp new FILE KEY_ID                        new key material (32 bytes, 0600), YO_OHTTP_KEY_FILE or
//!                                                       YO_OHTTP_SPARE_FILE; prints its key config, base64url, to pin
//!   oy ohttp public FILE KEY_ID [--mlkem1024]       prints it again; --mlkem1024 for an ML-KEM-1024 key's material
//!
//! The service seed (spec 4.1, hub keys), on the operator's machine, never on a hub:
//!   oy service-keys new SEED_FILE [--spare]         a new seed (32 bytes, 0600, for the password manager; delete the
//!                                                       file); prints the public keys apps pin
//!   oy service-keys public SEED_FILE [OPTIONS]      prints them again (--spare: the spare seed's, OHTTP key id 4)
//!   oy service-keys hub SEED_FILE OUT_DIR [--keep DIR] [OPTIONS]
//!                                                   the keys a hub needs, into a new OUT_DIR: ohttp-pq.key, and
//!                                                       server.cert and zk.params derived unless DIR has today's
//!                                                       (then kept, with its ohttp.key and hub.key: no rotation)
//!     OPTIONS: --app NAME --ohttp-id N --ohttp-version N --root-version N --server-key-id N --zk-version N
//!   oy service-keys stats-read SEED_FILE OUT_FILE [--stats-read-version N] [--before]
//!                                                   oy-node-stats' read key (hex) into a new OUT_FILE (0600)
//!
//! Backups (OPERATING.md, Backups):
//!   oy backup snapshot DIR                          a consistent copy of the running node's data (MURMUR_CONFIG or
//!                                                       YO_CONFIG) into a new DIR: never a data dir
//!   oy backup export SNAPSHOT_DIR OUT_DIR           a snapshot as a schema-12 store, OUT_DIR/yo-hub.sqlite and blobs/,
//!                                                       for `oy migrate --from OUT_DIR/yo-hub.sqlite` into a new node

use oy_hub::config::{
    parse_min_app, parse_ranges, read_hub_key, ApnsConfig, AppConfig, BlobConfig, Config, FcmConfig, Limits, PushText,
    ROBOT_RANGES,
};
use oy_hub::{push, Hub};
use oyip::b64;
use std::sync::Arc;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn file(name: &str) -> Result<Option<String>, String> {
    var(name).map(|path| std::fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))).transpose()
}

/// A variable's value as `T`, if `valid`; `default` when unset.
fn parsed<T: std::str::FromStr>(name: &str, default: T, valid: fn(&T) -> bool, what: &str) -> Result<T, String> {
    var(name).map_or(Ok(default), |text| text.parse().ok().filter(valid).ok_or(format!("{name}: {what}")))
}

fn megabytes(name: &str, default: u64) -> Result<u64, String> {
    let bytes = |mb: String| mb.parse::<u64>().ok()?.checked_mul(1024 * 1024);
    var(name).map_or(Ok(default), |mb| bytes(mb).ok_or(format!("{name}: a number of MiB")))
}

/// The configuration file: `--config` or `$YO_CONFIG` (a file, or a directory with oy.toml, else hub.toml in it), or
/// oy.toml, else hub.toml, in the working directory.
fn hub_config_path(arg: Option<&str>) -> Option<std::path::PathBuf> {
    let in_dir = |dir: &std::path::Path| {
        let oy = dir.join("oy.toml");
        if oy.is_file() {
            oy
        } else {
            dir.join("hub.toml")
        }
    };
    arg.map(str::to_owned)
        .or_else(|| var("YO_CONFIG"))
        .map(std::path::PathBuf::from)
        .map(|p| if p.is_dir() { in_dir(&p) } else { p })
        .or_else(|| Some(in_dir(std::path::Path::new("."))).filter(|p| p.is_file()))
}

fn node_config_path(hub: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
    hub.map(|p| p.with_file_name("murmur.toml")).or_else(|| var("MURMUR_CONFIG").map(Into::into))
}

fn config(config_arg: Option<&str>) -> Result<(Config, String, Option<std::path::PathBuf>), String> {
    let path = hub_config_path(config_arg);
    let file_config = path.as_ref().map(|path| read_file_config(path)).transpose()?;
    let base = path.as_deref().and_then(|p| p.parent()).unwrap_or(std::path::Path::new(".")).to_path_buf();
    // A join authorization (`oy authorize`): its text in YO_MURMUR_JOIN (oy-deploy's join.env), or a file.
    let join = match (var("YO_MURMUR_JOIN"), var("YO_MURMUR_JOIN_FILE")) {
        (Some(_), Some(_)) => return Err("YO_MURMUR_JOIN and YO_MURMUR_JOIN_FILE: set one".into()),
        (Some(text), None) => Some(text),
        (None, Some(file)) => Some(std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?),
        (None, None) => None,
    };
    if var("YO_MURMUR_INVITE_FILE").is_some() {
        eprintln!("oy: YO_MURMUR_INVITE_FILE is ignored: invites are gone (oy node-key new, oy authorize)");
    }
    let node_config = node_config_path(path.as_deref()).map(|config| oy_hub::config::MurmurConfig {
        config,
        join,
        new_mesh: var("YO_MURMUR_NEW_MESH").as_deref() == Some("1"),
        number: file_config.as_ref().and_then(|c| c.node_number),
    });
    let credential = |env: &str, name: &str| var(env).map(std::path::PathBuf::from).unwrap_or_else(|| base.join(name));
    let push_enabled = file_config.as_ref().is_none_or(|c| c.push.enabled || !c.apps.is_empty());
    let db_path = var("YO_DB").unwrap_or_else(|| "yo-hub.sqlite".into());
    let blobs = BlobConfig {
        dir: var("YO_BLOB_DIR").map(Into::into).unwrap_or_else(|| {
            let db = std::path::Path::new(&db_path);
            db.parent().unwrap_or(std::path::Path::new(".")).join("blobs")
        }),
        budget_bytes: megabytes("YO_BLOB_BUDGET_MB", BlobConfig::DEFAULT_BUDGET_BYTES)?,
        min_free_bytes: megabytes("YO_BLOB_MIN_FREE_MB", BlobConfig::DEFAULT_MIN_FREE_BYTES)?,
    };
    if var("YO_RESERVED_FILE").is_some() {
        eprintln!("oy: YO_RESERVED_FILE is deprecated and ignored; manage reserved names through admin");
    }
    let apps = load_apps(file_config.as_ref(), &base)?;
    let services = service_config(file_config.as_ref(), &base)?;
    let config = Config {
        mail_enabled: file_config.as_ref().is_none_or(|c| c.mail.enabled),
        diag_enabled: file_config.as_ref().is_none_or(|c| c.diag.enabled),
        support_enabled: file_config.as_ref().is_none_or(|c| c.support.enabled),
        push_enabled,
        killswitch_enabled: file_config.as_ref().is_some_and(|c| c.killswitch.enabled),
        admin_token: var("YO_ADMIN_TOKEN"),
        db_path,
        murmur: node_config,
        reserved: Vec::new(), // the names live in the database, added through the admin page
        trust_cloudflare: var("YO_TRUST_CLOUDFLARE").as_deref() == Some("1"),
        robot_ranges: parse_ranges(&var("YO_ROBOT_RANGES").unwrap_or_else(|| ROBOT_RANGES.to_owned()))?,
        asset_links: file("YO_ASSET_LINKS_FILE")?
            .map(|file| serde_json::from_str(&file).map_err(|error| format!("YO_ASSET_LINKS_FILE: {error}")))
            .transpose()?,
        limits: server_limits(file_config.as_ref()),
        blobs,
        apps,
        hub_key: hub_key(&credential("YO_HUB_KEY_FILE", "hub.key"), var("YO_HUB_KEY_FILE").is_some())?,
        ohttp_keys: ohttp_keys([
            ("YO_OHTTP_KEY_FILE", "YO_OHTTP_KEY_ID", 1),
            ("YO_OHTTP_SPARE_FILE", "YO_OHTTP_SPARE_KEY_ID", 2),
        ])?,
        ohttp_pq_keys: ohttp_keys([
            ("YO_OHTTP_PQ_KEY_FILE", "YO_OHTTP_PQ_KEY_ID", 3),
            ("YO_OHTTP_PQ_SPARE_FILE", "YO_OHTTP_PQ_SPARE_KEY_ID", 4),
        ])?,
        admin_socket: var("YO_ADMIN_SOCKET").map(Into::into),
        live_socket: var("YO_LIVE_SOCKET").map(Into::into),
        direct_gone: var("YO_DIRECT_GONE").is_some_and(|v| v.trim() == "1"),
        bots: var("YO_BOT_ACCOUNTS").map(|text| oy_hub::config::parse_bots(&text)).transpose()?.unwrap_or_default(),
        services,
        relay: relay_config(file_config.as_ref()),
    };
    config.relay.check()?;
    let listen =
        file_config.and_then(|c| c.listen).or_else(|| var("YO_LISTEN")).unwrap_or_else(|| "127.0.0.1:8080".into());
    let mut config = config;
    config.services.hub_url = Some(format!("http://{}", listen.replace("0.0.0.0", "127.0.0.1")));
    Ok((config, listen, path))
}

/// `[relay]` of the file (spec 4.1 Relay), each key overridden by its variable: `YO_RELAY_DOMAIN` (the mesh's, the
/// same on every node: oy-deploy's oy.env), `YO_RELAY_HOST`, `YO_RELAY_COLO`. An empty variable unsets its key.
fn relay_config(file: Option<&oy_hub::config::HubConfigFile>) -> oy_hub::config::RelaySection {
    let mut relay = file.map(|f| f.relay.clone()).unwrap_or_default();
    for (name, key) in
        [("YO_RELAY_DOMAIN", &mut relay.domain), ("YO_RELAY_HOST", &mut relay.host), ("YO_RELAY_COLO", &mut relay.colo)]
    {
        if let Ok(value) = std::env::var(name) {
            *key = Some(value.trim().to_owned()).filter(|v| !v.is_empty());
        }
    }
    relay
}

/// The services this node may run (spec 4.5): `[services.NAME]` of the file and those of `services.toml` in the pins
/// directory; the checkout and the state directory relative to the file (`YO_SERVICE_STATE` for the state too).
fn service_config(
    file: Option<&oy_hub::config::HubConfigFile>,
    base: &std::path::Path,
) -> Result<oy_hub::services::ServicesConfig, String> {
    let mut services = oy_hub::services::ServicesConfig {
        pins: file.map(|f| f.services.clone()).unwrap_or_default(),
        checkout: file.and_then(|f| f.service_checkout.as_ref()).map(|p| base.join(p)),
        state: file
            .and_then(|f| f.service_state.as_ref())
            .map(|p| base.join(p))
            .or_else(|| var("YO_SERVICE_STATE").map(Into::into)),
        hub_url: None,
        config_pins: file.map(|f| f.services.clone()).unwrap_or_default(),
        // A config named without a directory (`--config oy.toml`) is in the working directory.
        // The pin files: `service_pins` (oy-deploy's, a directory the runner reads too), else beside this file.
        pin_dir: Some(match file.and_then(|f| f.service_pins.as_ref()) {
            Some(dir) => base.join(dir),
            None if base.as_os_str().is_empty() => ".".into(),
            None => base.to_path_buf(),
        }),
        sandbox: file.and_then(|f| f.service_sandbox).unwrap_or_default(),
        runtime: file.and_then(|f| f.service_runtime.as_ref()).map(|p| base.join(p)),
        units: file.and_then(|f| f.service_units.as_ref()).map(|p| base.join(p)),
        api_host: file.and_then(|f| f.service_api_host.clone()).filter(|h| !h.is_empty()),
        api_home: file.and_then(|f| f.service_api_home.clone()).filter(|h| h.starts_with("https://")),
        shared: None,
    };
    let pin_dir = services.pin_dir.clone().unwrap_or_default();
    services.read_pin_files(&pin_dir)?;
    // Absolute: an instance runs in its own directory.
    for dir in [&mut services.checkout, &mut services.state, &mut services.pin_dir, &mut services.runtime]
        .into_iter()
        .flatten()
    {
        // Absolute and without `..` (as unit files take paths), links not resolved (a release's link stays one).
        let absolute = std::path::absolute(&*dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut clean = std::path::PathBuf::new();
        for part in absolute.components() {
            match part {
                std::path::Component::ParentDir => {
                    clean.pop();
                }
                std::path::Component::CurDir => {}
                other => clean.push(other),
            }
        }
        *dir = clean;
    }
    Ok(services)
}

/// `oy check-config`: the node's configuration read as a start reads it (`config`, `Hub::open`'s app checks): hub.toml
/// strict (an unknown key, or one in the wrong table, refuses), its apps with their key files and certificates (one
/// trust root, a key id each), the services' pins and their files, murmur.toml with Oy's tables and its node key.
/// Nothing started, nothing written. A file the environment names (a credential) is read from where it names it:
/// oy-deploy runs a new binary's check-config with the unit's environment (nodeconf.py) before it swaps the binary in
/// (8 Dec: an unknown key in hub.toml looped a node's restarts).
fn check_config(config_arg: Option<&str>) -> Result<String, String> {
    let path = hub_config_path(config_arg)
        .ok_or_else(|| "no configuration file: --config DIR|FILE or YO_CONFIG".to_owned())?;
    if !path.is_file() {
        return Err(format!("{}: no such file", path.display()));
    }
    let file = read_file_config(&path)?;
    let base = path.parent().unwrap_or(std::path::Path::new(".")).to_path_buf();
    let apps = load_apps(Some(&file), &base)?;
    // As `Hub::open` takes them: each app's certificate and zk params, one trust root, a key id each.
    oy_hub::apps::Apps::build(
        &apps,
        Arc::new(push::Https::default()),
        None,
        server_limits(Some(&file)).request_hour_ms,
    )?;
    let services = service_config(Some(&file), &base)?;
    let node = node_config_path(Some(&path)).ok_or_else(|| "no murmur.toml".to_owned())?;
    let id = oy_hub::ops::check_node_config(&node).map_err(|e| e.to_string())?;
    let names: Vec<&str> = services.pins.keys().map(String::as_str).collect();
    Ok(format!(
        "ok: {} (apps: {}; services: {}), {} (node {id})",
        path.display(),
        apps.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", "),
        if names.is_empty() { "none".to_owned() } else { names.join(", ") },
        node.display()
    ))
}

fn read_file_config(path: &std::path::Path) -> Result<oy_hub::config::HubConfigFile, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str::<oy_hub::config::HubConfigFile>(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

/// The apps of the configuration file again (`oy reload`, SIGHUP): only `[apps.*]` changes without a restart.
fn reload_apps(path: &std::path::Path) -> Result<Vec<AppConfig>, String> {
    let file = read_file_config(path)?;
    load_apps(Some(&file), path.parent().unwrap_or(std::path::Path::new(".")))
}

/// The server's own limits and every app's defaults: `YO_LIMITS=unlimited` (load tests) or the defaults, under the
/// file's `[limits]`.
fn server_limits(file_config: Option<&oy_hub::config::HubConfigFile>) -> Limits {
    let mut limits =
        if var("YO_LIMITS").as_deref() == Some("unlimited") { Limits::unlimited() } else { Limits::default() };
    if let Some(c) = file_config {
        if let Some(n) = c.limits.accounts_per_ip_per_day {
            limits.accounts_per_ip_per_day = n;
        }
        if let Some(n) = c.limits.new_contacts_per_day {
            limits.request_recipients_per_sender = n.into();
        }
        if let Some(n) = c.limits.storage_per_user {
            limits.blob_bytes_stored_per_user = n;
        }
        if let Some(n) = c.limits.max_pending_per_device {
            limits.max_pending_per_device = n;
        }
    }
    limits
}

/// The apps: each `[apps.NAME]` of the file; a file without any (or none at all) serves one app, `yo`, from its
/// `[push]` and `[attestation]` and the `YO_*` environment, as before apps.
fn load_apps(
    file_config: Option<&oy_hub::config::HubConfigFile>,
    base: &std::path::Path,
) -> Result<Vec<AppConfig>, String> {
    let defaults = server_limits(file_config);
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(base.join(path)).map_err(|e| format!("{}: {e}", path.display()))
    };
    let read_bytes =
        |path: &std::path::Path| std::fs::read(base.join(path)).map_err(|e| format!("{}: {e}", path.display()));
    let Some(sections) = file_config.map(|c| &c.apps).filter(|apps| !apps.is_empty()) else {
        return legacy_app(file_config, base, defaults).map(|app| vec![app]);
    };
    if file_config.is_some_and(|c| c.push.enabled || c.attestation.enabled) {
        return Err(
            "with [apps.NAME], push and attestation are each app's: [apps.NAME.push], [apps.NAME.attestation]".into()
        );
    }
    let mut apps = Vec::new();
    for (name, section) in sections {
        let what = |e: String| format!("[apps.{name}] {e}");
        let mut limits = defaults.clone();
        section.limits.apply(&mut limits);
        if let Some(days) = section.retention.envelope_days {
            limits.envelope_ttl_days = days;
        }
        if let Some(days) = section.retention.blob_days {
            limits.blob_ttl_days = days;
        }
        let push = &section.push;
        let apns = match (push.enabled, &push.apns_key_file) {
            (true, Some(file)) => {
                let setting =
                    |value: &Option<String>, key: &str| value.clone().ok_or(format!("[apps.{name}.push] {key}"));
                Some(ApnsConfig {
                    key_pem: read(file).map_err(what)?,
                    key_id: setting(&push.apns_key_id, "apns_key_id")?,
                    team_id: setting(&push.apns_team_id, "apns_team_id")?,
                    topic: setting(&push.apns_topic, "apns_topic")?,
                })
            }
            _ => None,
        };
        let fcm = match (push.enabled, &push.fcm_service_account_file) {
            (true, Some(file)) => Some(FcmConfig { service_account_json: read(file).map_err(what)? }),
            _ => None,
        };
        let plain = if name == oy_hub::config::DEFAULT_APP { PushText::yo() } else { PushText::plain() };
        let push_text = PushText {
            alert: push.alert.clone().unwrap_or(plain.alert),
            sound: push.sound.clone().unwrap_or(plain.sound),
            category: push.category.clone().unwrap_or(plain.category),
            data_key: push.data_key.clone().unwrap_or(plain.data_key),
        };
        let attestation = &section.attestation;
        let play_keys = match attestation.enabled {
            true => play_keys(
                attestation.play_decrypt_key_file.as_deref().map(read).transpose().map_err(what)?,
                attestation.play_verify_key_file.as_deref().map(read).transpose().map_err(what)?,
            )
            .map_err(what)?,
            false => None,
        };
        let min_app = section.min_build.join(",");
        let default_file = |file: &str| std::path::PathBuf::from(name).join(file);
        apps.push(AppConfig {
            name: name.clone(),
            disabled: section.disabled,
            limits,
            group_size: section.limits.group_size.unwrap_or(oyip::seal::control::MAX_GROUP),
            total_accounts: section.totals.accounts,
            total_blob_bytes: section.totals.blob_bytes,
            min_app: parse_min_app(&min_app).map_err(what)?,
            name_min: section.names.min.unwrap_or(oy_hub::config::NAME_MIN),
            name_attest: section.names.attest,
            name_min_attested: names_min(section.names.min_attested, oy_hub::config::NAME_MIN_ATTESTED, "min_attested")
                .map_err(what)?,
            name_min_unattested: names_min(
                section.names.min_unattested,
                oy_hub::config::NAME_MIN_UNATTESTED,
                "min_unattested",
            )
            .map_err(what)?,
            add_devices: section.link,
            vault: section.vault,
            vault_offer: section.vault_offer.unwrap_or(true),
            vault_min_app: parse_min_app(&section.vault_min_build.join(",")).map_err(what)?,
            vault_enforce: section.vault_enforce,
            vault_reset: section.vault_reset,
            attest: attestation.enabled,
            play_keys,
            play_package: attestation.play_package.clone().unwrap_or_default(),
            apple_app_ids: attestation.apple_app_ids.clone(),
            apple_development: attestation.apple_development,
            apns,
            fcm,
            unifiedpush: push.enabled && push.unifiedpush,
            push_text,
            server_certificate: read_bytes(
                &section.server_certificate.clone().unwrap_or_else(|| default_file("server.cert")),
            )
            .map_err(|e| what(format!("server certificate: {e}")))?,
            zk_params: read_bytes(&section.zk_params.clone().unwrap_or_else(|| default_file("zk.params")))
                .map_err(|e| what(format!("zk params: {e}")))?,
        });
    }
    for app in &apps {
        app.check_vault()?;
    }
    Ok(apps)
}

/// A name minimum of `[apps.NAME.names]`: 1 to 16 grapheme clusters, `default` when not set.
fn names_min(value: Option<usize>, default: usize, key: &str) -> Result<usize, String> {
    match value.unwrap_or(default) {
        n @ 1..=16 => Ok(n),
        n => Err(format!("names.{key} = {n}: 1 to 16")),
    }
}

/// The Play Integrity keys, base64: the decryption key (32 bytes) and the verification key (DER SPKI, P-256).
fn play_keys(decrypt: Option<String>, verify: Option<String>) -> Result<Option<oy_hub::config::PlayKeys>, String> {
    let (Some(decrypt), Some(verify)) = (decrypt, verify) else { return Ok(None) };
    use base64::{engine::general_purpose::STANDARD, Engine};
    let decrypt = STANDARD
        .decode(decrypt.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("invalid Play Integrity decryption key")?;
    let verify = STANDARD.decode(verify.trim()).map_err(|_| "invalid Play Integrity verification key")?;
    use aws_lc_rs::signature::{ParsedPublicKey, ECDSA_P256_SHA256_FIXED};
    if verify.first() != Some(&0x30) {
        return Err("Play Integrity verification key: expected DER SubjectPublicKeyInfo".into());
    }
    ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &verify).map_err(|_| "invalid Play Integrity verification key")?;
    Ok(Some(oy_hub::config::PlayKeys { decrypt, verify }))
}

/// The one app `yo` of a server from before apps: hub.toml's `[push]`, `[attestation]` and `[limits]` and the `YO_*`
/// environment, as they were read before.
fn legacy_app(
    file_config: Option<&oy_hub::config::HubConfigFile>,
    base: &std::path::Path,
    limits: Limits,
) -> Result<AppConfig, String> {
    let credential = |env: &str, name: &str| var(env).map(std::path::PathBuf::from).unwrap_or_else(|| base.join(name));
    let push = file_config.map(|c| c.push.clone()).unwrap_or_default();
    let push_enabled = file_config.is_none() || push.enabled;
    let read_setting = |path: &std::path::Path| {
        std::fs::read_to_string(base.join(path)).map_err(|e| format!("{}: {e}", path.display()))
    };
    let push_file = |path: Option<&std::path::Path>, env: &str| {
        if !push_enabled {
            return Ok(None);
        }
        match path {
            Some(path) => read_setting(path).map(Some),
            None => file(env),
        }
    };
    let setting = |value: Option<String>, env: &str| value.or_else(|| var(env)).ok_or_else(|| format!("missing {env}"));
    let apns = match push_file(push.apns_key_file.as_deref(), "YO_APNS_KEY_FILE")? {
        Some(key_pem) => Some(ApnsConfig {
            key_pem,
            key_id: setting(push.apns_key_id.clone(), "YO_APNS_KEY_ID")?,
            team_id: setting(push.apns_team_id.clone(), "YO_APNS_TEAM_ID")?,
            topic: setting(push.apns_topic.clone(), "YO_APNS_TOPIC")?,
        }),
        None => None,
    };
    let fcm = push_file(push.fcm_service_account_file.as_deref(), "YO_FCM_SERVICE_ACCOUNT_FILE")?
        .map(|service_account_json| FcmConfig { service_account_json });
    let attest = file_config.map_or_else(|| var("YO_ATTEST").as_deref() == Some("1"), |c| c.attestation.enabled);
    let attestation = file_config.map(|c| c.attestation.clone()).unwrap_or_default();
    let play_key = |path: Option<&std::path::Path>, env| {
        if !attest {
            return Ok(None);
        }
        match path {
            Some(path) => read_setting(path).map(|text| Some(text.trim().to_owned())),
            None => Ok(var(env)),
        }
    };
    let play_keys = play_keys(
        play_key(attestation.play_decrypt_key_file.as_deref(), "YO_PLAY_INTEGRITY_DECRYPT_KEY")?,
        play_key(attestation.play_verify_key_file.as_deref(), "YO_PLAY_INTEGRITY_VERIFY_KEY")?,
    )?;
    if attest && play_keys.is_none() {
        eprintln!("oy: Play Integrity keys not configured; Android attestation unjudged");
    }
    let text = PushText::yo();
    Ok(AppConfig {
        name: oy_hub::config::DEFAULT_APP.into(),
        disabled: false,
        limits,
        group_size: oyip::seal::control::MAX_GROUP,
        total_accounts: None,
        total_blob_bytes: None,
        min_app: var("YO_MIN_APP").map(|text| parse_min_app(&text)).transpose()?.unwrap_or_default(),
        name_min: parsed("YO_NAME_MIN", oy_hub::config::NAME_MIN, |n| (1..=16).contains(n), "1 to 16")?,
        name_attest: var("YO_NAME_ATTEST").as_deref() == Some("on"),
        name_min_attested: parsed(
            "YO_NAME_MIN_ATTESTED",
            oy_hub::config::NAME_MIN_ATTESTED,
            |n| (1..=16).contains(n),
            "1 to 16",
        )?,
        name_min_unattested: parsed(
            "YO_NAME_MIN_UNATTESTED",
            oy_hub::config::NAME_MIN_UNATTESTED,
            |n| (1..=16).contains(n),
            "1 to 16",
        )?,
        add_devices: var("YO_ADD_DEVICES").as_deref() == Some("1"),
        // The vault (spec 2.6) for the one app of a hub configured from the environment: `YO_VAULT=1` (a dev hub before
        // its [apps.NAME] section); off without it.
        vault: var("YO_VAULT").as_deref() == Some("1"),
        vault_offer: true,
        vault_min_app: Vec::new(),
        vault_enforce: var("YO_VAULT").as_deref() == Some("1"),
        vault_reset: var("YO_VAULT_RESET").as_deref() == Some("1"),
        attest,
        play_keys,
        play_package: attestation
            .play_package
            .or_else(|| var("YO_PLAY_PACKAGE"))
            .unwrap_or_else(|| "app.justyo.android".into()),
        apple_app_ids: var("YO_APPLE_APP_IDS")
            .map(|ids| ids.split(',').map(|id| id.trim().to_string()).filter(|id| !id.is_empty()).collect())
            .unwrap_or_default(),
        apple_development: attestation.apple_development || var("YO_APPLE_ATTEST_DEVELOPMENT").as_deref() == Some("1"),
        apns,
        fcm,
        unifiedpush: push_enabled && push.unifiedpush,
        push_text: text,
        server_certificate: std::fs::read(credential("YO_SERVER_CERT_FILE", "server.cert"))
            .map_err(|e| format!("server certificate: {e}"))?,
        zk_params: std::fs::read(credential("YO_ZK_PARAMS_FILE", "zk.params"))
            .map_err(|e| format!("zk params: {e}"))?,
    })
}

/// The hub key (`YO_HUB_KEY_FILE`, else `hub.key` beside the configuration): required until `YO_DIRECT_GONE=1`; after
/// it, a hub without the file runs without one (spec 4.1, migration: signed answers go with the direct routes).
fn hub_key(path: &std::path::Path, named: bool) -> Result<Option<[u8; 32]>, String> {
    let direct_gone = var("YO_DIRECT_GONE").is_some_and(|v| v.trim() == "1");
    if direct_gone && !named && !path.exists() {
        return Ok(None);
    }
    read_hub_key(path.to_str().ok_or("invalid key path")?).map(Some).map_err(|error| match direct_gone {
        true => error,
        false => format!("{error} (the hub key is required until YO_DIRECT_GONE=1)"),
    })
}

/// OHTTP keys from `(file variable, key id variable, default key id)`, the one in use first, then the spare.
fn ohttp_keys(names: [(&str, &str, u8); 2]) -> Result<Vec<(u8, [u8; 32])>, String> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
    let mut keys = Vec::new();
    for (file, id, default) in names {
        let Some(path) = var(file) else { continue };
        let id = match var(id) {
            Some(text) => text.trim().parse().map_err(|_| format!("{id}: 0 to 255"))?,
            None => default,
        };
        keys.push((id, read_hub_key(&path)?));
    }
    if keys.len() == 2 && keys[0].0 == keys[1].0 {
        return Err(format!("{} and {} must differ", names[0].1, names[1].1));
    }
    Ok(keys)
}

/// Writes a new file readable by its owner alone, never over one that is there; prints the public half, base64url.
fn write_new(path: &str, bytes: &[u8], public: Option<&[u8]>) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| format!("{path}: {e}"))?;
    if let Some(public) = public {
        println!("{}", b64(public));
    }
    Ok(())
}

/// `oy trust-root …`, `oy hub-key …`, `oy zk …` (see above).
fn tool(args: &[String]) -> Result<(), String> {
    let read = |file: &str| std::fs::read(file).map_err(|e| format!("{file}: {e}"));
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["trust-root", "new", root] => {
            let (private, public) = oy_hub::certificate::new_root();
            write_new(root, &private, Some(&public))
        }
        ["trust-root", "server", root, key_id, out] => {
            let key_id = key_id.parse::<u32>().map_err(|_| "KEY_ID: a number".to_string())?;
            write_new(out, &oy_hub::certificate::server_file(&read(root)?, key_id)?, None)
        }
        ["hub-key", "new", file] => {
            let (private, public) = oy_hub::config::new_hub_key();
            write_new(file, &private, Some(&public))
        }
        ["hub-key", "public", file] => {
            println!("{}", b64(&oy_hub::config::hub_public_key(&read_hub_key(file)?)));
            Ok(())
        }
        ["zk", "new", file] => {
            let (secret, public) = oy_hub::groups::new_params();
            write_new(file, &secret, Some(&public))
        }
        ["zk", "public", file] => {
            println!("{}", b64(oy_hub::groups::Zk::from_bytes(&read(file)?)?.public()));
            Ok(())
        }
        ["ohttp", "new", file, id] => {
            let id = id.parse().map_err(|_| "KEY_ID: 0 to 255")?;
            let mut ikm = [0u8; 32];
            getrandom::fill(&mut ikm).map_err(|e| e.to_string())?;
            let public = oy_hub::ohttp::key_config(id, &ikm)?;
            write_new(file, &ikm, Some(&public))
        }
        ["ohttp", "public", file, id] => {
            let id = id.parse().map_err(|_| "KEY_ID: 0 to 255")?;
            println!("{}", b64(&oy_hub::ohttp::key_config(id, &read_hub_key(file)?)?));
            Ok(())
        }
        ["ohttp", "public", file, id, "--mlkem1024"] => {
            let id = id.parse().map_err(|_| "KEY_ID: 0 to 255")?;
            println!("{}", b64(&oy_hub::ohttp::pq_key_config(id, &read_hub_key(file)?)));
            Ok(())
        }
        ["test-keys", dir] => {
            let dir = std::path::Path::new(dir);
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            for (name, data) in [
                ("hub.key", oy_hub::config::TEST_HUB_KEY.as_slice()),
                ("server.cert", &oy_hub::certificate::test_file()),
                ("zk.params", &oy_hub::groups::test_params()),
                ("ohttp.key", oy_hub::config::TEST_OHTTP_KEY.as_slice()),
            ] {
                let p = dir.join(name);
                if !p.exists() {
                    write_new(p.to_str().ok_or("non-utf8 path")?, data, None)?;
                }
            }
            Ok(())
        }
        ["ohttp", ..] => Err("usage: oy ohttp new FILE KEY_ID | oy ohttp public FILE KEY_ID [--mlkem1024]".into()),
        ["trust-root", ..] => {
            Err("usage: oy trust-root new ROOT_FILE | oy trust-root server ROOT_FILE KEY_ID OUT_FILE".into())
        }
        ["hub-key", ..] => Err("usage: oy hub-key new FILE | oy hub-key public FILE".into()),
        _ => Err("usage: oy zk new FILE | oy zk public FILE".into()),
    }
}

/// The admin routes' socket (`YO_ADMIN_SOCKET`): a stale one from before replaced, mode 0660 (the directory's
/// permissions and group decide who reaches it).
fn admin_socket(path: &std::path::Path) -> Result<tokio::net::UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let shown = path.display();
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        std::fs::remove_file(path).map_err(|e| format!("{shown}: {e}"))?;
    }
    let listener = tokio::net::UnixListener::bind(path).map_err(|e| format!("{shown}: {e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).map_err(|e| format!("{shown}: {e}"))?;
    Ok(listener)
}

/// The admin socket handed to a group (`YO_ADMIN_SOCKET_GID`, the number of one this user is in: the admin page's, on
/// the node that runs it, as the system resolved it for oy-deploy), so the page reaches the admin routes without a
/// token. Unset: the hub's own group.
fn admin_socket_group(path: &std::path::Path) -> Result<(), String> {
    let Some(gid) = var("YO_ADMIN_SOCKET_GID").filter(|gid| !gid.is_empty()) else { return Ok(()) };
    let gid = gid.parse::<u32>().map_err(|_| format!("YO_ADMIN_SOCKET_GID: a group's number, not {gid:?}"))?;
    std::os::unix::fs::chown(path, None, Some(gid)).map_err(|e| format!("{}: group {gid}: {e}", path.display()))
}

/// `oy admin [--socket PATH] METHOD PATH [-]`: one admin request to this node's hub through its admin socket (default
/// /run/oy/admin.sock, oy-deploy's for the service `oy`), the body from stdin with `-`; prints the answer's body. For
/// the operator's scripts on the node (as the hub's user or root, e.g. over SSH): the node is the admin, no token.
fn admin_request(args: &[&str]) -> Result<(), String> {
    use std::io::Read;
    const USAGE: &str = "usage: oy admin [--socket PATH] GET|POST|PUT|DELETE /v1/admin/... [-]";
    let (socket, rest) = match args {
        ["--socket", path, rest @ ..] => (path.to_string(), rest),
        rest => (var("YO_ADMIN_SOCKET").unwrap_or_else(|| "/run/oy/admin.sock".into()), rest),
    };
    let (method, path, body) = match rest {
        [method, path] => (*method, *path, Vec::new()),
        [method, path, "-"] => {
            let mut body = Vec::new();
            std::io::stdin().read_to_end(&mut body).map_err(|e| format!("stdin: {e}"))?;
            (*method, *path, body)
        }
        _ => return Err(USAGE.into()),
    };
    // The body as it comes (`GET /v1/admin/live` streams until stopped).
    let status = oy_hub::ops::admin_request_to(socket.as_ref(), method, path, &body, &mut std::io::stdout().lock())
        .map_err(|e| if e.starts_with("usage") { USAGE.into() } else { e })?;
    match status {
        200..=299 => Ok(()),
        _ => Err(format!("{method} {path}: {status}")),
    }
}

fn or_exit<T>(result: Result<T, String>) -> T {
    result.unwrap_or_else(|error| {
        eprintln!("oy: {error}");
        std::process::exit(2)
    })
}

/// The listening socket systemd hands over (socket activation, `oy.socket`): fd 3 when LISTEN_FDS is 1 and
/// LISTEN_PID names this process or its parent (Litestream runs the live hub with `-exec` and passes the fd on).
/// None without one: the hub binds YO_LISTEN itself.
fn from_systemd() -> Result<Option<tokio::net::TcpListener>, String> {
    use std::os::fd::FromRawFd;
    let pid = std::env::var("LISTEN_PID").ok().and_then(|pid| pid.parse::<u32>().ok());
    let fds = std::env::var("LISTEN_FDS").ok().and_then(|fds| fds.parse::<u32>().ok());
    let ours = pid.is_some_and(|pid| pid == std::process::id() || pid == std::os::unix::process::parent_id());
    if !ours || fds.is_none_or(|fds| fds == 0) {
        return Ok(None);
    }
    if fds != Some(1) {
        return Err(format!("systemd passed {} sockets, the hub takes one", fds.unwrap_or(0)));
    }
    // SAFETY: under the socket activation protocol fd 3 is a listening socket systemd opened for this process, owned
    // by nobody else here; it is taken once, at start.
    let listener = unsafe { std::net::TcpListener::from_raw_fd(3) };
    listener.set_nonblocking(true).map_err(|error| format!("socket from systemd: {error}"))?;
    tokio::net::TcpListener::from_std(listener).map(Some).map_err(|error| format!("socket from systemd: {error}"))
}

/// After a handoff on stop, how long the node stays up before the process ends (see `main`'s stop): a write another
/// node sent here on the old leader's word, before it heard the new one, is forwarded and answered meanwhile. Murmur's
/// heartbeat comes every 650 ms; the new leader's first comes at once.
const HANDED_OFF_SETTLE: std::time::Duration = std::time::Duration::from_secs(1);

async fn shutdown_signal() {
    let mut term = or_exit(
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|error| error.to_string()),
    );
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    eprintln!("oy: stopping");
}

/// What `oy --version` prints: the version, and the git revisions of this repository and of the Murmur it was built with
/// (build.rs; "-dirty" for a tree with changes).
fn version() -> String {
    // The Murmur wire version last: builds that name the same one run together (oy-deploy update, node by node).
    format!(
        "oy {} (oy {}) murmur {} wire {}",
        env!("CARGO_PKG_VERSION"),
        env!("OY_REV"),
        env!("OY_MURMUR_REV"),
        murmur::WIRE_VERSION
    )
}

/// Murmur's and openraft's own log lines (leader changes, elections) to stderr, as `RUST_LOG` asks (default `warn`:
/// the output stays as it was). Timestamped unless `YO_LOG_TIME=0` (journald stamps lines itself).
fn tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let fmt = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()));
    let installed =
        if var("YO_LOG_TIME").as_deref() == Some("0") { fmt.without_time().try_init() } else { fmt.try_init() };
    if let Err(error) = installed {
        eprintln!("oy: no log subscriber: {error}");
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "--version" || s == "version") {
        println!("{}", version());
        return;
    }
    tracing();
    if args.first().is_some_and(|s| s == "migrate") {
        let [_, flag, path] = args.as_slice() else {
            return or_exit(Err("usage: oy migrate --from old.db".into()));
        };
        if flag != "--from" {
            return or_exit(Err("usage: oy migrate --from old.db".into()));
        }
        let source = std::path::Path::new(path);
        let node = var("MURMUR_CONFIG").unwrap_or_else(|| "murmur.toml".into());
        let blobs = var("YO_BLOB_DIR").map(Into::into).unwrap_or_else(|| source.with_file_name("blobs"));
        return or_exit(oy_hub::migration::migrate(source, node.as_ref(), &blobs).map_err(|e| e.to_string()));
    }
    if args.first().is_some_and(|s| s == "backup") {
        const USAGE: &str =
            "usage: oy backup snapshot DIR | oy backup synced SNAPSHOT_DIR OUT_DIR | oy backup export SNAPSHOT_DIR OUT_DIR";
        let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[1..] {
            ["snapshot", out] => {
                let node = var("MURMUR_CONFIG")
                    .map(Into::into)
                    .or_else(|| node_config_path(hub_config_path(None).as_deref()))
                    .ok_or_else(|| "missing Murmur config (MURMUR_CONFIG or YO_CONFIG)".to_owned());
                node.and_then(|node| {
                    oy_hub::backup::snapshot(&node, out.as_ref(), &version()).map_err(|e| e.to_string())
                })
                .and_then(|s| serde_json::to_string(&s).map_err(|e| e.to_string()))
            }
            ["synced", snapshot, out] => oy_hub::backup::synced_only(snapshot.as_ref(), out.as_ref())
                .map_err(|e| e.to_string())
                .and_then(|s| serde_json::to_string(&s).map_err(|e| e.to_string())),
            ["export", snapshot, out] => oy_hub::backup::export(snapshot.as_ref(), out.as_ref())
                .map_err(|e| e.to_string())
                .and_then(|s| serde_json::to_string(&s).map_err(|e| e.to_string())),
            _ => Err(USAGE.into()),
        };
        println!("{}", or_exit(result));
        return;
    }
    if args
        .first()
        .is_some_and(|command| ["hub-key", "zk", "trust-root", "ohttp", "test-keys"].contains(&command.as_str()))
    {
        return or_exit(tool(&args));
    }
    // The operator's machine: the operator key and the join authorizations it signs (no node config).
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        // The unit files of services' pins (spec 4.5), as oy-deploy writes them on a node, as root.
        // The runner of a node's services (spec 4.5): what its unit runs, sandboxed, as user oy-svc.
        ["service-runner", rest @ ..] => {
            return or_exit(oy_hub::runner::run(rest));
        }
        // A service as every node runs it (spec 4.5): its account and its script, outside this async runtime (it
        // blocks, and runs runtimes of its own).
        ["service-host" | "service-script", ..] => {
            let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
            let run = move || {
                let rest: Vec<&str> = words[1..].iter().map(String::as_str).collect();
                match words[0].as_str() {
                    "service-host" => oy_svc_host::host(&rest),
                    _ => oy_svc_host::script(&rest),
                }
            };
            let _ = std::thread::spawn(run).join();
            std::process::exit(1);
        }
        ["service-units", rest @ ..] => {
            println!("{}", or_exit(oy_hub::services::write_units(rest)));
            return;
        }
        ["service-keys", rest @ ..] => {
            println!("{}", or_exit(oy_hub::service_keys::command(rest)));
            return;
        }
        // An admin request to this node's hub, through its admin socket (the node is the admin, YoAgain/yo#20).
        ["admin", rest @ ..] => {
            return or_exit(admin_request(rest));
        }
        ["operator-key", rest @ ..] => {
            let pin = or_exit(oy_hub::ops::operator_key_command(rest).map_err(|e| e.to_string()));
            if rest.first() == Some(&"new") {
                eprintln!(
                    "oy: operator key written to {}: keep it in a password manager and delete the file; pin it in \
                     every node's murmur.toml: [cluster] operator_keys = [\"{pin}\"]",
                    rest[1]
                );
            }
            println!("{pin}");
            return;
        }
        ["authorize", rest @ ..] => {
            let text = or_exit(oy_hub::ops::authorize(rest).map_err(|e| e.to_string()));
            if !text.is_empty() {
                println!("{text}");
            }
            return;
        }
        // A member's role change: signed here (`oy grant NODE ROLE ...`), applied on a member (`--apply`, below).
        ["grant", first, rest @ ..] if *first != "--apply" => {
            let args: Vec<&str> = std::iter::once(*first).chain(rest.iter().copied()).collect();
            let text = or_exit(oy_hub::ops::grant(&args).map_err(|e| e.to_string()));
            if !text.is_empty() {
                println!("{text}");
            }
            return;
        }
        // The configuration files as a start reads them, without starting: oy-deploy's check before a restart.
        ["check-config", rest @ ..] => {
            let config_arg = match rest {
                [] => None,
                ["--config", path] => Some(*path),
                _ => return or_exit(Err("usage: oy check-config [--config DIR|FILE]".into())),
            };
            println!("{}", or_exit(check_config(config_arg)));
            return;
        }
        ["invite", ..] => {
            return or_exit(Err("invites are gone: the new node makes its key (`oy node-key new` there), the \
                 operator signs a join authorization for it on their own machine (`oy authorize`, or `oy-deploy add`) \
                 and the new node starts with it in YO_MURMUR_JOIN"
                .into()))
        }
        _ => {}
    }
    // A check's result for the admin page's Problems, to the running hub (db/ops.rs): from a node's backup, or from the
    // operator's machine over SSH (`--node operator`: its local pull, its restore test).
    if let ["report", name, result, rest @ ..] = words.as_slice() {
        const USAGE: &str =
            "usage: oy report backup|offsite|pull|restore-test ok|fail|skip [REASON] [--node NAME] [--config DIR]";
        let (mut reason, mut node, mut config_arg) = ("", "", None);
        let mut rest = rest.iter();
        while let Some(word) = rest.next() {
            match (*word, rest.clone().next()) {
                ("--node", Some(value)) => node = value,
                ("--config", Some(value)) => config_arg = Some(*value),
                (word, _) if !word.starts_with("--") && reason.is_empty() => {
                    reason = word;
                    continue;
                }
                _ => return or_exit(Err(USAGE.into())),
            }
            rest.next();
        }
        let path = or_exit(
            node_config_path(hub_config_path(config_arg).as_deref()).ok_or_else(|| "missing Murmur config".to_owned()),
        );
        let command = ["report", name, result, node, reason];
        // Bounded: a backup or a unit waiting on it never hangs on a hub that does not answer.
        let answer = tokio::time::timeout(std::time::Duration::from_secs(20), oy_hub::ops::request(&command, &path));
        let answer = answer.await.map_err(|_| "the hub did not answer in 20 s".to_owned());
        println!("{}", or_exit(answer.and_then(|r| r.map_err(|e| e.to_string()))));
        return;
    }
    // This node's Murmur key, made on its machine before it joins (its key id is what an authorization names).
    if let ["node-key", args @ ..] = words.as_slice() {
        const USAGE: &str = "usage: oy node-key new|public [--config DIR]";
        let config_arg = match args {
            [_] => None,
            [_, "--config", path] => Some(*path),
            _ => return or_exit(Err(USAGE.into())),
        };
        let path = or_exit(
            node_config_path(hub_config_path(config_arg).as_deref()).ok_or_else(|| "missing Murmur config".to_owned()),
        );
        println!("{}", or_exit(oy_hub::ops::node_key(args[0], &path).map_err(|e| e.to_string())));
        return;
    }
    // A role change the operator signed (`oy grant NODE ROLE`), handed to the running hub, which checks the seats and
    // passes it to Murmur.
    if let ["grant", "--apply", source, args @ ..] = words.as_slice() {
        const USAGE: &str = "usage: oy grant --apply FILE|- [--config DIR]";
        let config_arg = match args {
            [] => None,
            ["--config", path] => Some(*path),
            _ => return or_exit(Err(USAGE.into())),
        };
        let path = or_exit(
            node_config_path(hub_config_path(config_arg).as_deref()).ok_or_else(|| "missing Murmur config".to_owned()),
        );
        let text = or_exit(oy_hub::ops::read_authorization(source).map_err(|e| e.to_string()));
        println!("{}", or_exit(oy_hub::ops::request(&["grant", &text], &path).await.map_err(|e| e.to_string())));
        return;
    }
    // The services of the mesh (spec 4.5), through the running hub: a secret's value from stdin, never an argument.
    if let ["service", rest @ ..] = words.as_slice() {
        let (rest, config_arg) = match rest {
            [head @ .., "--config", path] => (head, Some(*path)),
            rest => (rest, None),
        };
        let mut command: Vec<String> =
            std::iter::once("service").chain(rest.iter().copied()).map(str::to_owned).collect();
        if let ["secret", "set", _, _] = rest {
            let mut value = String::new();
            or_exit(std::io::stdin().read_line(&mut value).map_err(|e| format!("stdin: {e}")));
            let value = value.trim_end_matches(['\n', '\r']).to_owned();
            if value.is_empty() {
                return or_exit(Err("the secret's value on stdin, one line".into()));
            }
            command.push(value);
        } else if rest.first() == Some(&"secret") && rest.get(1) == Some(&"set") {
            return or_exit(Err("usage: oy service secret set SERVICE NAME (the value on stdin)".into()));
        }
        let path = or_exit(
            node_config_path(hub_config_path(config_arg).as_deref()).ok_or_else(|| "missing Murmur config".to_owned()),
        );
        let command: Vec<&str> = command.iter().map(String::as_str).collect();
        println!("{}", or_exit(oy_hub::ops::request(&command, &path).await.map_err(|e| e.to_string())));
        return;
    }
    // A test network's vaults deleted (`[apps.NAME] vault_reset`): each device makes its vault again.
    if let ["vault", "reset", rest @ ..] = words.as_slice() {
        const USAGE: &str = "usage: oy vault reset --app NAME --yes [--config DIR] (a test network's app only: \
                             [apps.NAME] vault_reset)";
        let (mut app, mut yes, mut config_arg, mut rest) = (None, false, None, rest);
        loop {
            rest = match rest {
                [] => break,
                ["--yes", more @ ..] => (yes = true, more).1,
                ["--app", name, more @ ..] => (app = Some(*name), more).1,
                ["--config", dir, more @ ..] => (config_arg = Some(*dir), more).1,
                _ => return or_exit(Err(USAGE.into())),
            };
        }
        let (Some(app), true) = (app, yes) else { return or_exit(Err(USAGE.into())) };
        let path = or_exit(
            node_config_path(hub_config_path(config_arg).as_deref()).ok_or_else(|| "missing Murmur config".to_owned()),
        );
        let command = ["vault-reset", app];
        println!("{}", or_exit(oy_hub::ops::request(&command, &path).await.map_err(|e| e.to_string())));
        return;
    }
    // Name rules (names.rs): a rules file checked here, without a hub, or imported into the running hub's mesh.
    if let ["names", rest @ ..] = words.as_slice() {
        const USAGE: &str = "usage: oy names check FILE [NAME ...] | oy names import FILE [--app NAME] [--config DIR]";
        match rest {
            ["check", file, names @ ..] => {
                let out = or_exit(oy_hub::ops::check_names(file, names).map_err(|e| e.to_string()));
                if !out.is_empty() {
                    println!("{out}");
                }
            }
            ["import", file, flags @ ..] => {
                let (mut app, mut config_arg) = (oy_hub::config::DEFAULT_APP, None);
                for pair in flags.chunks(2) {
                    match pair {
                        ["--app", name] => app = name,
                        ["--config", path] => config_arg = Some(*path),
                        _ => return or_exit(Err(USAGE.into())),
                    }
                }
                let file = or_exit(std::fs::canonicalize(file).map_err(|e| format!("{file}: {e}")));
                let file = or_exit(file.to_str().map(str::to_owned).ok_or_else(|| "a non-UTF-8 path".to_owned()));
                let path = or_exit(
                    node_config_path(hub_config_path(config_arg).as_deref())
                        .ok_or_else(|| "missing Murmur config".to_owned()),
                );
                let command = ["names-import", file.as_str(), app];
                println!("{}", or_exit(oy_hub::ops::request(&command, &path).await.map_err(|e| e.to_string())));
            }
            _ => or_exit(Err(USAGE.into())),
        }
        return;
    }
    if let Some((command, args)) = args
        .split_first()
        .filter(|(cmd, _)| matches!(cmd.as_str(), "leave" | "remove" | "status" | "reload" | "leader-handoff"))
    {
        const USAGE: &str = "usage: oy {leave|remove NODE|remove --id ID --generation G|status --json|reload|\
                             leader-handoff} [--config DIR]";
        // The command as the running hub takes it, and what is left for `--config`.
        let (sent, args): (Vec<&str>, Option<&[String]>) = match (command.as_str(), args) {
            ("status", [flag, rest @ ..]) if flag == "--json" => (vec!["status"], Some(rest)),
            ("status", _) => (vec![], None),
            ("remove", [flag, id, gflag, generation, rest @ ..]) if flag == "--id" && gflag == "--generation" => {
                (vec!["remove-id", id.as_str(), generation.as_str()], Some(rest))
            }
            ("remove", [node, rest @ ..]) if !node.starts_with("--") => (vec!["remove", node.as_str()], Some(rest)),
            ("remove", _) => (vec![], None),
            (command, args) => (vec![command], Some(args)),
        };
        let config_arg = match args {
            Some([]) => None,
            Some([flag, path]) if flag == "--config" => Some(path.as_str()),
            _ => return or_exit(Err(USAGE.into())),
        };
        let path = or_exit(
            node_config_path(hub_config_path(config_arg).as_deref()).ok_or_else(|| "missing Murmur config".to_owned()),
        );
        let reply = or_exit(oy_hub::ops::request(&sent, &path).await.map_err(|e| e.to_string()));
        println!("{reply}");
        return;
    }
    let config_arg = match args.as_slice() {
        [flag, path] if flag == "--config" => Some(path.as_str()),
        [] => None,
        _ => return or_exit(Err("usage: oy [--config oy.toml]".into())),
    };
    let (config, listen, config_path) = or_exit(config(config_arg));
    let admin = match &config.murmur {
        Some(cfg) => Some(or_exit(oy_hub::ops::Admin::bind(&cfg.config).await.map_err(|e| e.to_string()))),
        None => None,
    };
    let trust_cloudflare = config.trust_cloudflare;
    // The admin token goes (YoAgain/yo#20): the node itself is the admin, through its admin socket. Accepted while it
    // is set, for the change; removed by configuration once the page and the operator's scripts use the socket.
    if config.admin_token.as_deref().is_some_and(|token| !token.is_empty()) {
        eprintln!(
            "oy: YO_ADMIN_TOKEN is set: still accepted, but it goes; the admin socket (YO_ADMIN_SOCKET, `oy admin`) \
             replaces it. Remove it from the environment once the admin page and the scripts use the socket"
        );
    }
    let admin_socket_path = config.admin_socket.clone();
    let live_socket_path = config.live_socket.clone();
    // YO_TEST_PUSH_LOG=PATH (tests of hub processes only, never set on a hub): pushes noted in that file, none sent.
    let push_transport: Arc<dyn push::Transport> = match var("YO_TEST_PUSH_LOG") {
        Some(path) => Arc::new(push::FileLog(path.into())),
        None => Arc::new(push::Https::default()),
    };
    let hub = Hub::open(config, push_transport).unwrap_or_else(|failure| {
        eprintln!("oy: {}", failure.message);
        // Refused for good: 78, which the units do not restart (`RestartPreventExitStatus=78`); starting again
        // would only ask the mesh the same question every two seconds.
        if failure.for_good {
            eprintln!("oy: not restarting: this node needs the operator (see the message above)");
            std::process::exit(78)
        }
        std::process::exit(2)
    });
    if let Some(admin) = &admin {
        admin.serving();
    }
    // `oy reload` and SIGHUP read the apps of the configuration file again; only [apps.*] changes without a restart.
    if let Some(path) = config_path {
        hub.set_reloader(move || reload_apps(&path));
        let reloading = hub.clone();
        tokio::spawn(async move {
            let Ok(mut hup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) else { return };
            while hup.recv().await.is_some() {
                match reloading.reload_apps() {
                    Ok(digest) => eprintln!("oy: apps reloaded ({digest})"),
                    Err(error) => eprintln!("oy: reload refused, the apps stay as they were: {error}"),
                }
            }
        });
    }
    if let Err(error) = hub.note_apps() {
        eprintln!("oy: noting the apps in the mesh: {error}");
    }
    // This node's number (inbox ids), confirmed as this member's before it serves: another member's already, it gives
    // no id at all (78: for good). Tried for two minutes while the mesh has no leader, then a failure systemd starts
    // again: a hub never serves on a number the mesh has not confirmed.
    let claim_until = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        match hub.claim_number() {
            Ok(None) => break,
            Ok(Some(refused)) => {
                eprintln!("oy: refused: {refused}");
                std::process::exit(78);
            }
            Err(error) if std::time::Instant::now() >= claim_until => {
                eprintln!("oy: the node number not confirmed by the mesh in two minutes ({error}): stopping");
                std::process::exit(1);
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_secs(5)).await,
        }
    }
    let listener = match or_exit(from_systemd()) {
        Some(listener) => {
            eprintln!("oy: listening on the socket from systemd");
            listener
        }
        None => {
            let listener =
                or_exit(tokio::net::TcpListener::bind(&listen).await.map_err(|error| format!("{listen}: {error}")));
            eprintln!("oy: listening on {listen}");
            listener
        }
    };
    if trust_cloudflare && !listener.local_addr().is_ok_and(|a| a.ip().is_loopback()) {
        // CF-Connecting-IP is believed: whoever reaches this address without Cloudflare names any address it likes
        // and passes every per-address limit.
        eprintln!("oy: YO_TRUST_CLOUDFLARE with {listen}, not a loopback address: only cloudflared may reach it");
    }
    if let Some(path) = admin_socket_path {
        let listener = or_exit(admin_socket(&path));
        or_exit(admin_socket_group(&path));
        eprintln!("oy: admin routes on {}", path.display());
        let router = hub.admin_socket_router();
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, router).await {
                eprintln!("oy: admin socket {}: {error}", path.display());
            }
        });
    }
    if let Some(path) = live_socket_path {
        let listener = or_exit(admin_socket(&path));
        eprintln!("oy: live stream on {}", path.display());
        let router = hub.live_socket_router();
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, router).await {
                eprintln!("oy: live socket {}: {error}", path.display());
            }
        });
    }
    let running = hub.clone();
    let left = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let leaving = left.clone();
    let handed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handing = handed.clone();
    let result = hub
        .serve(listener, async move {
            // Stopped on purpose (SIGTERM): a leader hands over first, still serving meanwhile.
            let stopped = if let Some(admin) = admin {
                tokio::select! {
                    _ = shutdown_signal() => true,
                    result = admin.serve(&running) => {
                        match result {
                            Ok(()) => leaving.store(true, std::sync::atomic::Ordering::SeqCst),
                            Err(e) => eprintln!("oy: admin socket: {e}"),
                        }
                        false
                    }
                }
            } else {
                shutdown_signal().await;
                true
            };
            if stopped && running.hand_off_on_stop().await {
                handing.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        })
        .await;
    // Leadership just handed over: another node may still have sent this one a write on the old leader's word, a
    // moment before it heard the new one; its node stays up a moment (`HANDED_OFF_SETTLE`, it no longer leads) so
    // that such a write is answered, not cut with the process.
    if handed.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(HANDED_OFF_SETTLE).await;
    }
    if let Err(error) = result {
        eprintln!("oy: {error}");
        std::process::exit(oy_hub::exit_status(&error, 1));
    }
    if left.load(std::sync::atomic::Ordering::SeqCst) {
        // Like a removed node: starting again cannot serve (Murmur refuses it), so 78, which the units do not
        // restart; 0 would be restarted by `Restart=always` only to be refused.
        eprintln!(
            "oy: this node left the mesh; its key never joins again: it serves again only from an empty data dir, \
             with a new node key and a new join authorization"
        );
        std::process::exit(78);
    }
}
