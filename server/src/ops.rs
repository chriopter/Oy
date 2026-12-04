//! Local operator commands, using Murmur's admin.sock request/reply format.
use crate::{murmur::load_config, Hub};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// Left in the data dir by a completed `leave`; a start that serves takes it away (`Admin::serving`).
const LEFT: &str = "left";

/// Sends `command` (its name, then its arguments: `["remove", "hub-2"]`) to the running hub and returns its answer.
pub async fn request(command: &[&str], config: &Path) -> io::Result<String> {
    let config = load_config(config)?;
    let dir = config.node.data_dir;
    let mut stream = match UnixStream::connect(dir.join("admin.sock")).await {
        Err(e) if command == ["leave"] && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            // Nothing to leave: this node left already, or it never joined (no member state; its key may be made
            // already, `oy node-key new` comes before the join). A hub that is stopped, crashed or refused at start is
            // still a member (a voter, maybe): "ok" would tell the operator it is gone.
            if dir.join(LEFT).exists() || !dir.join("synchronized.db").exists() {
                return Ok("ok".into());
            }
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "the hub is not running ({e}), and a stopped hub is still a member of the mesh: start it and \
                     leave again, or remove it on another member with `oy remove {}`",
                    config.node.id
                ),
            ));
        }
        result => result?,
    };
    stream.write_all(&serde_json::to_vec(command)?).await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await?;
    serde_json::from_slice::<Result<String, String>>(&reply)?.map_err(io::Error::other)
}

/// Adds the rules of a rules file (names.rs) to an app's reserved names; those there already stay. Answers how many
/// were new.
async fn import_name_rules(hub: &Hub, path: &str, app: &str) -> io::Result<String> {
    if hub.apps().get(app).is_none() {
        return Err(io::Error::new(ErrorKind::InvalidInput, format!("no app {app} on this hub")));
    }
    let text = fs::read_to_string(path)?;
    let rules = crate::names::parse_file(&text).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    let added = hub.db.add_name_rules(app, &rules, false, crate::now_ms()).await.map_err(io::Error::other)?;
    Ok(format!("{added} new of {} rules in {path} for {app}", rules.len()))
}

/// `oy names check FILE [NAME ...]`, without a hub: each name (else each line of stdin) a rule of FILE matches,
/// with the rule, a line each; the folded form too with one name.
pub fn check_names(file: &str, names: &[&str]) -> io::Result<String> {
    let rules = crate::names::parse_file(&fs::read_to_string(file)?)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{file}: {e}")))?;
    let set = crate::names::RuleSet::new(&rules);
    let stdin;
    let names: Vec<&str> = match names {
        [] => {
            stdin = io::read_to_string(io::stdin().lock())?;
            stdin.lines().map(str::trim).filter(|l| !l.is_empty()).collect()
        }
        names => names.to_vec(),
    };
    let (mut out, mut matched) = (Vec::new(), 0);
    for name in &names {
        if let Some(rule) = set.check(name) {
            matched += 1;
            out.push(format!("{name}\t{}\t{}", rule.line(), rule.reason.as_deref().unwrap_or("")));
        } else if names.len() == 1 {
            let folded: Vec<String> = crate::names::fold(name).into_iter().map(|f| f.words).collect();
            out.push(format!("{name}\tallowed\t{}", folded.join(" ")));
        }
    }
    eprintln!("oy: {matched} of {} names match ({} rules)", names.len(), set.len());
    Ok(out.join("\n"))
}

/// `oy node-key new`: makes this node's Murmur key (the ML-DSA-87 seed, mode 0600) in its data dir, never over one
/// that is there; `oy node-key public`: its key id. Both print the key id (hex), what a join authorization names.
/// Every node but a mesh's founder makes its key so, on its own machine, before it joins; the key never leaves it.
pub fn node_key(command: &str, config: &Path) -> io::Result<String> {
    let config = load_config(config)?;
    let path = crate::murmur::node_key_path(&config);
    match command {
        "new" => {
            fs::create_dir_all(&config.node.data_dir)?;
            fs::set_permissions(&config.node.data_dir, fs::Permissions::from_mode(0o700))?;
            murmur::new_node_key(&path)
        }
        "public" => murmur::node_key_id(&path),
        _ => Err(io::Error::new(ErrorKind::InvalidInput, "usage: oy node-key new|public [--config DIR]")),
    }
}

/// An operator key's text (the seed in hex) from a file, or from stdin for `-` (a password manager's output piped
/// in: never written to the machine's disk).
fn operator_key(source: &str) -> io::Result<murmur::OperatorKey> {
    let text = match source {
        "-" => io::read_to_string(io::stdin().lock())?,
        file => fs::read_to_string(file)?,
    };
    murmur::OperatorKey::from_text(text.lines().next().unwrap_or(""))
}

/// `oy operator-key new FILE` (a new operator key: the seed in hex, mode 0600; it prints the pin) and `oy
/// operator-key public FILE|-` (the pin: SHA-256 of the public key, hex, what `[cluster] operator_keys` lists). The
/// operator's machine only: the key belongs in a password manager, never on a node.
pub fn operator_key_command(args: &[&str]) -> io::Result<String> {
    match args {
        ["new", file] => murmur::new_operator_key(Path::new(file)),
        ["public", source] => Ok(operator_key(source)?.pin()),
        _ => Err(io::Error::new(ErrorKind::InvalidInput, "usage: oy operator-key new FILE | public FILE|-")),
    }
}

const AUTHORIZE: &str = "usage: oy authorize --operator-key FILE|- --node-pub KEYID|FILE --name NODE --mesh MESH \
     --via HOST:PORT=KEYID [--via ...] [--role auto|voter|learner] [--marker LABEL ...] [--valid 1h] [--pin PIN ...] \
     [--out FILE]";

/// Seconds of "90s", "30m", "1h", "2d".
fn duration(text: &str) -> io::Result<u64> {
    let wrong = || io::Error::new(ErrorKind::InvalidInput, format!("{text}: a duration like 1h, 30m or 90s"));
    let (n, unit) = text.split_at(text.len().saturating_sub(1));
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(wrong()),
    };
    n.parse::<u64>().ok().and_then(|n| n.checked_mul(unit)).filter(|&s| s > 0).ok_or_else(wrong)
}

/// A node key id: 64 hex digits, or a file that holds them (`oy node-key public`'s output).
fn key_id(text: &str) -> io::Result<Vec<u8>> {
    let hex = if text.len() == 64 { text.to_owned() } else { fs::read_to_string(text)? };
    let key = murmur::from_hex(&hex)?;
    if key.len() != 32 {
        return Err(io::Error::new(ErrorKind::InvalidInput, "a key id is 64 hex digits (oy node-key public)"));
    }
    Ok(key)
}

/// `oy authorize`, on the operator's machine: signs a join authorization (Murmur's) with the operator key: node key
/// KEYID may join mesh MESH as NODE until now + `--valid` (1 h by default), through the members `--via` names (their
/// address and key id, `oy status --json`'s `addr` and `key_id`; the joiner pins them). `--pin`: refuse unless the
/// operator key is one of these (the mesh's `operator_keys`), so a wrong key from the password manager signs nothing.
/// `--role`: `learner` never becomes a voter, `voter` takes a free seat before `auto` (Murmur's default).
/// Returns the authorization's text, for `YO_MURMUR_JOIN` (or a file for `YO_MURMUR_JOIN_FILE`) on the new node;
/// nothing with `--out FILE`, a new file it writes instead.
pub fn authorize(args: &[&str]) -> io::Result<String> {
    let usage = || io::Error::new(ErrorKind::InvalidInput, AUTHORIZE);
    let (mut operator, mut node, mut name, mut mesh, mut out) = (None, None, None, None, None);
    let (mut valid, mut via, mut pins) = (3600, Vec::new(), Vec::new());
    let (mut role, mut markers) = (murmur::Role::Auto, Vec::new());
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = *it.next().ok_or_else(usage)?;
        match *flag {
            "--operator-key" => operator = Some(operator_key(value)?),
            "--node-pub" => node = Some(key_id(value)?),
            "--name" => name = Some(value.to_owned()),
            "--mesh" => mesh = Some(value.to_owned()),
            "--valid" => valid = duration(value)?,
            "--out" => out = Some(value.to_owned()),
            "--pin" => pins.push(value.trim().to_ascii_lowercase()),
            "--role" => role = value.parse()?,
            "--marker" => markers.push(value.to_owned()),
            "--via" => {
                let (addr, key) = value.rsplit_once('=').ok_or_else(usage)?;
                via.push(murmur::Contact { addr: addr.to_owned(), key: key_id(key)? });
            }
            _ => return Err(usage()),
        }
    }
    let (Some(operator), Some(node), Some(name), Some(mesh)) = (operator, node, name, mesh) else {
        return Err(usage());
    };
    if via.is_empty() || mesh.is_empty() || name.is_empty() {
        return Err(usage());
    }
    if !pins.is_empty() && !pins.contains(&operator.pin()) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("the operator key's pin {} is none the mesh trusts ({})", operator.pin(), pins.join(", ")),
        ));
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?;
    markers.sort();
    markers.dedup();
    murmur::check_markers(&markers)?;
    // The role (and markers) go into the node's member record as signed; `issued` orders later grants for it.
    let grant =
        murmur::Grant { mesh, node, name, expires: now.as_secs() + valid, via, role, markers, issued: now.as_secs() };
    let text = operator.authorize(&grant)?.to_text()?;
    if let Some(file) = out {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(file)?;
        file.write_all(format!("{text}\n").as_bytes())?;
        return Ok(String::new());
    }
    Ok(text)
}

pub struct Admin {
    listener: UnixListener,
    path: PathBuf,
    _lock: fs::File,
}

impl Drop for Admin {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Admin {
    pub async fn bind(config: &Path) -> io::Result<Self> {
        let dir = load_config(config)?.node.data_dir;
        fs::create_dir_all(&dir)?;
        // Only one hub may clean stale sockets and start a node in this directory.
        let lock = fs::File::open(&dir)?;
        lock.try_lock()?;
        let path = dir.join("admin.sock");
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket())
            && UnixStream::connect(&path).await.is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
        {
            fs::remove_file(&path)?;
        }
        let admin = Self { listener: UnixListener::bind(&path)?, path, _lock: lock };
        fs::set_permissions(&admin.path, fs::Permissions::from_mode(0o600))?;
        Ok(admin)
    }

    /// The hub serves: a `leave` from before no longer holds (the node joined again).
    pub fn serving(&self) {
        let _ = fs::remove_file(self.dir().join(LEFT));
    }

    fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    /// Answers operator commands; returns once a `leave` is done (the node handed over and stopped).
    pub async fn serve(&self, hub: &Hub) -> io::Result<()> {
        let store = hub.db.murm.as_ref().ok_or_else(|| io::Error::other("missing Murmur node"))?;
        let uid = fs::metadata(&self.path)?.uid();
        loop {
            // A failed accept (out of file descriptors, say) must not end the hub: this returning ends it.
            let mut socket = match self.listener.accept().await {
                Ok((socket, _)) => socket,
                Err(error) => {
                    eprintln!("oy: admin socket: {error}");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    continue;
                }
            };
            if !socket.peer_cred().is_ok_and(|cred| cred.uid() == uid) {
                continue;
            }
            let mut bytes = Vec::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                (&mut socket).take(1024).read_to_end(&mut bytes),
            )
            .await;
            if !matches!(read, Ok(Ok(_))) {
                continue;
            }
            let cmd = serde_json::from_slice::<Vec<String>>(&bytes).unwrap_or_default();
            let cmd: Vec<&str> = cmd.iter().map(String::as_str).collect();
            // Murmur's refusals (a remove or leave that would take away the voters' majority) go back as they are:
            // they name the voters that do not answer and what to do first.
            let result = match cmd.as_slice() {
                ["leave"] => store.handle.leave().await.map(|_| "ok".into()).map_err(|e| {
                    // The node keeps running: perhaps retired already (a voter whose last count could not be made
                    // and whom the leader does not call removed). It answers 503 meanwhile; it is not gone.
                    io::Error::new(
                        e.kind(),
                        format!(
                            "leave did not finish: {e}. This hub keeps running and is still counted until it leaves \
                             (it may already be retired and answer 503): run `oy leave` again once the other \
                             voters and the leader answer, or remove it on another member with `oy remove {}`",
                            store.node_id()
                        ),
                    )
                }),
                ["remove", name] => remove_named(store, name).await,
                ["remove-id", id, generation] => match (id.parse::<u64>(), generation.parse::<u64>()) {
                    (Ok(id), Ok(generation)) => remove_id(store, id, generation, None).await,
                    _ => Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("not a member id and generation: {id} {generation}"),
                    )),
                },
                ["status"] => self.status(hub, store).await.map(|v| v.to_string()),
                // The apps of the configuration file again (`oy reload`): the digest of what it serves now.
                ["reload"] => hub.reload_apps().map_err(io::Error::other),
                // A rules file into an app's name rules (`oy names import FILE`), read by the hub: the same user.
                ["names-import", path, app] => import_name_rules(hub, path, app).await,
                _ => Err(io::Error::other("invalid admin command")),
            };
            let quit = cmd == ["leave"] && result.is_ok();
            if quit {
                if let Err(error) = fs::write(self.dir().join(LEFT), b"") {
                    eprintln!("oy: noting the leave: {error}");
                }
            }
            let reply = serde_json::to_vec(&result.map_err(|e| e.to_string()))?;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), socket.write_all(&reply)).await;
            if quit {
                return Ok(());
            }
        }
    }

    async fn status(&self, hub: &Hub, store: &crate::murmur::Store) -> io::Result<Value> {
        let node = &store.handle;
        let members = node.members();
        // A node removed from the mesh is in no member list of its own any more: its own name, while it hands over.
        let (my_name, my_zone, my_generation) = match members.iter().find(|m| m.id == node.id()) {
            Some(me) => (me.name.clone(), me.zone.clone(), Some(me.generation.to_string())),
            None => (store.node_id().to_owned(), String::new(), None),
        };
        // Rows a removed or leaving node still has to hand over (none: no handover under way).
        let handover_pending = node.handover_pending().await;
        let dir = self.dir();
        let read_db = |name| {
            let db = Connection::open_with_flags(dir.join(name), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(io::Error::other)?;
            // Murmur writes these meanwhile: wait for it a little instead of failing with "database is locked".
            db.busy_timeout(std::time::Duration::from_secs(2)).map_err(io::Error::other)?;
            Ok::<_, io::Error>(db)
        };
        // Raft IDs are unsigned 64-bit values. Decode the persisted voter sets without SQLite's numeric coercion.
        let role = if node.leader() == Some(node.id()) {
            "leader"
        } else {
            let membership: Option<Vec<u8>> = read_db("synchronized.db")?
                .query_row("SELECT value FROM raft_meta WHERE key='members'", [], |r| r.get(0))
                .optional()
                .map_err(io::Error::other)?;
            let voter = match membership {
                Some(bytes) => {
                    let value: Value = serde_json::from_slice(&bytes)?;
                    let configs: Vec<Vec<u64>> = serde_json::from_value(value["membership"]["configs"].clone())?;
                    configs.iter().any(|ids| ids.contains(&node.id()))
                }
                None => false,
            };
            if voter {
                "follower"
            } else {
                "learner"
            }
        };
        let sync = store.sync_progress();
        let (done, committed) = (sync.applied, sync.leader_committed);
        let barrier =
            store.last_barrier_failure().map(|(why, ago)| json!({"reason": why, "ago_ms": ago.as_millis() as u64}));
        // Safe to stop every node and update (Murmur's `upgrade_blockers`: no retired member, no recent removal or
        // join, ...). It asks the leader first (a read barrier), so it can say "not safe" because nobody answers.
        let upgrade = match tokio::time::timeout(std::time::Duration::from_secs(8), node.upgrade_blockers()).await {
            Ok(Ok(blockers)) => json!({"safe": blockers.is_empty(), "blockers": blockers}),
            Ok(Err(e)) => json!({"safe": false, "blockers": [format!("cannot tell: {e}")]}),
            Err(_) => json!({"safe": false, "blockers": ["cannot tell: no answer within 8 s"]}),
        };
        // spread has one queued parity job per record. Include outstanding media tombstones in both counts.
        let (pending, media, distributing): (u64, u64, u64) = read_db("stray.db")?
            .query_row(
                "SELECT (SELECT count(*) FROM spread), count(*), count(spread.slot)
             FROM records LEFT JOIN spread USING(slot)
             WHERE records.id >= 'message_blob' || char(0) AND records.id < 'message_blob' || char(1)
               AND (records.deleted IS NULL OR spread.slot IS NOT NULL)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(io::Error::other)?;
        let members: Vec<_> = members
            .iter()
            .map(|m| {
                json!({"id": m.name, "member_id": m.id.to_string(), "generation": m.generation.to_string(),
                    "zone": m.zone, "reachable": m.live, "retired": m.retired, "role": m.role.to_string(),
                    "voter": m.voter, "markers": m.markers})
            })
            .collect();
        // Whether this node should take clients (Murmur's `serving`: the leader heard, or a majority answering the
        // leader, within its bound, and caught up with what the leader last said); the health check of the tunnel
        // rotation goes by it. And the seats: who holds one, in which zone, and whether one zone's loss takes the
        // majority.
        let serving = node.serving();
        let seats = node.seat_map();
        let seats = json!({
            "voters": seats.members.iter().filter(|m| m.voter).map(|m| json!({"id": m.name, "zone": m.zone})).collect::<Vec<_>>(),
            "survives_zone_loss": seats.survives_zone_loss(),
            "weak_zones": seats.weak_zones,
        });
        // Who this node is to the mesh: its key id (SHA-256 of its ML-DSA-87 public key, what a join authorization's
        // `--via` pins) and the address the others dial; the mesh it belongs to and the operator keys it trusts.
        let contact = node.contact();
        let trust = json!({"mesh": store.mesh, "operator_keys": store.operator_keys});
        Ok(json!({
            "id": my_name, "member_id": node.id().to_string(), "generation": my_generation, "zone": my_zone, "role": role, "members": members,
            "key_id": murmur::key_id_hex(&contact.key), "addr": contact.addr, "trust": trust,
            "leaving": node.leaving(), "handover_pending": handover_pending,
            "lag": sync.behind, "sync": {"done": done, "total": committed.max(done)},
            "leader_heard_ms": sync.leader_heard.map(|d| d.as_millis() as u64),
            "serving": serving.serving, "stale_reason": serving.stale_reason, "seats": seats,
            "read_barrier_failed": barrier, "upgrade": upgrade,
            "pending_parity_copies": pending,
            "media": {"starts_in": 0, "done": media - distributing, "total": media},
            "apps": apps_status(hub)
        }))
    }
}

/// The apps this node serves and their digest, and every node's as the mesh has them: digests that differ are nodes
/// whose `[apps.*]` differ (a reload under way, or one forgotten).
fn apps_status(hub: &Hub) -> Value {
    let apps = hub.apps();
    let members = hub.db.mesh_members().unwrap_or_default();
    apps_drift(&apps.names(), apps.digest(), hub.db.nodes_apps(), &members)
}

/// `apps_status` from what the mesh holds (`rows`: node, names, digest; `members`: the mesh's members by name). Rows
/// of nodes no longer members are left out (a removed node's row stays behind); a member without a row, or rows that
/// cannot be read, are no "same everywhere".
pub fn apps_drift(
    names: &[&str],
    digest: &str,
    rows: rusqlite::Result<Vec<(String, String, String)>>,
    members: &[String],
) -> Value {
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => {
            return json!({"names": names, "digest": digest, "nodes": [], "same_everywhere": false,
                "error": format!("the mesh's apps cannot be read: {error}")})
        }
    };
    let nodes: Vec<Value> = rows
        .iter()
        .filter(|(node, _, _)| members.contains(node))
        .map(|(node, names, digest)| json!({"node": node, "apps": names.split(',').collect::<Vec<_>>(), "digest": digest}))
        .collect();
    let missing: Vec<&String> = members.iter().filter(|m| !rows.iter().any(|(node, _, _)| node == *m)).collect();
    let same = missing.is_empty() && nodes.iter().all(|n| n["digest"] == digest);
    json!({"names": names, "digest": digest, "nodes": nodes, "missing": missing, "same_everywhere": same})
}

/// `oy remove NAME`: the member this node knows by that name, removed by its id and generation (`remove_id`): a
/// repeat after an unknown outcome acts on that admission only, never on another node that took the name meanwhile,
/// nor on the same id admitted again.
async fn remove_named(store: &crate::murmur::Store, name: &str) -> io::Result<String> {
    let Some(member) = store.handle.members().into_iter().find(|m| m.name == name) else {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("no member named {name} (removed already, or never one): `oy status --json` lists them"),
        ));
    };
    remove_id(store, member.id, member.generation, Some(name)).await
}

/// `oy remove --id ID --generation G`, and `remove_named`'s step: Murmur's `remove_id`, the safe repeat. Its answer
/// names the member id and generation; an unknown outcome (`TimedOut`: it may have been removed) says to repeat with
/// them. A repeat for an admission that is no member any more (Murmur refuses a remove that names no member) is done.
async fn remove_id(store: &crate::murmur::Store, id: u64, generation: u64, name: Option<&str>) -> io::Result<String> {
    let what = match name {
        Some(name) => format!("{name} (member id {id}, generation {generation})"),
        None => format!("member id {id}, generation {generation}"),
    };
    let listed = || store.handle.members().iter().any(|m| m.id == id && m.generation == generation);
    match store.handle.remove_id(id, generation).await {
        Ok(()) => Ok(format!("ok: removed {what}")),
        Err(e) if e.kind() == ErrorKind::TimedOut => Err(io::Error::new(
            e.kind(),
            format!(
                "removing {what}: the outcome is unknown ({e}); check `oy status --json`, then repeat only with                  `oy remove --id {id} --generation {generation}`, which is safe (a name may belong to another node                  by then)"
            ),
        )),
        Err(e) if !listed() => Ok(format!("ok: {what} is no member any more ({e})")),
        Err(e) => Err(io::Error::new(e.kind(), format!("removing {what}: {e}"))),
    }
}
