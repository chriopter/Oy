//! Local operator commands, using Murmur's admin.sock request/reply format.
use crate::{murmur::load_config, Hub};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// Left in the data dir by a completed `leave`; a start that serves takes it away (`Admin::serving`).
const LEFT: &str = "left";

/// After `oy remove NODE`, of a member that does not answer: the operator's word that what only it holds may be lost.
pub const ACCEPT_LOSS: &str = "--accept-loss";

/// Sends `command` (its name, then its arguments: `["remove", "hub-2"]`) to the running hub and returns its answer.
/// One admin request through the hub's admin socket (`YO_ADMIN_SOCKET`; `oy admin`): the answer's status and body.
/// The node is the admin there (YoAgain/yo#20): whoever may open the socket, no token. Only `/v1/admin/` paths.
pub fn admin_request(socket: &Path, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let mut answer = Vec::new();
    let status = admin_request_to(socket, method, path, body, &mut answer)?;
    Ok((status, answer))
}

/// `admin_request`, the body written to `out` as it comes (the live stream never ends: its events appear as they
/// arrive). The status, once the answer ended.
pub fn admin_request_to(
    socket: &Path,
    method: &str,
    path: &str,
    body: &[u8],
    out: &mut dyn std::io::Write,
) -> Result<u16, String> {
    use std::io::{Read, Write};
    if !["GET", "POST", "PUT", "DELETE"].contains(&method)
        || !path.starts_with("/v1/admin/")
        || path.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("usage: METHOD /v1/admin/...".into());
    }
    let shown = socket.display();
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(|e| format!("{shown}: {e}"))?;
    // HTTP/1.0: the answer ends with the connection, never chunked. A pause longer than a minute (the live stream's
    // keep-alives come every 15 s) ends it.
    stream.set_read_timeout(Some(std::time::Duration::from_secs(60))).map_err(|e| e.to_string())?;
    let head = format!("{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(body)).map_err(|e| format!("{shown}: {e}"))?;
    let (mut seen, mut status, mut chunk) = (Vec::new(), None, [0u8; 8192]);
    loop {
        let n = stream.read(&mut chunk).map_err(|e| format!("{shown}: {e}"))?;
        if n == 0 {
            return status.ok_or_else(|| "the hub's answer has no head".to_owned());
        }
        if status.is_some() {
            out.write_all(&chunk[..n]).and_then(|()| out.flush()).map_err(|e| e.to_string())?;
            continue;
        }
        seen.extend_from_slice(&chunk[..n]);
        let Some(split) = seen.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
        let line = String::from_utf8_lossy(&seen[..split]).lines().next().unwrap_or_default().to_owned();
        status = Some(line.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or("the hub's answer has no status")?);
        out.write_all(&seen[split + 4..]).and_then(|()| out.flush()).map_err(|e| e.to_string())?;
    }
}

/// `request` for a command that only asks (`oy status`, `oy service list`): no answer in 30 s is an error. Never for one
/// that changes something: its outcome would be unknown.
/// Not shorter: the hub answers one after the other, each `status` up to 8 s for a leader that is silent and some for
/// its databases; and oy-deploy's own bound of 20 s (`probe`) comes first, as before.
pub async fn ask(command: &[&str], config: &Path) -> io::Result<String> {
    use std::time::Duration;
    let answer = request(command, config);
    tokio::pin!(answer);
    if let Ok(answer) = tokio::time::timeout(Duration::from_secs(10), &mut answer).await {
        return answer;
    }
    eprintln!("oy: no answer yet, waiting 20 s more");
    let answer = tokio::time::timeout(Duration::from_secs(20), answer).await;
    answer.unwrap_or_else(|_| Err(io::Error::new(ErrorKind::TimedOut, "this node does not answer (30 s)")))
}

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

/// `oy report CHECK ok|fail|skip [REASON] [--node NAME]`: a check's result into the synced `ops_report` (db/ops.rs),
/// for every node's admin page. `skip` only for `offsite` (a node that does not lead the mesh does not upload). `node`
/// empty: this node. The reason is shown as it is: short, printable, no secrets.
async fn report(
    hub: &Hub,
    store: &crate::murmur::Store,
    name: &str,
    result: &str,
    node: &str,
    reason: &str,
) -> io::Result<String> {
    let invalid = |what: &str| io::Error::new(ErrorKind::InvalidInput, what.to_owned());
    if !crate::db::ops::CHECKS.contains(&name) {
        return Err(invalid("a check: backup, offsite, pull or restore-test"));
    }
    use crate::db::ops::Outcome;
    let ok = match result {
        "ok" => Outcome::Ok,
        "fail" => Outcome::Failed,
        "skip" if name == "offsite" => Outcome::Skipped,
        "skip" => return Err(invalid("skip: the off-site copy only")),
        _ => return Err(invalid("a result: ok, fail or skip")),
    };
    let node = if node.is_empty() { store.node_id() } else { node };
    if node.len() > 32 || !node.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(invalid("a node: lower case letters, digits and -, at most 32"));
    }
    if reason.len() > crate::db::ops::MOST_REASON || !reason.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err(invalid("a reason: printable, at most 120 characters"));
    }
    hub.db.ops_report(name, node, ok, reason, crate::now_ms()).await.map_err(io::Error::other)?;
    Ok("ok".into())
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
/// A node's murmur.toml read as the hub's start reads it (`Store::open`: with Oy's tables and their stray schemas),
/// and the node key it names read (as `oy node-key public`: never made here), for `oy check-config`; nothing opened
/// or started. Its node id, for the answer.
pub fn check_node_config(path: &Path) -> io::Result<String> {
    let mut config = load_config(path)?;
    crate::murmur::register_stray(&mut config)?;
    let key = crate::murmur::node_key_path(&config);
    murmur::node_key_id(&key).map_err(|e| io::Error::new(e.kind(), format!("node key {}: {e}", key.display())))?;
    Ok(config.node.id.to_string())
}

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
    sign(operator, &pins, murmur::Grant { mesh, node, name, expires: 0, via, role, markers, issued: 0 }, valid, out)
}

const GRANT: &str = "usage: oy grant NODE voter|learner|auto --operator-key FILE|- --node-pub KEYID|FILE --mesh MESH \
     [--marker LABEL ...] [--valid 10m] [--pin PIN ...] [--out FILE]   (the operator's machine: signs the change)\n       \
     oy grant --apply FILE|- [--config DIR]   (a member: applies it)";

/// `oy grant NODE ROLE`, on the operator's machine: signs a role change for member NODE (its node key, `oy status
/// --json`'s `key_id` there): an authorization without `--via`, which admits no node and only sets the member's role
/// and markers (Murmur's grant; the markers it names replace the member's, so name the ones it has). Valid for 10
/// minutes by default: it is applied at once (`oy grant --apply` on any member, or `oy-deploy promote`).
pub fn grant(args: &[&str]) -> io::Result<String> {
    let usage = || io::Error::new(ErrorKind::InvalidInput, GRANT);
    let (name, role, flags) = match args {
        [name, role, flags @ ..] if !name.starts_with("--") => (*name, role.parse::<murmur::Role>()?, flags),
        _ => return Err(usage()),
    };
    let (mut operator, mut node, mut mesh, mut out) = (None, None, None, None);
    let (mut valid, mut pins, mut markers) = (600, Vec::new(), Vec::new());
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        let value = *it.next().ok_or_else(usage)?;
        match *flag {
            "--operator-key" => operator = Some(operator_key(value)?),
            "--node-pub" => node = Some(key_id(value)?),
            "--mesh" => mesh = Some(value.to_owned()),
            "--valid" => valid = duration(value)?,
            "--out" => out = Some(value.to_owned()),
            "--pin" => pins.push(value.trim().to_ascii_lowercase()),
            "--marker" => markers.push(value.to_owned()),
            _ => return Err(usage()),
        }
    }
    let (Some(operator), Some(node), Some(mesh)) = (operator, node, mesh) else { return Err(usage()) };
    if mesh.is_empty() || name.is_empty() {
        return Err(usage());
    }
    sign(
        operator,
        &pins,
        murmur::Grant { mesh, node, name: name.to_owned(), expires: 0, via: Vec::new(), role, markers, issued: 0 },
        valid,
        out,
    )
}

/// Signs `grant` (expiry `valid` seconds from now, issued now, markers sorted) with `operator`, if it is one of `pins`
/// (none given: any); the text, or nothing once written to a new file `out`.
fn sign(
    operator: murmur::OperatorKey,
    pins: &[String],
    mut grant: murmur::Grant,
    valid: u64,
    out: Option<String>,
) -> io::Result<String> {
    if !pins.is_empty() && !pins.contains(&operator.pin()) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("the operator key's pin {} is none the mesh trusts ({})", operator.pin(), pins.join(", ")),
        ));
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?;
    grant.markers.sort();
    grant.markers.dedup();
    murmur::check_markers(&grant.markers)?;
    // The role (and markers) go into the node's member record as signed; `issued` orders later grants for it.
    (grant.expires, grant.issued) = (now.as_secs() + valid, now.as_secs());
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

/// The text of an authorization from a file, or stdin for `-`.
pub fn read_authorization(source: &str) -> io::Result<String> {
    let text = match source {
        "-" => io::read_to_string(io::stdin().lock())?,
        file => fs::read_to_string(file)?,
    };
    Ok(text.trim().to_owned())
}

/// Zones whose voters are so many that the others are no majority of all the voters (Murmur's `weak_zones`).
fn weak_zones(zones: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for z in zones {
        let held = zones.iter().filter(|v| v == &z).count();
        if zones.len() - held <= zones.len() / 2 && !out.iter().any(|o| o == z) {
            out.push((*z).to_owned());
        }
    }
    out.sort();
    out
}

/// What a role change of member `name` to `role` (with `markers`) does to the seats, as the leader then fills them
/// (Murmur's `choose_voters`: the voters keep their seats unless made learners; free seats go to live members, role
/// `voter` before `auto`, each time to the one whose zone holds the fewest seats, then in id order). `Ok(None)`: the
/// member has that role and those markers already, nothing to do. `Ok(Some(voters))`: the voters after it (names). An
/// error: it is refused, because the mesh would have fewer voters than now and than `seats` (`[cluster] voters`), or
/// would lose its zone spread (the loss of one zone taking the majority, where none does now), or because the member
/// is retired or unknown.
pub fn check_grant(
    members: &[murmur::Member],
    seats: usize,
    name: &str,
    role: murmur::Role,
    markers: &[String],
) -> Result<Option<Vec<String>>, String> {
    let target = members
        .iter()
        .find(|m| m.name == name)
        .ok_or_else(|| format!("no member named {name} (`oy status --json` lists them)"))?;
    if target.retired {
        return Err(format!("{name} is retired (a leave or remove under way): finish that first"));
    }
    let mut wanted_markers = markers.to_vec();
    wanted_markers.sort();
    wanted_markers.dedup();
    if target.role == role && target.markers == wanted_markers {
        return Ok(None);
    }
    let mut by_id: Vec<&murmur::Member> = members.iter().collect();
    by_id.sort_by_key(|m| m.id);
    let role_after = |m: &murmur::Member| if m.id == target.id { role } else { m.role };
    let now: Vec<&murmur::Member> = by_id.iter().copied().filter(|m| m.voter).collect();
    let mut next: Vec<&murmur::Member> =
        now.iter().copied().filter(|m| role_after(m) != murmur::Role::Learner).collect();
    for wanted in [murmur::Role::Voter, murmur::Role::Auto] {
        let mut pool: Vec<&murmur::Member> = by_id
            .iter()
            .copied()
            .filter(|m| role_after(m) == wanted && m.live && !next.iter().any(|v| v.id == m.id))
            .collect();
        while next.len() < seats && !pool.is_empty() {
            let held = |zone: &str| next.iter().filter(|v| v.zone == zone).count();
            let i = (0..pool.len()).min_by_key(|&i| held(&pool[i].zone)).expect("not empty");
            next.push(pool.remove(i));
        }
    }
    let names = |set: &[&murmur::Member]| set.iter().map(|m| format!("{}/{}", m.name, m.zone)).collect::<Vec<_>>();
    if next.len() < now.len() && next.len() < seats {
        return Err(format!(
            "refused: {name} as {role} would leave {} voter(s) ({}) where {} are configured and {} hold a seat now; \
             first make another live member voter or auto, so that it can take the seat",
            next.len(),
            names(&next).join(", "),
            seats,
            now.len()
        ));
    }
    let zones = |set: &[&murmur::Member]| weak_zones(&set.iter().map(|m| m.zone.as_str()).collect::<Vec<_>>());
    let (weak_now, weak_next) = (zones(&now), zones(&next));
    if weak_now.is_empty() && !weak_next.is_empty() {
        return Err(format!(
            "refused: {name} as {role} would leave the voters {} spread so that losing zone {} takes the majority",
            names(&next).join(", "),
            weak_next.join(", ")
        ));
    }
    Ok(Some(next.iter().map(|m| m.name.clone()).collect()))
}

/// `oy grant --apply`, at the running hub: the role change checked (`check_grant`, on a member list after a read
/// barrier) and handed to Murmur, which checks the operator's signature, this mesh and the member's key and name at
/// the leader and writes it to the log; then it waits (up to 30 s) until the member has its role and the seats are
/// as expected. The same change again is done already.
async fn apply_grant(store: &crate::murmur::Store, text: &str) -> io::Result<String> {
    let authorization = murmur::Authorization::from_text(text)?;
    let grant: murmur::Grant = postcard::from_bytes(&authorization.grant)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("not a role change: {e}")))?;
    if grant.mesh != store.mesh {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("the role change is for mesh {:?}, this is {:?}", grant.mesh, store.mesh),
        ));
    }
    if !grant.via.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "a join authorization, not a role change: sign one with `oy grant NODE ROLE` (no --via)",
        ));
    }
    let node = &store.handle;
    node.read_barrier().await?;
    let voters = match check_grant(&node.members(), store.voters, &grant.name, grant.role, &grant.markers) {
        Err(why) => return Err(io::Error::new(ErrorKind::PermissionDenied, why)),
        // The same role: nothing changes, but on the member itself Murmur keeps the authorization to show in its
        // certificate from its next start on (`[cluster] verify`): how a node that joined before gets one.
        Ok(None) => {
            node.apply_grant(&authorization).await?;
            return Ok(format!("ok: {} is {} already; on that node its authorization is kept", grant.name, grant.role));
        }
        Ok(Some(voters)) => voters,
    };
    node.apply_grant(&authorization).await?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let members = node.members();
        let mut now: Vec<String> = members.iter().filter(|m| m.voter).map(|m| m.name.clone()).collect();
        let mut wanted = voters.clone();
        now.sort();
        wanted.sort();
        let role = members.iter().find(|m| m.name == grant.name).map(|m| m.role);
        if role == Some(grant.role) && now == wanted {
            return Ok(format!("ok: {} is {}; voters {}", grant.name, grant.role, now.join(", ")));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(format!(
                "ok: applied ({} is {}); voters {} so far, expected {} (the leader fills seats within seconds: \
                 check `oy status --json`)",
                grant.name,
                role.map_or("?".into(), |r| r.to_string()),
                now.join(", "),
                wanted.join(", ")
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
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
    pub async fn serve(&self, hub: &Arc<Hub>) -> io::Result<()> {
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
                // A role change carries its authorization (~10 KB of text).
                (&mut socket).take(64 * 1024).read_to_end(&mut bytes),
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
                             voters and the leader answer, or remove it on the hub that leads with `oy remove {}`",
                            store.node_id()
                        ),
                    )
                }),
                ["remove", name] => remove_named(store, name, false).await,
                ["remove", name, ACCEPT_LOSS] => remove_named(store, name, true).await,
                ["remove-id", id, generation] | ["remove-id", id, generation, ACCEPT_LOSS] => {
                    match (id.parse::<u64>(), generation.parse::<u64>()) {
                        (Ok(id), Ok(generation)) => remove_id(store, id, generation, None, cmd.len() == 4).await,
                        _ => Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!("not a member id and generation: {id} {generation}"),
                        )),
                    }
                }
                ["status"] => self.status(hub, store).await.map(|v| v.to_string()),
                // Before a planned stop (`oy leader-handoff`; also on SIGTERM): leadership to another voter.
                ["leader-handoff"] => hand_off_leadership(store).await,
                // The apps of the configuration file again (`oy reload`): the digest of what it serves now.
                ["reload"] => hub.reload_apps().await.map_err(io::Error::other),
                // A rules file into an app's name rules (`oy names import FILE`), read by the hub: the same user.
                ["names-import", path, app] => import_name_rules(hub, path, app).await,
                // A check's result for the admin page's Problems (`oy report`): this node's, or `node`'s.
                ["report", name, result, node, reason] => report(hub, store, name, result, node, reason).await,
                // Every vault of a test network's app deleted (`oy vault reset`).
                ["vault-reset", app] => hub.reset_vaults(app).await,
                // Before a release that does not know them: what waits of messages to several accounts made ordinary
                // envelopes (`oy group-send-back`).
                ["group-send-back"] => hub.go_back().await,
                // Where the envelopes that wait lie here (yo_store.rs).
                ["yo-store"] => store.yo_store().map(|state| state.says()),
                ["yo-store", "on"] => match hub.blocking(|hub| hub.db.yo_store_known()).await {
                    Ok(Ok(true)) => store.yo_store_on().await,
                    Ok(Ok(false)) => Err(io::Error::other(
                        "not yet: a hub of the mesh runs a release before this one, or was not heard for 3 hours",
                    )),
                    _ => Err(io::Error::other("this node's databases could not be read")),
                },
                ["yo-store", "off"] => store.yo_store_off().await,
                // An operator's role change (`oy grant --apply`), checked here and at the leader.
                ["grant", text] => apply_grant(store, text).await,
                // The services of the mesh (`oy service …`, spec 4.5).
                ["service", rest @ ..] => match hub.services.get() {
                    Some(services) => services.admin(rest).await,
                    None => Err(io::Error::other("this hub runs no services (it is not serving yet)")),
                },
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

    async fn status(&self, hub: &Arc<Hub>, store: &crate::murmur::Store) -> io::Result<Value> {
        let node = &store.handle;
        let members = node.members();
        // A node removed from the mesh is in no member list of its own any more: its own name, while it hands over.
        let (my_name, my_zone, my_generation) = match members.iter().find(|m| m.id == node.id()) {
            Some(me) => (me.name.clone(), me.zone.clone(), Some(me.generation.to_string())),
            None => (store.node_id().to_owned(), String::new(), None),
        };
        // Rows a removed or leaving node still has to hand over (none: no handover under way).
        let handover_pending = node.handover_pending().await;
        let sync = store.sync_progress();
        let (done, committed) = (sync.applied, sync.leader_committed);
        let barrier =
            store.last_barrier_failure().map(|(why, ago)| json!({"reason": why, "ago_ms": ago.as_millis() as u64}));
        // Safe to stop every node and update (Murmur's `upgrade_blockers`: no retired member, no recent removal or
        // join, ...). It asks the leader first (a read barrier), so it can say "not safe" because nobody answers.
        // Beside it how long the leader takes to answer this node now, on the connection its writes go by: `lag` and
        // `serving` go by what the leader sends here, and stay good when nothing gets through to it. None: no answer.
        let limit = std::time::Duration::from_secs(8);
        let asked = std::time::Instant::now();
        let leader =
            async { tokio::time::timeout(limit, node.read_barrier()).await.ok()?.ok().map(|_| asked.elapsed()) };
        let (leader_answers, blockers) = tokio::join!(leader, tokio::time::timeout(limit, node.upgrade_blockers()));
        // After the leader's answer: what is read here is no older than it.
        let (dir, me) = (self.dir().to_owned(), node.id());
        let here = Here::of(hub, dir, me).await?;
        let role = match node.leader() == Some(me) {
            true => "leader",
            false if here.voter => "follower",
            false => "learner",
        };
        let upgrade = match blockers {
            Ok(Ok(blockers)) => json!({"safe": blockers.is_empty(), "blockers": blockers}),
            Ok(Err(e)) => json!({"safe": false, "blockers": [format!("cannot tell: {e}")]}),
            Err(_) => json!({"safe": false, "blockers": ["cannot tell: no answer within 8 s"]}),
        };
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
        let group_send = group_send_status(hub, store).await?;
        // Every table as murmur.toml makes it and where it lives here, one line each; what does not fit says so.
        let tables: Vec<String> = node.tables().map(|t| t.iter().map(|t| t.line()).collect()).unwrap_or_default();
        let mut status = json!({
            "id": my_name, "member_id": node.id().to_string(), "generation": my_generation, "zone": my_zone, "role": role, "members": members,
            "key_id": murmur::key_id_hex(&contact.key), "addr": contact.addr, "trust": trust,
            "leaving": node.leaving(), "handover_pending": handover_pending,
            "lag": sync.behind, "sync": {"done": done, "total": committed.max(done)},
            "leader_heard_ms": sync.leader_heard.map(|d| d.as_millis() as u64),
            "leader_answers_ms": leader_answers.map(|d| d.as_millis() as u64),
            "serving": serving.serving, "stale_reason": serving.stale_reason, "seats": seats, "tables": tables,
            "read_barrier_failed": barrier, "upgrade": upgrade,
            // Members' words that did not check (Murmur's `[cluster] verify`): taken with "warn", refused with "enforce".
            "verify_warnings": node.verify_warnings(),
            "verify": if node.verify_enforced() { "enforce" } else { "warn" },
            "pending_parity_copies": here.pending,
            "media": {"starts_in": 0, "done": here.media - here.distributing, "total": here.media},
            "apps": here.apps,
            // This node's number (the lowest ten bits of its inbox ids) and every number the mesh gave out, for good.
            "number": store.node_tag,
            // None when it cannot be read: `oy-deploy add` then refuses a node of a free name.
            "numbers": here.numbers,
            "yo_store": store.yo_store()?.json()
        });
        if let Some(group_send) = group_send {
            status["group_send"] = group_send;
        }
        Ok(status)
    }
}

/// Messages to several accounts (spec 3.4), once they are configured or were at any node; none in a mesh that never had
/// them, which is asked nothing. Whether an app's are taken (`on`; `configured`: they are or may be any moment), whom that
/// waits for (`waits_for`) and the same in words (`says`); the rows each node holds that wait (null: it does not say),
/// those kept for devices on an app that cannot read them, and the bodies here. A node goes back to a release before only
/// once none of the first wait anywhere; it leaves the kept ones where they are.
async fn group_send_status(hub: &Arc<Hub>, store: &crate::murmur::Store) -> io::Result<Option<Value>> {
    if !store.looks() {
        return Ok(None);
    }
    let read = hub.blocking(|hub| Ok::<_, rusqlite::Error>((hub.db.group_send_on()?, hub.db.group_send_waits()?)));
    let read = read.await.map_err(|_| io::Error::other("this node's databases could not be read"))?;
    let (all, waits) = read.map_err(io::Error::other)?;
    let back = store.sharing.going_back();
    let configured = !back && hub.apps().iter().any(|app| app.config.group_send.is_some());
    let on = configured && all;
    let says = if back {
        "group sending is off until this node starts again (oy group-send-back)".to_owned()
    } else if !waits.is_empty() {
        let names: Vec<String> = waits.iter().map(|(node, why)| format!("{node} ({why})")).collect();
        format!("group sending waits for {}", names.join(", "))
    } else if on {
        "group sending is on".to_owned()
    } else {
        "group sending is off: no app here has the section".to_owned()
    };
    let waits: Vec<Value> = waits.iter().map(|(node, why)| json!({"node": node, "why": why})).collect();
    let left = store.shared_left().await;
    let remains = store.remains().map_err(io::Error::other)?;
    let remains = json!({"waiting": remains.waiting, "deleted": remains.deleted, "hours": remains.hours});
    Ok(Some(json!({"says": says, "on": on, "configured": configured, "waits_for": waits,
        "rows": left.rows, "kept": left.kept, "bodies": left.bodies, "remains": remains})))
}

/// What `oy status` reads from this node's databases.
struct Here {
    voter: bool,
    pending: u64,
    media: u64,
    distributing: u64,
    apps: Value,
    numbers: Option<Vec<Value>>,
}

impl Here {
    /// Read on a blocking thread: it counts every photo's row and waits for a lock Murmur holds, and the hub's runtime,
    /// one thread on a server with one CPU, serves meanwhile.
    async fn of(hub: &Arc<Hub>, dir: PathBuf, me: u64) -> io::Result<Self> {
        let read = hub.blocking(move |hub| Self::read(hub, &dir, me)).await;
        read.unwrap_or_else(|_| Err(io::Error::other("this node's databases could not be read")))
    }

    fn read(hub: &Hub, dir: &Path, me: u64) -> io::Result<Self> {
        let read_db = |name| {
            let db = Connection::open_with_flags(dir.join(name), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(io::Error::other)?;
            // Murmur writes these meanwhile: wait for it a little instead of failing with "database is locked".
            db.busy_timeout(std::time::Duration::from_secs(2)).map_err(io::Error::other)?;
            Ok::<_, io::Error>(db)
        };
        // Raft IDs are unsigned 64-bit values. Decode the persisted voter sets without SQLite's numeric coercion.
        let membership: Option<Vec<u8>> = read_db("synchronized.db")?
            .query_row("SELECT value FROM raft_meta WHERE key='members'", [], |r| r.get(0))
            .optional()
            .map_err(io::Error::other)?;
        let voter = match membership {
            Some(bytes) => {
                let value: Value = serde_json::from_slice(&bytes)?;
                let configs: Vec<Vec<u64>> = serde_json::from_value(value["membership"]["configs"].clone())?;
                configs.iter().any(|ids| ids.contains(&me))
            }
            None => false,
        };
        // spread has one queued parity job per record. Include outstanding media tombstones in both counts.
        let (pending, media, distributing) = read_db("stray.db")?
            .query_row(
                "SELECT (SELECT count(*) FROM spread), count(*), count(spread.slot)
             FROM records LEFT JOIN spread USING(slot)
             WHERE records.id >= 'message_blob' || char(0) AND records.id < 'message_blob' || char(1)
               AND (records.deleted IS NULL OR spread.slot IS NOT NULL)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(io::Error::other)?;
        let numbers = hub.db.node_numbers().ok().map(|rows| {
            rows.into_iter()
                .map(|(number, node, member)| json!({"number": number, "node": node, "member": member}))
                .collect()
        });
        Ok(Here { voter, pending, media, distributing, apps: apps_status(hub), numbers })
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

/// `oy leader-handoff`, and the hub's stop on SIGTERM: this hub's node, if it leads, hands leadership to the voter
/// that has every entry and answers fastest, and returns once that one leads and this one follows it (Murmur's
/// `hand_off_leadership`, at most `HANDOFF_ON_STOP`, 3 s), so that a restart that follows takes no election: the
/// others write on. A hub that does not lead has nothing to hand over.
pub(crate) async fn hand_off_leadership(store: &crate::murmur::Store) -> io::Result<String> {
    let started = std::time::Instant::now();
    match store.handle.hand_off_leadership(murmur::HANDOFF_ON_STOP).await? {
        None => Ok("ok: not the leader, nothing to hand over".into()),
        Some(to) => {
            let name = store.handle.members().into_iter().find(|m| m.id == to).map(|m| m.name);
            Ok(format!(
                "ok: leadership handed to {} in {} ms",
                name.unwrap_or_else(|| format!("{to:x}")),
                started.elapsed().as_millis()
            ))
        }
    }
}

/// `oy remove NAME`: the member this node knows by that name, removed by its id and generation (`remove_id`): a
/// repeat after an unknown outcome acts on that admission only, never on another node that took the name meanwhile,
/// nor on the same id admitted again.
async fn remove_named(store: &crate::murmur::Store, name: &str, accept_loss: bool) -> io::Result<String> {
    let Some(member) = store.handle.members().into_iter().find(|m| m.name == name) else {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("no member named {name} (removed already, or never one): `oy status --json` lists them"),
        ));
    };
    remove_id(store, member.id, member.generation, Some(name), accept_loss).await
}

/// Whether `member` answers, asked now: its own word, not when it was last heard. Two tries of 3 s.
async fn answers(store: &crate::murmur::Store, member: &str) -> bool {
    for _ in 0..2 {
        let only = [member];
        let asked = store.handle.query_stray("message", "0", &[], "id", 1, &only);
        let page = tokio::time::timeout(std::time::Duration::from_secs(3), asked).await;
        if page.is_ok_and(|page| page.is_ok_and(|page| page.complete)) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    false
}

/// The level `member` says (`node_feature`), if it said one within 3 hours.
fn level(store: &crate::murmur::Store, member: &::murmur::Member) -> io::Result<Option<i64>> {
    let since = crate::now_ms().saturating_sub(3 * 3_600_000) as i64;
    let sql = "SELECT max(fetch_all) FROM node_feature WHERE node=?1 AND member=?2 AND at>=?3";
    let said = rusqlite::params![member.name, member.id.to_string(), since];
    store.read().and_then(|conn| conn.query_row(sql, said, |r| r.get(0))).map_err(io::Error::other)
}

/// Asked before anything is begun: Murmur has a member that answers hand over what it holds, and takes one that does
/// not out all the same, with whatever only it held. That is the operator's to say, for each such remove, also for one
/// begun before that broke off.
async fn may_remove(store: &crate::murmur::Store, member: &::murmur::Member, accept_loss: bool) -> io::Result<()> {
    if member.id == store.handle.id() {
        return Err(io::Error::other(format!(
            "{} is this hub itself, nothing done: `oy leave` here, which hands everything over, or remove it on the hub \
             that leads",
            member.name
        )));
    }
    let (id, name) = (member.id.to_string(), &member.name);
    if !member.live || !answers(store, &id).await {
        if accept_loss {
            return Ok(());
        }
        return Err(io::Error::new(
            ErrorKind::NotConnected,
            format!(
                "{name} does not answer, nothing done. Removed so, whatever only it holds is lost for good: Yos (ordinary \
                 ones too), photos and files it took and no other hub has a copy of yet. Start it and remove it again: \
                 it then hands them over first. Only if it never comes back: `oy remove --id {id} --generation {} \
                 {ACCEPT_LOSS}`",
                member.generation
            ),
        ));
    }
    // Rows of messages to several accounts, deleted ones too, that a release before cannot hand over: its remove would
    // begin, fail after a minute each time, and hold up `oy status` meanwhile. What lies there cannot be asked: with the
    // tables still in its file it would answer, and it does not count what is deleted. Its release can be told: each says
    // its level at every start, before it serves, and every hour (`Db::note_features`). Not told is not known: refused.
    if store.had_group_messages() {
        store.fresh().await.map_err(io::Error::other)?;
        let why = match level(store, member)? {
            Some(level) if level >= crate::db::LEVEL_GROUP_SEND => None,
            Some(_) => Some("runs a release that does not know group messages"),
            None => Some("has not said yet which release it runs (it does within a minute of its start)"),
        };
        if let Some(why) = why {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                format!(
                    "{name} {why}, nothing done. This mesh has had some, and rows of them, deleted ones too, may still lie \
                     there, which a release before could not hand over. Put this release on {name} (with the group_send \
                     section in its hub.toml or without) and remove it then: it hands everything over and nothing is lost"
                ),
            ));
        }
    }
    // The leader has it hand over, by its own connection, and takes one it does not reach out as it is: so what this node
    // sees of it counts only where this node leads. The operator's word changes nothing here: it answers.
    let leader = store.handle.leader().filter(|leader| *leader != store.handle.id());
    let Some(leader) = leader else { return Ok(()) };
    let leads = store.handle.members().into_iter().find(|m| m.id == leader).map_or(leader.to_string(), |m| m.name);
    let how = match leader == member.id {
        true => format!("run `oy leader-handoff` on {name}, then this on the hub that leads then"),
        false => format!("run this on {leads}, or `oy leader-handoff` there and then this on the hub that leads"),
    };
    Err(io::Error::other(format!(
        "{leads} leads the mesh, nothing done: only the hub that leads can tell whether {name} hands over what it holds; {how}"
    )))
}

/// `oy remove --id ID --generation G`, and `remove_named`'s step: Murmur's `remove_id`, the safe repeat. Its answer
/// names the member id and generation; an unknown outcome (`TimedOut`: it may have been removed) says to repeat with
/// them. A repeat for an admission that is no member any more (Murmur refuses a remove that names no member) is done.
async fn remove_id(
    store: &crate::murmur::Store,
    id: u64,
    generation: u64,
    name: Option<&str>,
    accept_loss: bool,
) -> io::Result<String> {
    let what = match name {
        Some(name) => format!("{name} (member id {id}, generation {generation})"),
        None => format!("member id {id}, generation {generation}"),
    };
    let find = || store.handle.members().into_iter().find(|m| m.id == id && m.generation == generation);
    if let Some(member) = find() {
        may_remove(store, &member, accept_loss).await?;
    }
    let listed = || find().is_some();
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

#[cfg(test)]
mod tests {
    use super::*;
    use murmur::Role::{Auto, Learner, Voter};

    fn member(id: u64, name: &str, zone: &str, role: murmur::Role, voter: bool) -> murmur::Member {
        murmur::Member {
            id,
            name: name.into(),
            zone: zone.into(),
            live: true,
            generation: 0,
            retired: false,
            role,
            markers: Vec::new(),
            voter,
        }
    }

    /// `oy status` waits for a lock on a node's database without holding the hub, one thread on a server with one CPU.
    #[tokio::test(flavor = "current_thread")]
    async fn a_status_does_not_hold_the_hub_while_it_waits() {
        let hub = Hub::new(crate::config::Config::for_tests(), Arc::new(crate::push::Recorder::default())).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let raft = Connection::open(dir.path().join("synchronized.db")).unwrap();
        raft.execute_batch("CREATE TABLE raft_meta(key, value)").unwrap();
        let members = json!({"membership": {"configs": [[7, u64::MAX]]}}).to_string().into_bytes();
        raft.execute("INSERT INTO raft_meta VALUES ('members', ?1)", [members]).unwrap();
        let stray = Connection::open(dir.path().join("stray.db")).unwrap();
        stray
            .execute_batch(
                "CREATE TABLE records(slot, id, deleted); CREATE TABLE spread(slot);
                 INSERT INTO records VALUES (1, 'message_blob' || char(0) || 'a', NULL); INSERT INTO spread VALUES (1);
                 BEGIN EXCLUSIVE",
            )
            .unwrap();
        // Given back by the hub's own thread: held by the status, it never is.
        tokio::spawn(async move { stray.execute_batch("COMMIT").unwrap() });
        let here = Here::of(&hub, dir.path().to_owned(), u64::MAX).await.expect("the lock was given back meanwhile");
        assert_eq!((here.voter, here.pending, here.media, here.distributing), (true, 1, 1, 1));
    }

    /// Three voters in three zones and a learner in a fourth.
    fn live() -> Vec<murmur::Member> {
        vec![
            member(30, "n-1", "z1", Auto, true),
            member(10, "n-4", "z2", Auto, true),
            member(20, "n-5", "z3", Auto, true),
            member(40, "n-2", "z4", Learner, false),
        ]
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }

    #[test]
    fn a_learner_made_a_voter_waits_for_a_seat_and_takes_the_one_a_demoted_voter_frees() {
        let mut mesh = live();
        // Promoted: the seats are full, nobody is pushed out.
        let after = check_grant(&mesh, 3, "n-2", Voter, &[]).unwrap().unwrap();
        assert_eq!(sorted(after), ["n-1", "n-4", "n-5"]);
        mesh[3].role = Voter;
        // The swap: n-1's seat goes to n-2, three voters in three zones.
        let after = check_grant(&mesh, 3, "n-1", Learner, &[]).unwrap().unwrap();
        assert_eq!(sorted(after), ["n-2", "n-4", "n-5"]);
    }

    #[test]
    fn a_demotion_nobody_can_take_the_seat_of_is_refused() {
        // n-2 is still a learner: demoting n-1 would leave two voters of three configured.
        let why = check_grant(&live(), 3, "n-1", Learner, &[]).unwrap_err();
        assert!(why.contains("would leave 2 voter(s)") && why.contains("3 are configured"), "{why}");
        // A member that could take it but is down does not count.
        let mut mesh = live();
        mesh[3].role = Voter;
        mesh[3].live = false;
        assert!(check_grant(&mesh, 3, "n-1", Learner, &[]).is_err());
    }

    #[test]
    fn a_change_that_puts_two_seats_in_one_zone_is_refused() {
        let mut mesh = live();
        // The only member to take n-1's seat is in z2, where n-4 votes already.
        mesh[3] = member(40, "n-6", "z2", Voter, false);
        let why = check_grant(&mesh, 3, "n-1", Learner, &[]).unwrap_err();
        assert!(why.contains("losing zone z2"), "{why}");
    }

    #[test]
    fn the_seat_goes_to_a_voter_before_an_auto_member_and_to_a_zone_without_a_seat() {
        let mut mesh = live();
        mesh[3].role = Auto;
        mesh.push(member(50, "n-3", "z2", Voter, false));
        mesh.push(member(5, "n-0", "z4", Voter, false));
        // n-0 and n-3 are both `voter`; n-0's zone has no seat: it gets n-1's.
        let after = check_grant(&mesh, 3, "n-1", Learner, &[]).unwrap().unwrap();
        assert_eq!(sorted(after), ["n-0", "n-4", "n-5"]);
    }

    #[test]
    fn the_same_role_again_is_done_and_unknown_or_retired_members_are_refused() {
        let mut mesh = live();
        assert_eq!(check_grant(&mesh, 3, "n-2", Learner, &[]), Ok(None));
        assert_eq!(check_grant(&mesh, 3, "n-1", Auto, &[]), Ok(None));
        // Other markers are a change.
        assert!(check_grant(&mesh, 3, "n-2", Learner, &["backup".into()]).unwrap().is_some());
        assert!(check_grant(&mesh, 3, "n-9", Voter, &[]).unwrap_err().contains("no member named n-9"));
        mesh[3].retired = true;
        assert!(check_grant(&mesh, 3, "n-2", Voter, &[]).unwrap_err().contains("retired"));
    }

    #[test]
    fn a_mesh_short_of_seats_may_change_as_long_as_it_keeps_what_it_has() {
        // Two voters of three configured, no other member: a demotion would take one more away.
        let mesh = vec![member(1, "a", "x", Auto, true), member(2, "b", "y", Auto, true)];
        assert!(check_grant(&mesh, 3, "a", Learner, &[]).is_err());
        // A learner made a voter takes the free seat.
        let mut mesh = mesh;
        mesh.push(member(3, "c", "z", Learner, false));
        assert_eq!(sorted(check_grant(&mesh, 3, "c", Voter, &[]).unwrap().unwrap()), ["a", "b", "c"]);
    }

    #[test]
    fn weak_zones_are_murmurs() {
        assert!(weak_zones(&["a", "b", "c"]).is_empty());
        assert_eq!(weak_zones(&["a", "a", "b"]), ["a"]);
        assert_eq!(weak_zones(&["a"]), ["a"]);
        assert_eq!(weak_zones(&["a", "b"]), ["a", "b"]);
    }

    #[test]
    fn a_role_change_is_signed_without_via_and_carries_its_role() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("operator.key");
        let pin = murmur::new_operator_key(&file).unwrap();
        let node = "ab".repeat(32);
        let args = |role: &'static str, pin: String| {
            vec![
                "n-2".to_owned(),
                role.to_owned(),
                "--operator-key".into(),
                file.to_str().unwrap().to_owned(),
                "--node-pub".into(),
                node.clone(),
                "--mesh".into(),
                "test".into(),
                "--pin".into(),
                pin,
            ]
        };
        let a = args("voter", pin.clone());
        let text = grant(&a.iter().map(String::as_str).collect::<Vec<_>>()).unwrap();
        let authorization = murmur::Authorization::from_text(&text).unwrap();
        let signed: murmur::Grant = postcard::from_bytes(&authorization.grant).unwrap();
        assert_eq!((signed.name.as_str(), signed.role, signed.mesh.as_str()), ("n-2", Voter, "test"));
        assert!(signed.via.is_empty() && signed.expires > signed.issued && signed.expires - signed.issued == 600);
        // A key the mesh does not pin signs nothing.
        let wrong = args("learner", "00".repeat(32));
        let refused = grant(&wrong.iter().map(String::as_str).collect::<Vec<_>>()).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
        assert!(grant(&["n-2", "boss"]).is_err());
    }
}
