//! The executor on an Oy mesh (Oy spec 4.5): when Oy runs it (`OY_SVC_SOCKET`), every node runs one, each a linked
//! device of the account. A Yo is answered by the instance that claims it: the claim first, then the script, then the
//! claim marked done, and only then the answer sent, so no Yo is answered twice. An instance without an account links
//! itself through its node, and approves the others'.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// The socket, when Oy runs this executor.
pub fn socket() -> Option<PathBuf> {
    std::env::var_os("OY_SVC_SOCKET").filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// One request (HTTP/1.1, one per connection): the status and the JSON answer.
fn call(socket: &Path, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let mut stream = UnixStream::connect(socket).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(90))).map_err(|e| e.to_string())?;
    let body = body.map(Value::to_string).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: oy\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(format!("{head}{body}").as_bytes()).map_err(|e| e.to_string())?;
    let mut answer = Vec::new();
    stream.take(1 << 20).read_to_end(&mut answer).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&answer);
    let (head, rest) = text.split_once("\r\n\r\n").ok_or("an answer without a head")?;
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or("an answer without a status")?;
    let value = serde_json::from_str(rest.trim()).unwrap_or(Value::Null);
    Ok((status, value))
}

/// `call`, asked again while Oy cannot answer (it restarts, the mesh has no leader).
fn ask(socket: &Path, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    loop {
        match call(socket, method, path, body) {
            Ok((503, _)) | Err(_) => std::thread::sleep(Duration::from_millis(500)),
            Ok(answer) => return answer,
        }
    }
}

/// The claim of a trigger, until it is decided: the round this instance holds, or None (another did it, or it is too
/// old). With what Oy needs to know of it: a Yo's inbox id (`{"inbox": …}`, when `yo listen` knows it: the node it
/// came in at claims it first), or a reminder's occurrence (`{"timer": {"id", "generation"}}`).
pub fn claim_with(socket: &Path, id: &str, trigger: Value) -> Option<i64> {
    let mut body = trigger;
    body["id"] = json!(id);
    loop {
        let (status, answer) = ask(socket, "POST", "/claim", Some(&body));
        match status {
            200 if answer["done"] == true => return None,
            200 => return answer["round"].as_i64(),
            202 => {
                std::thread::sleep(Duration::from_millis(answer["retry_ms"].as_u64().unwrap_or(500).clamp(50, 1000)))
            }
            _ => return None,
        }
    }
}

/// How a Yo's claim went at its first ask (Oy spec 4.5, local first).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum First {
    /// It came in at this node: answered at once, its answer starting before this time (ms), its claim and done
    /// written after (`done_local`).
    Local(i64),
    /// This instance holds this round of it.
    Round(i64),
    /// Another did it, or it is too old.
    Not,
}

/// Like `claim_first`, but returns `First::Not` immediately on `202` (another live node owns priority) instead of
/// polling: for a rate-limited drop and for a probe, so followers never tie up workers waiting on the origin.
pub fn try_claim(socket: &Path, id: &str, inbox: Option<u64>) -> First {
    let body = match inbox {
        Some(inbox) => json!({ "id": id, "inbox": inbox, "local": true }),
        None => json!({ "id": id }),
    };
    let (status, answer) = ask(socket, "POST", "/claim", Some(&body));
    match status {
        200 if answer["local"] == true => answer["by"].as_i64().map_or(First::Not, First::Local),
        200 if answer["done"] == true => First::Not,
        200 => answer["round"].as_i64().map_or(First::Not, First::Round),
        _ => First::Not,
    }
}

/// A Yo's claim, asked to answer it at once if this node may (`local`): Oy says so only to the node it came in at,
/// while every node of the mesh waits for that (spec 4.5). Else as `claim_with`.
pub fn claim_first(socket: &Path, id: &str, inbox: u64) -> First {
    let body = json!({ "id": id, "inbox": inbox, "local": true });
    loop {
        let (status, answer) = ask(socket, "POST", "/claim", Some(&body));
        match status {
            200 if answer["local"] == true => return answer["by"].as_i64().map_or(First::Not, First::Local),
            200 if answer["done"] == true => return First::Not,
            200 => return answer["round"].as_i64().map_or(First::Not, First::Round),
            202 => {
                std::thread::sleep(Duration::from_millis(answer["retry_ms"].as_u64().unwrap_or(500).clamp(50, 1000)))
            }
            _ => return First::Not,
        }
    }
}

/// The time (ms) a Yo came in at its node, from its inbox id (Oy's `db::inbox`: the time in its upper bits).
pub fn inbox_ms(inbox: u64) -> i64 {
    const EPOCH_50US: u64 = 1_767_225_600 * 20_000;
    (((inbox >> 10) >> 4) + EPOCH_50US) as i64 / 20
}

/// Runs `work` while the claim's round is renewed every 10 s (Oy holds a claim 30 s without a renewal).
pub fn renewing<T>(socket: &Path, id: &str, round: i64, work: impl FnOnce() -> T) -> T {
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(Duration::from_secs(10)) {
                if ask(socket, "POST", "/claim/renew", Some(&json!({ "id": id, "round": round }))).0 == 409 {
                    return; // taken over: its done will say so
                }
            }
        });
        let out = work();
        drop(stop);
        out
    })
}

/// The claim marked done before the answer goes: false when another instance's round took it over.
pub fn done(socket: &Path, id: &str, round: i64) -> bool {
    done_with(socket, id, round, json!([]))
}

/// `done`, ending or moving timers in the same write (a reminder's own occurrence).
pub fn done_with(socket: &Path, id: &str, round: i64, timers: Value) -> bool {
    ask(socket, "POST", "/claim/done", Some(&json!({ "id": id, "round": round, "timers": timers }))).0 == 204
}

/// What became of a job's done write.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Done {
    /// Done, with all of its changes.
    Committed,
    /// Another instance's round took it over, or its reminder was replaced meanwhile: nothing of it.
    Lost,
    /// A state row moved meanwhile: read again and write again.
    Moved,
    /// Over the service's limits: nothing of it.
    Full,
}

/// The claim marked done with the job's state changes (`{key, value, version}`, a value as JSON text or null) and
/// timer changes, all in one write (Oy spec 4.5): all of it, or nothing.
pub fn done_job(socket: &Path, id: &str, round: i64, state: Vec<Value>, timers: Vec<Value>) -> Done {
    let body = json!({ "id": id, "round": round, "state": state, "timers": timers });
    match ask(socket, "POST", "/claim/done", Some(&body)).0 {
        204 => Done::Committed,
        412 => Done::Moved,
        507 => Done::Full,
        _ => Done::Lost,
    }
}

/// Local first: the claim of a Yo answered at once and its done, with the job's changes, in one write after the
/// answer (Oy spec 4.5). `Lost`: another node claimed it meanwhile.
pub fn done_local(socket: &Path, id: &str, inbox: u64, state: Vec<Value>, timers: Vec<Value>) -> Done {
    let body = json!({ "id": id, "local": true, "inbox": inbox, "state": state, "timers": timers });
    match ask(socket, "POST", "/claim/done", Some(&body)).0 {
        204 => Done::Committed,
        412 => Done::Moved,
        507 => Done::Full,
        _ => Done::Lost,
    }
}

/// A state row (Oy spec 4.5): its value and version (0: never written).
pub fn state(socket: &Path, key: &str) -> (Option<Value>, i64) {
    let (status, answer) = ask(socket, "GET", &format!("/state/{key}"), None);
    let version = answer["version"].as_i64().unwrap_or(0);
    let value = answer["value"].as_str().filter(|_| status == 200).and_then(|v| serde_json::from_str(v).ok());
    (value, version)
}

/// Changes a state row as `change` says, compare and set, again as long as another write comes between: `change`
/// gets the row as it is and answers what it is to be (`Some(None)`: gone) or None (as it is). What it answered last.
pub fn update<T>(
    socket: &Path,
    key: &str,
    mut change: impl FnMut(Option<&Value>) -> (Option<Option<Value>>, T),
) -> Result<T, String> {
    loop {
        let (value, version) = state(socket, key);
        let (new, out) = change(value.as_ref());
        let Some(new) = new else { return Ok(out) };
        if new.is_none() && value.is_none() {
            return Ok(out);
        }
        let body = json!({ "value": new.map(|v| v.to_string()), "version": version });
        match ask(socket, "PUT", &format!("/state/{key}"), Some(&body)).0 {
            200 => return Ok(out),
            409 => continue,
            // Not written (over the service's limits, too large): said, never taken for done.
            status => return Err(format!("the shared state refused {key}: {status}")),
        }
    }
}

/// The keys of state rows that start with `prefix` (at most 1000).
pub fn keys(socket: &Path, prefix: &str) -> Vec<String> {
    let (_, answer) = ask(socket, "GET", &format!("/state?prefix={prefix}"), None);
    answer["keys"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_owned)).collect()
}

/// A timer set (a new occurrence, replacing one of the same id) or removed.
pub fn set_timer(socket: &Path, id: &str, due_ms: i64, data: &str) {
    ask(socket, "PUT", &format!("/timers/{id}"), Some(&json!({ "due": due_ms, "data": data })));
}

pub fn remove_timer(socket: &Path, id: &str) {
    ask(socket, "DELETE", &format!("/timers/{id}"), None);
}

/// The timer occurrences this instance may claim now.
pub fn due(socket: &Path) -> Vec<Value> {
    let (status, answer) = ask(socket, "GET", "/timers/due", None);
    match status {
        200 => answer["timers"].as_array().cloned().unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// A web call's claim, done once: by its job with the job's changes (`done_with`), or after its answer (`done`).
pub struct Claim {
    pub socket: PathBuf,
    pub id: String,
    pub round: i64,
    done: std::sync::Mutex<Option<bool>>,
}

impl Claim {
    pub fn new(socket: &Path, id: &str, round: i64) -> Claim {
        Claim { socket: socket.to_owned(), id: id.to_owned(), round, done: std::sync::Mutex::new(None) }
    }

    /// Done by `write` (the done write itself), unless it was done already: whether it is this round's.
    pub fn done_with(&self, write: impl FnOnce() -> Done) -> bool {
        let mut done = self.done.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *done.get_or_insert_with(|| write() == Done::Committed)
    }

    pub fn done(&self) -> bool {
        self.done_with(|| if done(&self.socket, &self.id, self.round) { Done::Committed } else { Done::Lost })
    }
}

/// Web calls to this service at this node (`/v1/svc/NAME/hook/…`), each answered by `answer` once its claim is done:
/// runs until the process ends.
pub fn hooks(socket: &Path, answer: impl Fn(&Value, &std::sync::Arc<Claim>) -> Value + Send + Sync + 'static) -> ! {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Each call in a thread of its own (a connect page's waits 18 s), 16 at once; more wait at Oy.
    let answer = std::sync::Arc::new(answer);
    let running = std::sync::Arc::new(AtomicUsize::new(0));
    loop {
        if running.load(Ordering::SeqCst) >= 16 {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let (status, call) = ask(socket, "GET", "/hook?wait=20", None);
        let (Some(id), Some(round)) = (call["id"].as_str().filter(|_| status == 200), call["round"].as_i64()) else {
            continue;
        };
        let (id, socket, answer, running) = (id.to_owned(), socket.to_owned(), answer.clone(), running.clone());
        running.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            let claim = std::sync::Arc::new(Claim::new(&socket, &id, round));
            let mut reply = answer(&call, &claim);
            if claim.done() {
                reply["round"] = json!(round);
                ask(&socket, "POST", &format!("/hook/{id}"), Some(&reply));
            }
            running.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Asks Oy to let this instance sleep (spec 4.5): nothing to do, its device `device_id` (hex) to be woken by mail.
/// Whether Oy took it (`204`): it stops this instance soon, and starts it again when something comes.
pub fn sleep(socket: &Path, device_id: &str) -> bool {
    matches!(call(socket, "POST", "/sleep", Some(&json!({ "device_id": device_id }))), Ok((204, _)))
}

/// No account in `state` yet: linked through this node (`yo signin --link --stateless`, its code offered to the
/// mesh), as a new device of the account, stateless from the start (Oy spec 4.3). Waits until it is. A `yo` of
/// before that knows no `--stateless` (a usage error, nothing made) links without it; the start sets it then.
pub fn link(socket: &Path, yo: &Path, state: &Path) -> Result<(), String> {
    match link_with(socket, yo, state, true) {
        Err(why) if why == UNKNOWN => link_with(socket, yo, state, false),
        other => other,
    }
}

/// `yo`'s exit code for a usage error, and what `link_with` says of one to `--stateless` (nothing made).
const USAGE: i32 = 2;
const UNKNOWN: &str = "yo signin --link: --stateless unknown";

fn link_with(socket: &Path, yo: &Path, state: &Path, stateless: bool) -> Result<(), String> {
    let mut command = Command::new(yo);
    crate::yo::hub_from_oy(&mut command);
    command.args(["signin", "--link"]);
    if stateless {
        command.arg("--stateless");
    }
    let mut child = command
        .env("YO_STATE", state)
        .env("YO_JSON", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("yo: {e}"))?;
    let mut out = child.stdout.take().ok_or("yo: no output")?;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while out.read(&mut byte).map_err(|e| e.to_string())? == 1 && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    let code = serde_json::from_slice::<Value>(&line).ok().and_then(|v| v["link"].as_str().map(str::to_owned));
    let Some(code) = code else {
        let status = child.wait().map_err(|e| e.to_string())?;
        return Err(if stateless && status.code() == Some(USAGE) {
            UNKNOWN.into()
        } else {
            "yo signin --link: no link".into()
        });
    };
    if ask(socket, "POST", "/link", Some(&json!({ "code": code }))).0 != 204 {
        let _ = child.kill();
        return Err("Oy did not take the link".into());
    }
    eprintln!("no account here: waiting to be linked by another instance");
    // What it says when it is done: the account as it signed in, its device's number in it.
    let mut rest = String::new();
    let _ = out.read_to_string(&mut rest);
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        let said = rest.lines().rev().find_map(|l| serde_json::from_str::<Value>(l).ok());
        // Up at once, before anything of it can take long: no instance takes it for one that never came up.
        if let Some(device) = said.and_then(|s| s["device_number"].as_u64()).filter(|n| *n > 0) {
            up(socket, device);
        }
        return Ok(());
    }
    // Failed (not stopped by a signal: then its link may be good, and the next start opens it) after its device was
    // made: what it left is set aside, so the next try links anew. A device cannot remove itself (the hub refuses
    // its own number): the instance that approved it noted it (`link:N`), and one that runs removes it once it never
    // came up (`stale_links`), so none is left behind for good.
    if status.code().is_some() && state.join("account").exists() {
        let aside = state.with_file_name(format!("account.failed-{}", crate::executor::now()));
        match std::fs::rename(state, &aside) {
            Ok(()) => eprintln!("a link failed: what it left set aside, its device goes by another instance"),
            // Not aside: without its account file the next start links anew all the same.
            Err(e) => match std::fs::rename(state.join("account"), state.join("account.failed")) {
                Ok(()) => eprintln!("a link failed: its state not set aside ({e}), its account file is"),
                Err(e) => eprintln!("a link failed: its state kept, the next start opens it ({e})"),
            },
        }
    }
    Err(format!("yo signin --link: {status}"))
}

/// Why a one-off `yo` command did not answer: the device is gone for good, or something else (now).
#[derive(Debug, PartialEq)]
pub enum Asked {
    Gone,
    Failed(String),
}

/// This device's number, asked of `yo` itself before its listener has the account.
pub fn own_device(yo: &Path, state: &Path) -> Result<u64, Asked> {
    let mut command = Command::new(yo);
    crate::yo::hub_from_oy(&mut command);
    let out = command
        .args(["whoami"])
        .env("YO_STATE", state)
        .env("YO_JSON", "1")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| Asked::Failed(format!("yo: {e}")))?;
    if out.status.code() == Some(crate::yo::GONE) {
        return Err(Asked::Gone);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let answer = text.lines().last().and_then(|l| serde_json::from_str::<Value>(l).ok()).unwrap_or(Value::Null);
    match (out.status.success(), answer["device_number"].as_u64()) {
        (true, Some(n)) if n > 0 => Ok(n),
        _ => Err(Asked::Failed(format!("yo whoami: {}", out.status))),
    }
}

/// This instance's device, before its listener starts: Oy told which it is (`/instance`), and its note as a device
/// approved for an instance gone (it came up).
pub fn came_up(socket: &Path, yo: &Path, state: &Path) -> Result<u64, Asked> {
    let device = own_device(yo, state)?;
    up(socket, device);
    Ok(device)
}

/// Oy told which device this instance is, and the device marked up for good (`link:N` = "up"): whether the note of
/// its approval came before or comes after, it is never taken for one that never came up.
pub fn up(socket: &Path, device: u64) {
    linked(socket, device);
    let _ = update(socket, &link_key(device), |held| match held {
        Some(v) if v == "up" => (None, ()),
        _ => (Some(Some(json!("up"))), ()),
    });
}

/// The state key of a device an instance approved (`link:N`, its value when): gone once that device runs.
pub fn link_key(device: u64) -> String {
    format!("link:{device}")
}

/// How long a device approved for an instance may take to come up before another instance removes it.
pub const LINK_UP_S: i64 = 15 * 60;

/// The devices of `noted` (`link:N` keys and when each was noted) that never came up, with when: older than
/// `LINK_UP_S`, and never `own` (this instance's device runs).
pub fn stale_links(noted: &[(String, i64)], own: u64, now: i64) -> Vec<(u64, i64)> {
    noted
        .iter()
        .filter(|(_, at)| now - at > LINK_UP_S)
        .filter_map(|(key, at)| Some((key.strip_prefix("link:")?.parse::<u64>().ok()?, *at)))
        .filter(|(n, _)| *n > 0 && *n != own)
        .collect()
}

/// A device that never came up, taken for removal: only while its note is still the one read (`at`), so a device
/// marked up meanwhile is never removed. True: this instance removes it now.
pub fn take_for_removal(socket: &Path, device: u64, at: i64) -> Option<Value> {
    let taking = json!({ "removing": crate::executor::now() });
    update(socket, &link_key(device), |held| match held.and_then(noted_at) {
        Some(read) if read == at => (Some(Some(taking.clone())), true),
        _ => (None, false),
    })
    .ok()
    .filter(|taken| *taken)
    .map(|_| taking)
}

/// Whether the note of `device` is still `taken` (no instance marked it up since): read right before the removal.
pub fn still_taken(socket: &Path, device: u64, taken: &Value) -> bool {
    state(socket, &link_key(device)).0.as_ref() == Some(taken)
}

/// After a removal taken: its note goes (removed), or comes back as it was (not removed now: again later).
pub fn removal_ended(socket: &Path, device: u64, at: i64, taken: &Value, removed: bool) {
    let _ = update(socket, &link_key(device), |held| match held {
        Some(v) if v == taken => (Some(if removed { None } else { Some(json!(at)) }), ()),
        _ => (None, ()),
    });
}

/// When a note was made: its time, or the time its removal was taken (one left so by an instance that stopped
/// counts again once as old).
fn noted_at(held: &Value) -> Option<i64> {
    held.as_i64().or_else(|| held["removing"].as_i64())
}

/// Notes a device approved for an instance (`link:N`, now).
pub fn note_link(socket: &Path, device: u64) {
    let now = crate::executor::now();
    // Only where there is none: a device up already (its instance came first) stays up.
    let _ = update(socket, &link_key(device), |held| match held {
        Some(_) => (None, ()),
        None => (Some(Some(json!(now))), ()),
    });
}

/// Every device noted (`link:N`) and when; one marked up is none.
pub fn noted_links(socket: &Path) -> Vec<(String, i64)> {
    keys(socket, "link:")
        .into_iter()
        .filter_map(|key| Some((key.clone(), noted_at(&state(socket, &key).0?)?)))
        .collect()
}

/// This instance is that device of the account (`oy service list` shows it).
pub fn linked(socket: &Path, device: u64) {
    ask(socket, "POST", "/instance", Some(&json!({ "device": device })));
}

/// Approves, without a tap, the link codes the mesh's other instances offer (Oy spec 4.5): runs until the process ends.
pub fn approve(socket: &Path, approve: impl Fn(&str) -> bool) -> ! {
    loop {
        let (status, answer) = ask(socket, "POST", "/link-approve?wait=20", None);
        if let Some(code) = answer["code"].as_str().filter(|_| status == 200) {
            match approve(code) {
                true => eprintln!("approved a new instance"),
                false => eprintln!("a link was not approved (taken already, or expired)"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use std::io::{Read, Write};

    /// A socket that answers each connection with the next canned answer, and keeps what was asked.
    fn oy(answers: Vec<&'static str>) -> (std::path::PathBuf, std::thread::JoinHandle<Vec<String>>) {
        // One of its own per call: tests run side by side.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("oy-svc-{}-{n}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let asked = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                asked.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                stream.write_all(answer.as_bytes()).unwrap();
            }
            asked
        });
        (path, asked)
    }

    /// A `yo` whose `signin --link` writes its account (its device made), then ends as `how` says: `exit 1`, or
    /// killed by a signal.
    fn fake_yo(dir: &std::path::Path, how: &str) -> std::path::PathBuf {
        let path = dir.join("yo");
        crate::executable(
            &path,
            format!(
                "#!/bin/sh\necho '{{\"link\":\"yo-link:x\"}}'\nmkdir -p \"$YO_STATE\"\ntouch \"$YO_STATE/account\"\n\
                 sleep 0.2\n{how}\n"
            ),
        );
        path
    }

    /// A `yo` that knows no `--stateless` (a usage error) is asked again without it; one that knows it, with it.
    #[test]
    fn a_link_asks_for_stateless_and_does_without_from_a_yo_of_before() {
        for knows in [true, false] {
            let dir = std::env::temp_dir().join(format!("svc-stateless-{}-{knows}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let yo = dir.join("yo");
            let refuse = if knows { "" } else { "[ \"$3\" = --stateless ] && exit 2\n" };
            let script = format!(
                "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/asked\"\n{refuse}echo '{{\"link\":\"yo-link:x\"}}'\n\
                 mkdir -p \"$YO_STATE\"\ntouch \"$YO_STATE/account\"\necho '{{\"device_number\":0}}'\n"
            );
            crate::executable(&yo, script);
            let (oy, _) = oy(vec!["HTTP/1.1 204 No Content\r\n\r\n"]);
            assert_eq!(super::link(&oy, &yo, &dir.join("account")), Ok(()), "knows {knows}");
            let asked = std::fs::read_to_string(dir.join("asked")).unwrap();
            let want = if knows { "signin --link --stateless\n" } else { "signin --link --stateless\nsignin --link\n" };
            assert_eq!(asked, want);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A link that fails once its device is made sets what it left aside: the next start links anew (that device
    /// goes by another instance, `stale_links`). One stopped by a signal may have linked: it is kept.
    #[test]
    fn a_failed_link_is_set_aside_a_stopped_one_kept() {
        for (how, aside) in [("exit 1", true), ("kill -9 $$", false)] {
            let dir = std::env::temp_dir().join(format!("svc-link-{}-{}", std::process::id(), aside));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let yo = fake_yo(&dir, how);
            let (oy, _) = oy(vec!["HTTP/1.1 204 No Content\r\n\r\n"]);
            let state = dir.join("account");
            assert!(super::link(&oy, &yo, &state).is_err());
            let set_aside = std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("account.failed-"));
            assert_eq!((set_aside, state.join("account").exists()), (aside, !aside), "{how}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A device approved for an instance and never come up goes after `LINK_UP_S`; never this instance's own, never
    /// one noted just now, never a key that names no device.
    #[test]
    fn a_device_that_never_came_up_goes_after_a_while() {
        let now = 10_000;
        let noted = [
            ("link:3".to_owned(), now - super::LINK_UP_S - 1),
            ("link:4".to_owned(), now - 10),
            ("link:2".to_owned(), now - super::LINK_UP_S - 100),
            ("link:x".to_owned(), 0),
            ("link:0".to_owned(), 0),
        ];
        assert_eq!(super::stale_links(&noted, 2, now), vec![(3, now - super::LINK_UP_S - 1)]);
    }

    /// A `yo` that answers `whoami` as `answer` says, with exit code `code`.
    fn whoami_yo(dir: &std::path::Path, answer: &str, code: i32) -> std::path::PathBuf {
        let path = dir.join("yo");
        crate::executable(&path, format!("#!/bin/sh\n[ \"$1\" = whoami ] && echo '{answer}'\nexit {code}\n"));
        path
    }

    /// An instance is up as soon as its device is known, before its listener (busy for minutes with a new device's
    /// first round): Oy told which device it is, and the device marked up for good, so no other instance removes it
    /// as one that never came up.
    #[test]
    fn an_instance_is_up_before_its_listener() {
        let dir = std::env::temp_dir().join(format!("svc-up-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let yo = whoami_yo(&dir, r#"{"device_number":5}"#, 0);
        let (oy, asked) = oy(vec![
            "HTTP/1.1 204 No Content\r\n\r\n",
            "HTTP/1.1 200 OK\r\ncontent-length: 29\r\n\r\n{\"value\":\"1700000000\",\"version\":1}",
            "HTTP/1.1 200 OK\r\ncontent-length: 13\r\n\r\n{\"version\":2}",
        ]);
        assert_eq!(super::came_up(&oy, &yo, &dir), Ok(5));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("POST /instance") && asked[0].ends_with(r#"{"device":5}"#), "{}", asked[0]);
        assert!(asked[1].starts_with("GET /state/link:5"), "{}", asked[1]);
        assert!(asked[2].starts_with("PUT /state/link:5") && asked[2].ends_with(r#"{"value":"\"up\"","version":1}"#));
        // A device gone for good says so (`yo` exits 3): its state is set aside, nothing is told.
        let gone = whoami_yo(&dir, r#"{"error":"this device was replaced"}"#, 3);
        assert_eq!(super::own_device(&gone, &dir), Err(super::Asked::Gone));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Marked up before its approval was noted (the approving instance notes it a moment later): the note leaves the
    /// mark as it is, and a device marked up is never among those that never came up.
    #[test]
    fn a_device_marked_up_stays_up_whatever_comes_after() {
        let (oy, asked) =
            oy(vec!["HTTP/1.1 200 OK\r\ncontent-length: 30\r\n\r\n{\"value\":\"\\\"up\\\"\",\"version\":2}"]);
        super::note_link(&oy, 5);
        let asked = asked.join().unwrap();
        assert_eq!(asked.len(), 1, "read, nothing written");
        let (oy, _) = oy_answers(vec![
            r#"{"keys":["link:5","link:6"]}"#.into(),
            r#"{"value":"\"up\"","version":2}"#.into(),
            r#"{"value":"1700000000","version":1}"#.into(),
        ]);
        assert_eq!(super::noted_links(&oy), vec![("link:6".to_owned(), 1_700_000_000)]);
    }

    /// The removal of a device that never came up is taken against the note as it was read: one marked up meanwhile
    /// (its instance came up between the read and the removal) is not taken, nothing written.
    #[test]
    fn a_device_marked_up_meanwhile_is_not_removed() {
        let (oy, asked) = oy_answers(vec![r#"{"value":"\"up\"","version":3}"#.into()]);
        assert!(super::take_for_removal(&oy, 5, 1_700_000_000).is_none());
        assert_eq!(asked.join().unwrap().len(), 1, "read, nothing written");
        let (oy, asked) = oy_answers(vec![r#"{"value":"1700000000","version":1}"#.into(), r#"{"version":2}"#.into()]);
        let taken = super::take_for_removal(&oy, 5, 1_700_000_000).expect("taken");
        assert!(asked.join().unwrap()[1].contains("removing"));
        // Marked up between the take and the removal: no longer taken, the removal is left.
        let (oy, _) = oy_answers(vec![r#"{"value":"\"up\"","version":3}"#.into()]);
        assert!(!super::still_taken(&oy, 5, &taken));
        // A take left by an instance that stopped counts as a note of that time: old again, taken again.
        assert_eq!(super::noted_at(&serde_json::json!({ "removing": 7 })), Some(7));
    }

    /// A link done: the device its `signin` names is up at once (marked, Oy told), before its listener starts.
    #[test]
    fn a_linked_device_is_up_at_once() {
        let dir = std::env::temp_dir().join(format!("svc-linked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let yo = dir.join("yo");
        crate::executable(
            &yo,
            "#!/bin/sh\necho '{\"link\":\"yo-link:x\"}'\nmkdir -p \"$YO_STATE\"\ntouch \"$YO_STATE/account\"\n\
             echo '{\"user\":\"u\",\"username\":\"YoGPT\",\"device_number\":7}'\n",
        );
        let (oy, asked) = oy(vec![
            "HTTP/1.1 204 No Content\r\n\r\n",
            "HTTP/1.1 204 No Content\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\ncontent-length: 13\r\n\r\n{\"version\":0}",
            "HTTP/1.1 200 OK\r\ncontent-length: 13\r\n\r\n{\"version\":1}",
        ]);
        assert_eq!(super::link(&oy, &yo, &dir.join("account")), Ok(()));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("POST /link"), "{}", asked[0]);
        assert!(asked[1].starts_with("POST /instance") && asked[1].ends_with(r#"{"device":7}"#), "{}", asked[1]);
        assert!(asked[3].starts_with("PUT /state/link:7") && asked[3].ends_with(r#"{"value":"\"up\"","version":0}"#));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `oy` answering `200` with each body in turn.
    fn oy_answers(bodies: Vec<String>) -> (std::path::PathBuf, std::thread::JoinHandle<Vec<String>>) {
        let answers: Vec<&'static str> = bodies
            .into_iter()
            .map(|b| &*Box::leak(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{b}", b.len()).into_boxed_str()))
            .collect();
        oy(answers)
    }

    #[test]
    fn a_claim_waits_out_another_s_hold_and_learns_it_was_done() {
        let (path, asked) = oy(vec![
            "HTTP/1.1 202 Accepted\r\ncontent-length: 15\r\n\r\n{\"retry_ms\":50}",
            "HTTP/1.1 409 Conflict\r\ncontent-length: 13\r\n\r\n{\"done\":true}",
        ]);
        assert_eq!(super::claim_with(&path, "ab", json!({ "inbox": 7 })), None);
        let asked = asked.join().unwrap();
        assert!(
            asked[0].starts_with("POST /claim HTTP/1.1")
                && asked[0].ends_with(&json!({"inbox": 7, "id": "ab"}).to_string())
        );
        assert_eq!(asked.len(), 2);
    }

    #[test]
    fn a_held_claim_gives_its_round_and_done_is_204_only() {
        let (path, asked) = oy(vec![
            "HTTP/1.1 200 OK\r\ncontent-length: 26\r\n\r\n{\"round\":2,\"until\":12345}",
            "HTTP/1.1 204 No Content\r\n\r\n",
            "HTTP/1.1 409 Conflict\r\ncontent-length: 13\r\n\r\n{\"lost\":true}",
        ]);
        assert_eq!(super::claim_with(&path, "cd", json!({ "inbox": null })), Some(2));
        assert!(super::done(&path, "cd", 2));
        assert!(!super::done(&path, "cd", 2), "another round took it over: nothing is sent");
        assert!(asked.join().unwrap()[1].contains("\"round\":2"));
    }
}
