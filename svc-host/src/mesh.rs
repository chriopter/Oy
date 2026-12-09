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

/// No account in `state` yet: linked through this node (`yo signin --link`, its code offered to the mesh), as a new
/// device of the account. Waits until it is.
pub fn link(socket: &Path, yo: &Path, state: &Path) -> Result<(), String> {
    let mut command = Command::new(yo);
    crate::yo::hub_from_oy(&mut command);
    let mut child = command
        .args(["signin", "--link"])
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
    let code = code.ok_or("yo signin --link: no link")?;
    if ask(socket, "POST", "/link", Some(&json!({ "code": code }))).0 != 204 {
        let _ = child.kill();
        return Err("Oy did not take the link".into());
    }
    eprintln!("no account here: waiting to be linked by another instance");
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        return Ok(());
    }
    // Failed after its device was made (the account's secret is here): never a device left behind for good. It
    // goes, then what this try left is set aside, so the next one links anew; a device that cannot go keeps its
    // state here (the next start opens it), never a second one beside it.
    if state.join("account").exists() {
        match own_device(yo, state).and_then(|n| one_shot(yo, state, &["devices", "remove", &n.to_string()])) {
            Ok(_) => {
                let aside = state.with_file_name(format!("account.failed-{}", crate::executor::now()));
                match std::fs::rename(state, &aside) {
                    Ok(()) => eprintln!("a link failed: its device removed, what it left set aside"),
                    Err(e) => eprintln!("a link failed: its device removed, its state not set aside: {e}"),
                }
            }
            Err(why) => eprintln!("a link failed, its device could not go now ({why}): kept for the next start"),
        }
    }
    Err(format!("yo signin --link: {status}"))
}

/// This directory's device number, as the account says (`yo whoami`, no listener running).
fn own_device(yo: &Path, state: &Path) -> Result<u64, String> {
    one_shot(yo, state, &["whoami"])?["device_number"].as_u64().filter(|n| *n > 0).ok_or("no device number".into())
}

/// One `yo` command on `state`'s account, while nothing else has it: its JSON answer, or why not.
fn one_shot(yo: &Path, state: &Path, args: &[&str]) -> Result<Value, String> {
    let mut command = Command::new(yo);
    crate::yo::hub_from_oy(&mut command);
    let out = command
        .args(args)
        .env("YO_STATE", state)
        .env("YO_JSON", "1")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("yo: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let answer = text.lines().last().and_then(|l| serde_json::from_str::<Value>(l).ok()).unwrap_or(Value::Null);
    match out.status.success() {
        true => Ok(answer),
        false => Err(format!("yo {}: {}", args[0], out.status)),
    }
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
        let path = std::env::temp_dir().join(format!("oy-svc-{}-{}.sock", std::process::id(), answers.len()));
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

    /// A `yo` that fails `signin --link` after it made its device (`account` written), knows its number, and notes
    /// what it is asked to remove. `removable`: whether removing works.
    fn fake_yo(dir: &std::path::Path, removable: bool) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("yo");
        let remove = if removable { r#"echo "$3" >> "$YO_STATE/../removed"; echo '{"removed":5}'"# } else { "exit 1" };
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\ncase \"$1 $2\" in\n\"signin --link\") echo '{{\"link\":\"yo-link:x\"}}'; \
                 mkdir -p \"$YO_STATE\"; touch \"$YO_STATE/account\"; sleep 0.2; exit 1;;\n\
                 \"whoami \") echo '{{\"device_number\":5}}';;\n\"devices remove\") {remove};;\nesac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A link that fails once its device is made leaves no device: removed, and its state set aside, so the next try
    /// links anew. One that cannot be removed keeps its state: the next start opens it, no second device.
    #[test]
    fn a_failed_link_leaves_no_device() {
        for removable in [true, false] {
            let dir = std::env::temp_dir().join(format!("svc-link-{}-{removable}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let yo = fake_yo(&dir, removable);
            let (oy, _) = oy(vec!["HTTP/1.1 204 No Content\r\n\r\n"]);
            let state = dir.join("account");
            assert!(super::link(&oy, &yo, &state).is_err());
            let removed = std::fs::read_to_string(dir.join("removed")).unwrap_or_default();
            let aside = std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("account.failed-"));
            match removable {
                true => assert!(removed == "5\n" && aside && !state.exists(), "removed, then set aside"),
                false => assert!(removed.is_empty() && !aside && state.join("account").exists(), "kept"),
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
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
