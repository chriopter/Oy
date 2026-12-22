//! The account: `yo listen` as a child (the keys and the decryption stay there), commands over its control socket.

use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(180);
const MAX_ANSWER: u64 = 16 * 1024 * 1024;
/// How long what must not go twice is asked after when no answer came (`yo serve` starting again), and how often.
pub const LOST: Duration = Duration::from_secs(20);
const LOST_PAUSE: Duration = Duration::from_millis(250);
/// `Failure::code` of what may have gone or not (as `yo`'s own): never sent again.
pub const UNKNOWN: i32 = 6;

/// Why a command did not work: a class, never an id.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub code: i32,
    pub retryable: bool,
}

pub struct Yo {
    socket: PathBuf,
    timeout: Duration,
    lost: Duration,
    /// Whether the `yo` there carries a command out once for its id: the `yo serve` of one that does gives the id back
    /// with each answer, the listener of one that does not takes no such request. Not known: none sent (`yo serve`),
    /// or tried (a listener).
    ids: AtomicU8,
    /// Through the node's `yo serve` (`YO_SERVE`, its socket): the account's directory there, and what it is told of
    /// the hub (`serve_env`).
    serve: Option<(PathBuf, Value)>,
}

/// The node's `yo serve` (Oy spec 4.5: one process for every service's account), when the pin names its socket.
pub fn serve_socket() -> Option<PathBuf> {
    std::env::var_os("YO_SERVE").filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// What `yo serve` is told of an account's hub: the hub and its pins from this environment (as `yo` would read them),
/// the hub of this node on an Oy mesh (`hub_from_oy`).
fn serve_env() -> Value {
    let mut env = serde_json::Map::new();
    for key in
        ["YO_HUB", "YO_TRUST_ROOTS", "YO_ZK_PARAMS", "YO_OHTTP_KEYS", "YO_SMALL_ENVELOPES", "YO_RECOVERY_LOOKUPS"]
    {
        if let Ok(value) = std::env::var(key) {
            env.insert(key.into(), json!(value));
        }
    }
    if crate::mesh::socket().is_some() && !env.contains_key("YO_HUB") {
        if let Some(hub) = std::env::var("OY_SVC_HUB").ok().filter(|h| !h.is_empty()) {
            env.insert("YO_HUB".into(), json!(hub));
        }
    }
    Value::Object(env)
}

impl Yo {
    pub fn new(state: &Path) -> Yo {
        // Every request says how it listens (`SERVICES_DRAIN`): the first of an account opens it so.
        let drain = std::env::var("SERVICES_DRAIN").is_ok_and(|v| v == "1");
        let serve =
            serve_socket().map(|socket| (socket, json!({ "state": state, "env": serve_env(), "drain": drain })));
        Yo { socket: state.join("control.sock"), timeout: TIMEOUT, lost: LOST, ids: AtomicU8::new(IDS_ASK), serve }
    }

    /// Its commands given up after `timeout` (tests).
    #[cfg(test)]
    pub fn with_timeout(state: &Path, timeout: Duration) -> Yo {
        Yo { timeout, lost: Duration::from_secs(2), serve: None, ..Yo::new(state) }
    }

    /// Whether it goes through the node's `yo serve`.
    pub fn served(&self) -> bool {
        self.serve.is_some()
    }

    /// Its device's id at the hub (hex): Oy wakes it for mail to that device (`/sleep`).
    pub fn device_id(&self) -> Result<String, Failure> {
        self.run(&["whoami"])?["device_id"].as_str().map(str::to_owned).ok_or(Failure { code: 1, retryable: false })
    }

    pub fn send(&self, to: &str) -> Result<(), Failure> {
        self.run(&["send", to]).map(drop)
    }

    pub fn send_picture(&self, to: &str, path: &Path) -> Result<(), Failure> {
        let path = path.to_str().ok_or(Failure { code: 1, retryable: false })?;
        self.run(&["send", to, "--photo", path]).map(drop)
    }

    pub fn send_media(&self, to: &str, reference: &str) -> Result<(), Failure> {
        self.run(&["send", to, "--media", reference]).map(drop)
    }

    pub fn echo_probe(&self, to: &str, token: &str) -> Result<(), Failure> {
        self.run(&["echo-probe", to, token]).map(drop)
    }

    /// Answers a connection event by its code: "connected", "refused" or "ended".
    pub fn answer(&self, to: &str, kind: &str, code: &str) -> Result<(), Failure> {
        self.run(&["service-answer", to, kind, code]).map(drop)
    }

    /// Its own user id and username, and whether it declared itself a bot.
    pub fn whoami(&self) -> Result<(String, String, bool), Failure> {
        let out = self.run(&["whoami"])?;
        let text = |key: &str| out[key].as_str().unwrap_or_default().to_owned();
        Ok((text("user"), text("username"), out["bot"] == true))
    }

    /// The user id of a name; None when nobody has it, or it is the account's own.
    pub fn whois(&self, name: &str) -> Result<Option<String>, Failure> {
        match self.run(&["whois", name]) {
            Ok(out) => Ok(out["user"].as_str().map(str::to_owned)),
            Err(failure) if !failure.retryable => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// Its device number on the account (an instance on an Oy mesh tells Oy which it is).
    pub fn device_number(&self) -> Result<u64, Failure> {
        self.run(&["whoami"])?["device_number"].as_u64().ok_or(Failure { code: 1, retryable: false })
    }

    /// Runs the account stateless from now on (Oy spec 4.3: no friend list, nothing kept per person), for good; at
    /// every start, which drops a list kept from before. A `yo` of before answers it as unknown.
    pub fn stateless(&self) -> Result<(), Failure> {
        self.run(&["stateless", "on"]).map(drop)
    }

    /// Links a new device of the account, without asking anyone (an instance on an Oy mesh, Oy spec 4.5).
    pub fn link_approve(&self, text: &str) -> Result<(), Failure> {
        self.run(&["link-approve", text]).map(drop)
    }

    /// The account's devices, by number.
    pub fn devices(&self) -> Result<Vec<u64>, Failure> {
        let list = self.run(&["devices"])?;
        Ok(list.as_array().into_iter().flatten().filter_map(|d| d["number"].as_u64()).collect())
    }

    /// Removes another device of the account (never its own: the hub refuses that).
    pub fn remove_device(&self, number: u64) -> Result<(), Failure> {
        self.run(&["devices", "remove", &number.to_string()]).map(drop)
    }

    pub fn contacts(&self) -> Result<u64, Failure> {
        Ok(self.run(&["status"])?["contacts"].as_u64().unwrap_or(0))
    }

    /// Leaves every group it is alone in: nobody to answer there.
    pub fn leave_empty_groups(&self, me: &str) -> Result<(), Failure> {
        for group in self.run(&["groups"])?.as_array().into_iter().flatten() {
            let members: Vec<&str> =
                group["members"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            if group["left"] == false && !members.is_empty() && members.iter().all(|m| *m == me) {
                if let Some(id) = group["id"].as_str() {
                    self.run(&["groups", "leave", id])?;
                }
            }
        }
        Ok(())
    }

    fn run(&self, command: &[&str]) -> Result<Value, Failure> {
        // What sends something each time it runs. The rest only reads, sets what is so already the second time, or is
        // refused then (a link used).
        let once = matches!(command[0], "send" | "echo-probe" | "service-answer");
        let answer = match if once {
            self.once(command)
        } else {
            self.exchange(command, self.asks_ids(command)).map_err(|_| false)
        } {
            Ok(answer) => answer,
            Err(true) => {
                eprintln!("yo {}: no answer, it may have gone or not: not again", command[0]);
                return Err(Failure { code: UNKNOWN, retryable: false });
            }
            Err(false) => {
                let lost = json!({ "code": 1, "out": { "error": "no answer from yo listen", "retryable": true } });
                eprintln!("{}", failure_line(command, &lost));
                return Err(Failure { code: 1, retryable: true });
            }
        };
        let code = answer["code"].as_i64().unwrap_or(1) as i32;
        if code == 0 {
            return Ok(answer["out"].clone());
        }
        eprintln!("{}", failure_line(command, &answer));
        Err(Failure { code, retryable: answer["out"]["retryable"] == true })
    }

    /// `whoami` goes with an id, which tells whether the node's `yo serve` knows them before a command needs it.
    fn asks_ids(&self, command: &[&str]) -> Option<&'static str> {
        (self.serve.is_some() && command == ["whoami"]).then_some("ids")
    }

    /// What must not go twice, under an id of its own: with no answer (`yo` ended meanwhile) asked again under that id
    /// for a while, which carries it out once, whatever became of it the first time. Err: nothing there took it
    /// (false), or it may have gone or not (true).
    fn once(&self, command: &[&str]) -> Result<Value, bool> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| false)?;
        let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let started = Instant::now();
        let mut taken = false;
        loop {
            // The `yo serve` there now may be of before ids, unlike the one that gave no answer: asked first.
            if taken && self.serve.is_some() {
                match self.exchange(&["whoami"], Some("ids")) {
                    Ok(_) if self.ids.load(Ordering::SeqCst) != IDS_YES => return Err(true),
                    Ok(_) => {}
                    Err(_) if started.elapsed() >= self.lost => return Err(true),
                    Err(_) => {
                        std::thread::sleep(LOST_PAUSE);
                        continue;
                    }
                }
            }
            let ids = self.ids.load(Ordering::SeqCst);
            match self.exchange(command, (ids != IDS_NO).then_some(id.as_str())) {
                // A listener of before ids: it did nothing.
                Ok(answer) if ids != IDS_NO && self.serve.is_none() && no_ids(&answer) => {
                    self.ids.store(IDS_NO, Ordering::SeqCst);
                    if taken {
                        return Err(true);
                    }
                    continue;
                }
                Ok(answer) => return Ok(answer),
                Err(Lost::Taken) => {
                    taken = true;
                    // Whether it is asked for once only is known of a `yo serve` that said so, and of any listener that
                    // takes an id: one of before ends with none of them, it refuses them.
                    if ids == IDS_NO || (self.serve.is_some() && ids != IDS_YES) {
                        return Err(true);
                    }
                }
                Err(Lost::NotTaken) => {}
            }
            if started.elapsed() >= self.lost {
                return Err(taken);
            }
            std::thread::sleep(LOST_PAUSE);
        }
    }

    fn exchange(&self, command: &[&str], id: Option<&str>) -> Result<Value, Lost> {
        let (socket, request) = match &self.serve {
            Some((socket, account)) => {
                let mut request = account.clone();
                request["command"] = json!(command);
                if let Some(id) = id {
                    request["id"] = json!(id);
                }
                (socket, request)
            }
            None => (&self.socket, id.map_or_else(|| json!(command), |id| json!({ "id": id, "command": command }))),
        };
        let mut stream = UnixStream::connect(socket).map_err(|_| Lost::NotTaken)?;
        let asked = (|| {
            stream.set_read_timeout(Some(self.timeout))?;
            stream.set_write_timeout(Some(self.timeout))?;
            stream.write_all(format!("{request}\n").as_bytes())?;
            let mut line = String::new();
            BufReader::new(stream.take(MAX_ANSWER)).read_line(&mut line)?;
            Ok::<Value, io::Error>(serde_json::from_str(&line)?)
        })();
        let answer = asked.map_err(|_| Lost::Taken)?;
        if self.serve.is_some() && id.is_some() {
            let known = answer["id"].as_str() == id;
            self.ids.store(if known { IDS_YES } else { IDS_ASK }, Ordering::SeqCst);
        }
        Ok(answer)
    }
}

/// `Yo::ids`.
const IDS_ASK: u8 = 0;
const IDS_YES: u8 = 1;
const IDS_NO: u8 = 2;

/// Why no answer came: the command may have been taken, or nobody was there.
enum Lost {
    Taken,
    NotTaken,
}

/// A listener of before ids reads a request with one as none of its commands.
fn no_ids(answer: &Value) -> bool {
    answer["code"] == 2 && answer["out"]["error"].as_str().is_some_and(|e| e.starts_with("not here: "))
}

/// A line of `yo listen` that is no event (`{"error": …, "retryable": …}` before it ends), for the log: its kind,
/// never its own words.
fn listener_line(said: &Value) -> String {
    let line = failure_line(&["listen"], &json!({ "code": 1, "out": said }));
    line.replace("failed (code 1, ", "said (")
}

/// Why a command of `yo listen` failed, for the log: its verb (always one of this file's), code, whether it may be
/// tried again, and the error's kind as a fixed label of the client's errors; never its arguments (who), never the
/// error's own words (they may name a path, a user or a handle): anything not known is "other".
fn failure_line(command: &[&str], answer: &Value) -> String {
    let verb = command.first().copied().unwrap_or("?");
    let error = answer["out"]["error"].as_str().unwrap_or_default();
    let (head, rest) = error.split_once(": ").unwrap_or((error, ""));
    let kind = match head {
        "refused" if (1..=3).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_digit()) => {
            format!("refused {rest}")
        }
        "network" | "refused" | "protocol" | "session" | "save" | "internal" => head.to_owned(),
        "state" | "blocked" | "busy" => head.to_owned(),
        "the phone's clock is off" => "clock".into(),
        "no such account" => "no-account".into(),
        "the group is empty" => "empty-group".into(),
        "the contact must update Yo" => "outdated".into(),
        "identity not confirmed" => "unconfirmed".into(),
        "the account has the most devices" => "device-limit".into(),
        "this device was replaced" => "replaced".into(),
        "no answer from yo listen" => "lost".into(),
        _ => "other".into(),
    };
    let retryable = if answer["out"]["retryable"] == true { ", retryable" } else { "" };
    format!("yo {verb}: failed (code {}, {kind}{retryable})", answer["code"].as_i64().unwrap_or(1))
}

/// On an Oy mesh the hub is this node's (`OY_SVC_HUB`), unless `YO_HUB` says otherwise.
pub fn hub_from_oy(command: &mut Command) {
    if crate::mesh::socket().is_some() && std::env::var_os("YO_HUB").is_none() {
        if let Some(hub) = std::env::var_os("OY_SVC_HUB").filter(|h| !h.is_empty()) {
            command.env("YO_HUB", hub);
        }
    }
}

/// The exit code of `yo` for a device gone for good (removed, replaced, or the name released).
pub const GONE: i32 = 3;

/// `yo listen`, ended with the executor: its own process, or a connection to the node's `yo serve`.
pub enum Listener {
    Child(Child),
    Served(UnixStream),
}

impl Listener {
    /// The account in `state` listened to through the node's `yo serve` (`socket`).
    pub fn serve(socket: &Path, state: &Path, drain_media: bool) -> io::Result<Listener> {
        let mut stream = UnixStream::connect(socket)?;
        let request = json!({ "state": state, "env": serve_env(), "listen": true, "drain": drain_media });
        stream.write_all(format!("{request}\n").as_bytes())?;
        Ok(Listener::Served(stream))
    }

    /// A handle that ends the listening from elsewhere (`stop`): of a connection to `yo serve` only.
    pub fn stopper(&self) -> Option<UnixStream> {
        match self {
            Listener::Served(stream) => stream.try_clone().ok(),
            Listener::Child(_) => None,
        }
    }

    pub fn start(yo: &Path, state: &Path, drain_media: bool) -> io::Result<Listener> {
        let mut command = Command::new(yo);
        hub_from_oy(&mut command);
        command.arg("listen").env("YO_STATE", state).stdin(Stdio::null()).stdout(Stdio::piped());
        if drain_media {
            command.arg("--drain-media");
        }
        command.spawn().map(Listener::Child)
    }

    /// Its events, one by one, until `each` fails or it ends: the exit code (of `yo serve`: its `{"exit": N}`, or 1
    /// when the connection ends without one).
    pub fn events(mut self, mut each: impl FnMut(Value) -> Result<(), i32>) -> i32 {
        let out: Option<Box<dyn Read>> = match &mut self {
            Listener::Child(child) => child.stdout.take().map(|o| Box::new(o) as Box<dyn Read>),
            Listener::Served(stream) => stream.try_clone().ok().map(|s| Box::new(s) as Box<dyn Read>),
        };
        if let Some(out) = out {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                match serde_json::from_str::<Value>(&line) {
                    Ok(event) if event["type"].is_string() => {
                        if let Err(code) = each(event) {
                            return code;
                        }
                    }
                    Ok(end) if end["exit"].is_i64() => return end["exit"].as_i64().unwrap_or(1) as i32,
                    // What it says beside its events (why it stops): into the log, as its commands' failures are.
                    Ok(said) => eprintln!("{}", listener_line(&said)),
                    Err(_) => eprintln!("yo listen: a line that is no JSON ({} bytes)", line.len()),
                }
            }
        }
        match &mut self {
            Listener::Child(child) => child.wait().ok().and_then(|status| status.code()).unwrap_or(1),
            Listener::Served(_) => 1,
        }
    }
}

#[cfg(test)]
mod listening {
    use serde_json::json;

    /// What `yo listen` says beside its events goes to the log by its kind, never its words; its exit code is the end.
    #[test]
    fn a_listener_s_last_words_are_said_and_its_end_is_its_code() {
        let dir = std::env::temp_dir().join(format!("svc-listen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let yo = dir.join("yo");
        crate::executable(
            &yo,
            "#!/bin/sh\necho '{\"type\":\"ready\",\"username\":\"YoGPT\"}'\n\
             echo '{\"error\":\"network: a user 0123 at /x\",\"retryable\":true}'\necho 'not json'\nexit 3\n",
        );
        let listener = super::Listener::start(&yo, &dir, false).unwrap();
        let mut events = Vec::new();
        let code = listener.events(|event| {
            events.push(event);
            Ok(())
        });
        assert_eq!((code, events), (super::GONE, vec![json!({"type": "ready", "username": "YoGPT"})]));
        let said = super::listener_line(&json!({"error": "network: a user 0123 at /x", "retryable": true}));
        assert_eq!(said, "yo listen: said (network, retryable)");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        match self {
            Listener::Child(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            Listener::Served(stream) => drop(stream.shutdown(std::net::Shutdown::Both)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    type Answer = Option<fn(&Value) -> Value>;

    /// A `yo` played on `socket`: what each request gets, none for one it ends with; and what it was asked.
    fn yo(socket: &Path, answers: Vec<Answer>) -> std::thread::JoinHandle<Vec<Value>> {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                if let Some(answer) = answer {
                    (&stream).write_all(format!("{}\n", answer(&request)).as_bytes()).unwrap();
                }
                asked.push(request);
            }
            asked
        })
    }

    fn done(request: &Value) -> Value {
        json!({ "code": 0, "out": { "sent": true }, "id": request["id"] })
    }

    fn of_before(_: &Value) -> Value {
        json!({ "code": 0, "out": { "sent": true } })
    }

    fn refused(_: &Value) -> Value {
        json!({ "code": 2, "out": { "error": "not here: register and listen run on their own", "retryable": false } })
    }

    fn in_dir(name: &str, test: impl FnOnce(&Path)) {
        let dir = std::env::temp_dir().join(format!("svc-yo-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        test(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn served(dir: &Path) -> Yo {
        let serve = Some((dir.join("serve.sock"), json!({ "state": dir })));
        Yo { serve, ..Yo::with_timeout(dir, Duration::from_secs(5)) }
    }

    /// `yo serve` ends with a Yo unanswered: the same id again, once it is known to take ids.
    #[test]
    fn a_yo_without_an_answer_is_asked_after_under_its_id() {
        in_dir("again", |dir| {
            let there = yo(&dir.join("serve.sock"), vec![Some(done), None, Some(done), Some(done)]);
            let yo = served(dir);
            yo.whoami().unwrap();
            assert_eq!(yo.send("finn"), Ok(()));
            let asked = there.join().unwrap();
            assert_eq!(asked[1]["command"], json!(["send", "finn"]));
            assert_eq!(asked[2]["command"], json!(["whoami"]));
            assert_eq!(asked[3], asked[1], "the same id");
            assert!(asked[1]["id"].as_str().is_some_and(|id| id.len() == 32));
        });
    }

    /// One that never gave an id back may send twice: not asked again, nor after another took its place that does not.
    #[test]
    fn a_yo_without_an_answer_is_not_sent_again_where_ids_are_not_known() {
        in_dir("before", |dir| {
            let there = yo(&dir.join("serve.sock"), vec![Some(of_before), None]);
            let yo = served(dir);
            yo.whoami().unwrap();
            assert_eq!(yo.send("finn"), Err(Failure { code: UNKNOWN, retryable: false }));
            there.join().unwrap();
        });
        in_dir("back", |dir| {
            let there = yo(&dir.join("serve.sock"), vec![Some(done), None, Some(of_before)]);
            let yo = served(dir);
            yo.whoami().unwrap();
            assert_eq!(yo.send("finn"), Err(Failure { code: UNKNOWN, retryable: false }));
            there.join().unwrap();
        });
    }

    /// A listener of before ids takes the words alone, once; nobody there at all is a failure to try again later.
    #[test]
    fn a_listener_of_before_is_asked_with_the_words_alone() {
        in_dir("words", |dir| {
            let there = yo(&dir.join("control.sock"), vec![Some(refused), Some(of_before), None]);
            let yo = Yo::with_timeout(dir, Duration::from_secs(5));
            assert_eq!(yo.send("finn"), Ok(()));
            assert_eq!(yo.send("finn"), Err(Failure { code: UNKNOWN, retryable: false }));
            let asked = there.join().unwrap();
            assert!(asked[0]["id"].is_string());
            assert_eq!(asked[1..], [json!(["send", "finn"]), json!(["send", "finn"])]);
        });
        in_dir("nobody", |dir| {
            let yo = Yo::with_timeout(dir, Duration::from_secs(5));
            assert_eq!(yo.send("finn"), Err(Failure { code: 1, retryable: true }));
        });
    }

    #[test]
    fn a_failure_is_logged_by_its_kind_never_by_whom_or_its_words() {
        let answer = |error: &str, retryable| json!({ "code": 3, "out": { "error": error, "retryable": retryable } });
        let who = "0123456789abcdef0123456789abcdef";
        let line = failure_line(&["send", who, "--photo", "picture"], &answer("network: no connection", true));
        assert_eq!(line, "yo send: failed (code 3, network, retryable)");
        assert_eq!(failure_line(&["send"], &answer("refused: 413", false)), "yo send: failed (code 3, refused 413)");
        assert_eq!(failure_line(&["send"], &answer("no such account", false)), "yo send: failed (code 3, no-account)");
        // Anything else is "other": a path (a relative one too), a handle, a user id, what a refusal says in words.
        for leaky in [
            "picture: No such file or directory",
            "/home/someone/state: permission denied",
            "alice",
            who,
            "refused: alice is blocked",
            "network",
            "",
        ] {
            let line = failure_line(&["send", who, "--photo", "picture"], &answer(leaky, false));
            assert!(!line.contains(who) && !line.contains("picture") && !line.contains("alice"), "{line}");
        }
        assert_eq!(failure_line(&["send"], &answer("picture: gone", false)), "yo send: failed (code 3, other)");
    }
}
