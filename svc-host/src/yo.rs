//! The account: `yo listen` as a child (the keys and the decryption stay there), commands over its control socket.

use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(180);
const MAX_ANSWER: u64 = 16 * 1024 * 1024;

/// Why a command did not work: a class, never an id.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub code: i32,
    pub retryable: bool,
}

pub struct Yo {
    socket: PathBuf,
}

impl Yo {
    pub fn new(state: &Path) -> Yo {
        Yo { socket: state.join("control.sock") }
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
        let answer = match self.exchange(command) {
            Ok(answer) => answer,
            Err(_) => {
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

    fn exchange(&self, command: &[&str]) -> io::Result<Value> {
        let mut stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        stream.write_all(format!("{}\n", json!(command)).as_bytes())?;
        let mut line = String::new();
        BufReader::new(stream.take(MAX_ANSWER)).read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    }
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

/// `yo listen`, ended with the executor.
pub struct Listener(Child);

impl Listener {
    pub fn start(yo: &Path, state: &Path, drain_media: bool) -> io::Result<Listener> {
        let mut command = Command::new(yo);
        hub_from_oy(&mut command);
        command.arg("listen").env("YO_STATE", state).stdin(Stdio::null()).stdout(Stdio::piped());
        if drain_media {
            command.arg("--drain-media");
        }
        command.spawn().map(Listener)
    }

    /// Its events, one by one, until `each` fails or it ends: the exit code.
    pub fn events(mut self, mut each: impl FnMut(Value) -> Result<(), i32>) -> i32 {
        if let Some(out) = self.0.stdout.take() {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Ok(event) = serde_json::from_str(&line) {
                    if let Err(code) = each(event) {
                        return code;
                    }
                }
            }
        }
        self.0.wait().ok().and_then(|status| status.code()).unwrap_or(1)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
