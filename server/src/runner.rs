//! `oy service-runner`: the one sandboxed unit that runs every service of a node (spec 4.5, the runner).
//!
//! Oy says what is to run in `{runtime}/runner.plan` (names and the row's arguments) and each process's environment
//! in `{runtime}/NAME/PROC.env`; the runner checks every name and its arguments against the operator's pins (the
//! files in `--pins`, root's), builds each process from its pin alone, and starts, restarts (with backoff) and stops
//! them as the plan changes. Each process gets a cgroup of its own under the runner's (`Delegate=yes`), with the
//! limits its pin names (`MemoryMax=`, `MemorySwapMax=`, `TasksMax=`, `CPUQuota=`; else 256M and 128 tasks), so one
//! cannot starve the others. What each service does is written to `{runtime}/NAME/status.json` for Oy.
use crate::services::{plan_processes, steers_a_program, Pin, Planned, Sandbox, ServicesConfig, UnitPlace, SHARED};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TURN: Duration = Duration::from_millis(500);
const STOP_GRACE: Duration = Duration::from_secs(10);
const BACKOFF_FIRST: Duration = Duration::from_secs(1);
const BACKOFF_MOST: Duration = Duration::from_secs(300);
const UP_RESETS: Duration = Duration::from_secs(600);

pub const USAGE: &str = "usage: oy service-runner --node NODE --pins DIR --checkout DIR --state DIR --runtime DIR \
     [--mode system|user]";

/// One process of a service, as it runs.
struct Proc {
    planned: Planned,
    child: Option<Child>,
    /// A listening process's socket (`{runtime}/NAME/PROC.sock`), handed to it as fd 3 at each start.
    listener: Option<std::os::unix::net::UnixListener>,
    cgroup: Option<PathBuf>,
    started: Option<Instant>,
    failures: u32,
    next: Option<Instant>,
    why: Option<String>,
}

/// One service, as it runs: its processes, and what it was started from (a change restarts it).
struct Svc {
    key: String,
    procs: Vec<Proc>,
}

struct Runner {
    place: UnitPlace,
    /// The runner's own cgroup (delegated), if it could take it.
    cgroup: Option<PathBuf>,
    services: HashMap<String, Svc>,
    /// Why a service of the plan does not run (no pin, arguments not pinned …).
    refused: HashMap<String, String>,
    /// This run of the runner (systemd's `INVOCATION_ID`), in every status: a status of a runner before is no
    /// longer true, and Oy knows it by this.
    invocation: Option<String>,
}

pub fn run(args: &[&str]) -> Result<(), String> {
    let mut place = UnitPlace {
        sandbox: Sandbox::System,
        node: String::new(),
        checkout: PathBuf::new(),
        state: PathBuf::new(),
        runtime: PathBuf::new(),
        oy: PathBuf::new(),
        pins: PathBuf::new(),
    };
    let mut rest = args;
    while let [flag, value, tail @ ..] = rest {
        match *flag {
            "--node" => place.node = (*value).to_owned(),
            "--pins" => place.pins = PathBuf::from(value),
            "--checkout" => place.checkout = PathBuf::from(value),
            "--state" => place.state = PathBuf::from(value),
            "--runtime" => place.runtime = PathBuf::from(value),
            "--mode" => {
                place.sandbox = match *value {
                    "system" => Sandbox::System,
                    "user" => Sandbox::User,
                    _ => return Err(USAGE.into()),
                }
            }
            _ => return Err(USAGE.into()),
        }
        rest = tail;
    }
    if !rest.is_empty()
        || [&place.pins, &place.checkout, &place.state, &place.runtime].iter().any(|p| p.as_os_str().is_empty())
    {
        return Err(USAGE.into());
    }
    let invocation = std::env::var("INVOCATION_ID").ok().filter(|id| !id.is_empty());
    let mut runner =
        Runner { cgroup: take_cgroup(), place, services: HashMap::new(), refused: HashMap::new(), invocation };
    eprintln!(
        "oy-runner: running services of {} (limits per process: {})",
        runner.place.node,
        if runner.cgroup.is_some() { "yes" } else { "no, no delegated cgroup" }
    );
    loop {
        runner.turn();
        std::thread::sleep(TURN);
    }
}

/// The runner's cgroup, delegated to it (`Delegate=yes`): it moves itself into a leaf of it (`runner`) and lets the
/// memory, pids and cpu controllers to the processes' cgroups beside that leaf. None without one.
fn take_cgroup() -> Option<PathBuf> {
    let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let own = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let dir = Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
    let leaf = dir.join("runner");
    let _ = std::fs::create_dir(&leaf);
    std::fs::write(leaf.join("cgroup.procs"), std::process::id().to_string()).ok()?;
    for controller in ["+memory", "+pids", "+cpu"] {
        let _ = std::fs::write(dir.join("cgroup.subtree_control"), controller);
    }
    let enabled = std::fs::read_to_string(dir.join("cgroup.subtree_control")).unwrap_or_default();
    (enabled.contains("memory") && enabled.contains("pids")).then_some(dir)
}

/// What the plan says: each service's arguments and generation.
fn read_plan(runtime: &Path) -> BTreeMap<String, (Vec<String>, String)> {
    let text = std::fs::read_to_string(runtime.join("runner.plan")).unwrap_or_default();
    let plan: Value = serde_json::from_str(&text).unwrap_or_default();
    plan["services"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| crate::services::name_ok(name))
        .map(|(name, entry)| {
            let args = entry["args"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(str::to_owned));
            (name.clone(), (args.collect(), entry["gen"].as_str().unwrap_or_default().to_owned()))
        })
        .collect()
}

/// An environment file as Oy writes it (`KEY="value"`, `\` and `"` escaped), and nothing else in it.
pub fn read_env(path: &Path) -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else { continue };
        let (mut text, mut escaped) = (String::new(), false);
        for c in inner.chars() {
            match (escaped, c) {
                (false, '\\') => escaped = true,
                (_, c) => {
                    text.push(c);
                    escaped = false;
                }
            }
        }
        out.insert(key.to_owned(), text);
    }
    out
}

/// Every process's limits, the same for all (spec 4.5): its cgroup's memory, no swap, its tasks.
pub const LIMITS: [(&str, &str); 3] = [("memory.max", "268435456"), ("memory.swap.max", "0"), ("pids.max", "128")];
/// A shared process's (`yo serve`: every service's account that is awake, a thread or two each): more, within the
/// runner's own (2 GB, 1024 tasks).
pub const SHARED_LIMITS: [(&str, &str); 3] =
    [("memory.max", "805306368"), ("memory.swap.max", "0"), ("pids.max", "2048")];

impl Runner {
    fn turn(&mut self) {
        let plan = read_plan(&self.place.runtime);
        let mut config = ServicesConfig::default();
        let pins = match config.read_pin_files(&self.place.pins) {
            Ok(()) => std::mem::take(&mut config.pins),
            Err(error) => {
                // Pins that cannot be read: what runs keeps running, nothing new starts.
                eprintln!("oy-runner: {error}");
                return;
            }
        };
        self.refused.clear();
        let mut wanted: HashMap<String, (String, Vec<Planned>)> = HashMap::new();
        for (name, (args, generation)) in &plan {
            match self.wanted(name, pins.get(name), args, generation) {
                Ok(found) => drop(wanted.insert(name.clone(), found)),
                Err(why) => drop(self.refused.insert(name.clone(), why)),
            }
        }
        // The node's shared processes (`yo serve`), while the pins name them: beside the services, never one of them.
        if let Some(shared) = &config.shared {
            match plan_processes(SHARED, shared, &[], &self.place) {
                Ok((planned, commit)) => {
                    use sha2::{Digest, Sha256};
                    let key = crate::blobs::hex(&Sha256::digest(format!("{planned:?} {commit}").as_bytes()));
                    wanted.insert(SHARED.to_owned(), (key, planned));
                }
                Err(why) => eprintln!("oy-runner: the shared processes: {why}"),
            }
        }
        // Gone or changed: stopped (a changed one starts anew below).
        let stale: Vec<String> = self
            .services
            .iter()
            .filter(|(name, svc)| wanted.get(*name).is_none_or(|(key, _)| *key != svc.key))
            .map(|(name, _)| name.clone())
            .collect();
        for name in stale {
            if let Some(mut svc) = self.services.remove(&name) {
                eprintln!("oy-runner: {name}: stopping");
                stop(&mut svc.procs);
                // Said at once: Oy waits for it before it starts the service anew or calls it stopped.
                self.say(&name, &json!({"running": false, "alive": false, "why": "stopped"}));
            }
        }
        for (name, (key, planned)) in wanted {
            if !self.services.contains_key(&name) {
                let procs = planned.into_iter().map(|planned| Proc {
                    planned,
                    child: None,
                    listener: None,
                    cgroup: None,
                    started: None,
                    failures: 0,
                    next: None,
                    why: None,
                });
                self.services.insert(name.clone(), Svc { key, procs: procs.collect() });
            }
        }
        let names: Vec<String> = self.services.keys().cloned().collect();
        for name in names {
            self.keep(&name);
        }
        self.write_status(&plan);
    }

    /// What a service of the plan is to run, from its pin alone, and the key of it (its processes and environment).
    fn wanted(
        &self,
        name: &str,
        pin: Option<&Pin>,
        args: &[String],
        generation: &str,
    ) -> Result<(String, Vec<Planned>), String> {
        let pin = pin.ok_or("not pinned on this node")?;
        if !args.is_empty() && !pin.args.iter().any(|a| a == args) {
            return Err("its arguments are not among the pin's".into());
        }
        let (planned, commit) = plan_processes(name, pin, args, &self.place)?;
        // Oy writes the environment files whole before it gives the service a new generation: a new generation,
        // or a new pin, restarts it, nothing else.
        let key = format!("{planned:?} {commit} {generation}");
        use sha2::{Digest, Sha256};
        Ok((crate::blobs::hex(&Sha256::digest(key.as_bytes())), planned))
    }

    /// Starts what is due, notes what ended.
    fn keep(&mut self, name: &str) {
        let place = self.place.clone();
        let cgroup = self.cgroup.clone();
        let Some(svc) = self.services.get_mut(name) else { return };
        for proc in &mut svc.procs {
            if let Some(child) = proc.child.as_mut() {
                match child.try_wait() {
                    Ok(None) => continue,
                    Ok(Some(status)) => {
                        let up = proc.started.map(|t| t.elapsed()).unwrap_or_default();
                        proc.failures = if up >= UP_RESETS { 1 } else { proc.failures + 1 };
                        let wait = BACKOFF_FIRST
                            .saturating_mul(1 << proc.failures.saturating_sub(1).min(16))
                            .min(BACKOFF_MOST);
                        proc.next = Some(Instant::now() + wait);
                        proc.why = Some(format!("ended ({status}), again in {} s", wait.as_secs()));
                        eprintln!("oy-runner: {name}/{}: {}", proc.planned.name, proc.why.clone().unwrap_or_default());
                        // What it started goes with it.
                        if let Some(cg) = &proc.cgroup {
                            let _ = std::fs::write(cg.join("cgroup.kill"), "1");
                        }
                        proc.child = None;
                    }
                    Err(_) => continue,
                }
            }
            if proc.next.is_some_and(|t| Instant::now() < t) {
                continue;
            }
            if let Err(why) = start(name, proc, &place, cgroup.as_deref()) {
                eprintln!("oy-runner: {name}/{}: not started: {why}", proc.planned.name);
                proc.failures += 1;
                proc.next = Some(Instant::now() + Duration::from_secs(30));
                proc.why = Some(why);
            }
        }
    }

    fn write_status(&self, plan: &BTreeMap<String, (Vec<String>, String)>) {
        for name in plan.keys() {
            let status = match (self.services.get(name), self.refused.get(name)) {
                (Some(svc), _) => {
                    let procs: serde_json::Map<String, Value> = svc
                        .procs
                        .iter()
                        .map(|p| {
                            let pid = p.child.as_ref().map(Child::id);
                            (p.planned.name.clone(), json!({"pid": pid, "failures": p.failures, "why": p.why}))
                        })
                        .collect();
                    let running = svc.procs.iter().all(|p| p.child.is_some());
                    let alive = svc.procs.iter().any(|p| p.child.is_some());
                    json!({"running": running, "alive": alive, "processes": procs, "limits": self.cgroup.is_some()})
                }
                (None, why) => json!({"running": false, "why": why}),
            };
            self.say(name, &status);
        }
    }

    /// A service's status for Oy (`{runtime}/NAME/status.json`, its group's: Oy's user reads it), named by this run
    /// of the runner.
    fn say(&self, name: &str, status: &Value) {
        let dir = self.place.runtime_dir(name);
        let new = dir.join(".status.json.new");
        let mut status = status.clone();
        if let (Some(id), Some(fields)) = (&self.invocation, status.as_object_mut()) {
            fields.insert("runner".into(), json!(id));
        }
        if std::fs::write(&new, status.to_string()).is_ok() {
            let _ = std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o640));
            let _ = std::fs::rename(&new, dir.join("status.json"));
        }
    }
}

/// Starts one process: its environment from its file and its pin, its socket if it listens, its cgroup and limits.
fn start(name: &str, proc: &mut Proc, place: &UnitPlace, cgroup: Option<&Path>) -> Result<(), String> {
    let p = &proc.planned;
    let runtime = place.runtime_dir(name);
    let state = place.state_dir(name);
    let main = p.name == "main";
    let shared = name == SHARED;
    if main || shared {
        std::fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    // Oy's environment for it (main: its variables and the secrets), but nothing that steers what a program loads
    // or runs (the loader's, an interpreter's); then the runner's own few and the pin's, which nothing overrides.
    let mut env: BTreeMap<String, String> = read_env(&runtime.join(format!("{}.env", p.name)))
        .into_iter()
        .filter(|(key, _)| !steers_a_program(key))
        .collect();
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    env.insert("HOME".into(), state.to_string_lossy().into_owned());
    env.extend(p.process.env.clone());
    if p.process.listen && proc.listener.is_none() {
        let path = runtime.join(format!("{}.sock", p.name));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        proc.listener = Some(listener);
    }
    if p.process.listen {
        env.insert("LISTEN_FDS".into(), "1".into());
    }
    // Its cgroup, beside the runner's leaf, with its limits; the child moves itself in before it runs.
    let procs_file = match cgroup {
        Some(dir) => {
            let cg = dir.join(format!("{name}_{}", p.name));
            let _ = std::fs::create_dir(&cg);
            for (file, value) in if shared { SHARED_LIMITS } else { LIMITS } {
                if let Err(error) = std::fs::write(cg.join(file), value) {
                    eprintln!("oy-runner: {name}/{}: {file} {value}: {error}", p.name);
                }
            }
            proc.cgroup = Some(cg.clone());
            Some(
                std::ffi::CString::new(cg.join("cgroup.procs").to_string_lossy().as_bytes())
                    .map_err(|e| e.to_string())?,
            )
        }
        None => None,
    };
    let mut command = Command::new(&p.program);
    command
        .args(&p.argv)
        .env_clear()
        .envs(&env)
        .current_dir(if main || shared { state.as_path() } else { Path::new("/") })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let listen_fd = proc.listener.as_ref().map(|l| l.as_raw_fd());
    let parent = std::process::id();
    // SAFETY: only async-signal-safe calls (prctl, getppid, open, write, close, dup2, fcntl) on values prepared before
    // the fork.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                libc::_exit(1);
            }
            if let Some(file) = &procs_file {
                let fd = libc::open(file.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd >= 0 {
                    libc::write(fd, b"0".as_ptr().cast(), 1);
                    libc::close(fd);
                }
            }
            // Short of memory, a service goes before the runner.
            let adj = b"/proc/self/oom_score_adj\0";
            let fd = libc::open(adj.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd >= 0 {
                libc::write(fd, b"500".as_ptr().cast(), 3);
                libc::close(fd);
            }
            if let Some(fd) = listen_fd {
                if libc::dup2(fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::fcntl(3, libc::F_SETFD, 0);
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|e| format!("{}: {e}", p.program.display()))?;
    for (pipe, label) in [
        (child.stdout.take().map(|o| Box::new(o) as Box<dyn std::io::Read + Send>), "out"),
        (child.stderr.take().map(|e| Box::new(e) as Box<dyn std::io::Read + Send>), "err"),
    ] {
        let Some(pipe) = pipe else { continue };
        let tag = format!("{name}/{}", p.name);
        // Its output read in a thread; none to be had (the tasks of the runner's unit taken): it goes unread, the
        // runner goes on (never down for one service).
        if let Err(error) = std::thread::Builder::new().spawn(move || relay(pipe, tag, label)) {
            eprintln!("oy-runner: {name}/{}: its output unread: {error}", p.name);
        }
    }
    eprintln!("oy-runner: {name}/{}: started (pid {})", p.name, child.id());
    proc.child = Some(child);
    proc.started = Some(Instant::now());
    proc.next = None;
    proc.why = None;
    Ok(())
}

/// Stops a service's processes together: `SIGTERM` to each group, then one grace for all, then `SIGKILL` (each whole
/// cgroup); their sockets go.
fn stop(procs: &mut [Proc]) {
    let signal = |child: &Child, signal| {
        // SAFETY: a signal to the process group of a child of this process, not yet waited for.
        unsafe {
            libc::kill(-(child.id() as i32), signal);
        }
    };
    for child in procs.iter().filter_map(|p| p.child.as_ref()) {
        signal(child, libc::SIGTERM);
    }
    let until = Instant::now() + STOP_GRACE;
    while Instant::now() < until
        && procs.iter_mut().any(|p| p.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None))))
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    for proc in procs.iter_mut() {
        if let Some(mut child) = proc.child.take() {
            signal(&child, libc::SIGKILL);
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(cg) = &proc.cgroup {
            let _ = std::fs::write(cg.join("cgroup.kill"), "1");
            for _ in 0..50 {
                if std::fs::remove_dir(cg).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        proc.listener = None;
    }
}

/// A process's output into the runner's log, a line each, named; a line is cut at 4 KiB (nothing unbounded is held).
fn relay(pipe: Box<dyn std::io::Read + Send>, tag: String, label: &'static str) {
    const LONGEST: usize = 4096;
    let mut reader = BufReader::new(pipe);
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut limited = (&mut reader).take(LONGEST as u64);
        match limited.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let text = String::from_utf8_lossy(&line);
                eprintln!("oy-runner: {tag} ({label}): {}", text.trim_end());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_environment_file_is_read_as_oy_writes_it() {
        let dir = std::env::temp_dir().join(format!("oy-runner-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("main.env");
        std::fs::write(&file, "A=\"x y\"\nB=\"q\\\"uote \\\\ back\"\nbad line\nC-D=\"no\"\nE=unquoted\n").unwrap();
        let env = read_env(&file);
        assert_eq!(env.get("A").map(String::as_str), Some("x y"));
        assert_eq!(env.get("B").map(String::as_str), Some("q\"uote \\ back"));
        assert_eq!(env.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_from_oy_steers_what_a_service_loads() {
        for steering in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "BASH_ENV",
            "PATH",
            "HOME",
            "PERL5OPT",
            "GLIBC_TUNABLES",
            "SSL_CERT_FILE",
            "JDK_JAVA_OPTIONS",
            "CLASSPATH",
            "_JAVA_OPTIONS",
            "DOTNET_STARTUP_HOOKS",
        ] {
            assert!(steers_a_program(steering), "{steering}");
            assert!(!crate::services::secret_name_ok(steering), "{steering} is no secret either");
        }
        for secret in ["YO_OHTTP_KEYS", "SERVICES_KEY", "OPENAI_API_KEY", "OY_SVC_SOCKET"] {
            assert!(!steers_a_program(secret), "{secret}");
        }
    }

    #[test]
    fn every_process_has_the_same_limits() {
        let got: BTreeMap<_, _> = LIMITS.into_iter().collect();
        assert_eq!((got["memory.max"], got["pids.max"], got["memory.swap.max"]), ("268435456", "128", "0"));
        assert_eq!(got["memory.max"], (256u64 << 20).to_string());
    }
}
