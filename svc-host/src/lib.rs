//! A service on an Oy mesh (spec 4.5), as every node runs it: `oy service-host DIR` holds the service's account (the
//! app's CLI, `yo listen`, underneath), claims each trigger, asks the script, lets through only what the service's
//! definition (`DIR/NAME.toml`) allows, and does it once, its changes in the claim's done write. `oy service-script
//! FILE` runs the script: one Python process, each event answered in a fork of it (`runner.py`).
//!
//! Environment of `service-host`, as the pin gives it: YO_STATE (the account's directory), YO_BIN (the app's CLI),
//! SCRIPT_SOCKET (where a connection starts the script), SERVICES_DB (its own book); from Oy: OY_SVC_SOCKET and
//! OY_SVC_HUB. Optional: SERVICES_NAME (the account's, for a service of several names; else the first),
//! SERVICES_PER_HOUR, SERVICES_ONLY_USER (a user id: nobody else is served), SERVICES_DRAIN=1 (media is fetched into
//! nothing), SERVICES_BOTS (names of other bots, comma separated, never answered), YO_SERVE (the node's `yo serve`: the account
//! through it, no `yo listen` of its own; then it asks Oy to sleep after SERVICES_IDLE_S without work, default 60). Of a service with a `[bridge]`, its
//! secrets: SERVICES_KEY (the partner's own key), SERVICES_CLIENT_SECRET (OAuth 2, for the definition's client_id);
//! optional SERVICES_TEST_USER and SERVICES_TEST_KEY (the account of the partner's tests, a user id, and a key for it).

mod book;
mod executor;
pub mod gatekeeper;
mod help;
pub mod list;
mod mesh;
mod partner;
mod picture;
mod script;
mod yo;

use executor::{now, Executor, Job};
use gatekeeper::{Header, Limits};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const WORKERS: usize = 16;
/// How long it waits with nothing to do before it asks to sleep (`SERVICES_IDLE_S`; 0: never): only through the node's
/// `yo serve`, on an Oy mesh.
const IDLE_S: u64 = 60;
/// Until its first work: started for nothing (a node's first start), it sleeps soon.
const FIRST_IDLE_S: u64 = 10;
/// Jobs at once through the node's `yo serve` (each a thread here, and its commands there).
const SERVED_WORKERS: usize = 8;
const WAITING: usize = 256;
/// Separate bounded workers for rate-limited drop claims so a flood never starves real jobs.
const DROP_WORKERS: usize = 4;
const DROP_WAITING: usize = 256;
const PER_HOUR: usize = 2000;
/// The exit code of a wrong setting: systemd does not start it again.
const USAGE: i32 = 2;

fn fail(code: i32, why: &str) -> ! {
    eprintln!("stopped: {why}");
    std::process::exit(code)
}

fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| fail(USAGE, &format!("{key} is not set")))
}

pub const HOST_USAGE: &str = "usage: oy service-host DIR";
pub const SCRIPT_USAGE: &str = "usage: oy service-script FILE [SECONDS]";

/// The script's runner (one Python process, a fork of it per event), run by `oy service-script`.
const RUNNER: &str = include_str!("runner.py");

/// Whether the definition in `dir` (its `NAME.toml`, the folder's name) declares an address from outside.
pub fn external(dir: &Path) -> bool {
    says(dir, gatekeeper::header::external)
}

/// Whether the definition in `dir` says that the service never sleeps (`awake = true`).
pub fn awake(dir: &Path) -> bool {
    says(dir, gatekeeper::header::awake)
}

/// What `asked` finds in the definition in `dir` (its text, the folder's name); `false` where none can be read.
fn says(dir: &Path, asked: fn(&str, &str) -> bool) -> bool {
    let Some(folder) = dir.file_name().and_then(|n| n.to_str()) else { return false };
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // A file of its own (no link followed), checked and read through the one handle, 64 KiB at most.
    let opened = std::fs::OpenOptions::new()
        .read(true)
        // Nor waits: a pipe there is no definition.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(format!("{folder}.toml")));
    let Ok(file) = opened else { return false };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut text = String::new();
    match file.take(64 * 1024 + 1).read_to_string(&mut text) {
        Ok(n) if n <= 64 * 1024 => asked(&text, folder),
        _ => false,
    }
}

/// `oy service-script FILE [SECONDS]`: the script's runner, Python started in its place (`exec`), its listening socket
/// from the runner as fd 3. Python is `OY_SVC_PYTHON`, else `/usr/bin/python3`.
pub fn script(args: &[&str]) -> ! {
    use std::os::unix::process::CommandExt;
    let [file, rest @ ..] = args else { fail(USAGE, SCRIPT_USAGE) };
    if rest.len() > 1 || rest.iter().any(|s| s.parse::<f64>().map_or(true, |s| !(1.0..=600.0).contains(&s))) {
        fail(USAGE, SCRIPT_USAGE);
    }
    let python = std::env::var_os("OY_SVC_PYTHON").unwrap_or_else(|| "/usr/bin/python3".into());
    // `-I`: nothing of the environment or the script's folder steers what Python loads; `-B`: nothing written.
    let error = std::process::Command::new(&python).args(["-I", "-B", "-c", RUNNER, file]).args(rest).exec();
    fail(1, &format!("{}: {error}", Path::new(&python).display()))
}

/// `oy service-host DIR`: the service in DIR, until its account's listener ends.
pub fn host(args: &[&str]) -> ! {
    let [dir] = args else { fail(USAGE, HOST_USAGE) };
    let service = PathBuf::from(dir);
    let folder = service.file_name().and_then(|n| n.to_str()).unwrap_or_else(|| fail(USAGE, "not a service's folder"));
    let text = std::fs::read_to_string(service.join(format!("{folder}.toml")))
        .unwrap_or_else(|_| fail(USAGE, "the TOML cannot be read"));
    let header = Header::parse(&text, folder).unwrap_or_else(|why| fail(USAGE, &format!("TOML: {why}")));
    let name = match std::env::var("SERVICES_NAME") {
        Ok(name) if header.names.contains(&name) => name,
        Ok(_) => fail(USAGE, "SERVICES_NAME: not one of its names"),
        Err(_) => header.names[0].clone(),
    };
    let state = PathBuf::from(env("YO_STATE"));
    let mut book =
        book::Book::open(Path::new(&env("SERVICES_DB")), &name).unwrap_or_else(|e| fail(1, &format!("the book: {e}")));
    // On an Oy mesh what is the users' is the mesh's: no node keeps it alone.
    if let Some(socket) = mesh::socket() {
        book.on_mesh(socket);
    }
    let per_hour = match std::env::var("SERVICES_PER_HOUR") {
        Ok(n) => n.parse().unwrap_or_else(|_| fail(USAGE, "SERVICES_PER_HOUR: a number")),
        Err(_) => PER_HOUR,
    };
    let sent = book.sent_since(now() - 3600).unwrap_or_else(|e| fail(1, &format!("the book: {e}")));
    tidy_spool(&state);
    let (answers, to_answer) = sync_channel(executor::ANSWERS);
    let executor = Arc::new(Executor {
        answers,
        yo: yo::Yo::new(&state),
        script: script::Script::new(PathBuf::from(env("SCRIPT_SOCKET"))),
        book,
        limits: Mutex::new(Limits::with_rate(per_hour, sent, header.burst(), header.per_second(), Instant::now())),
        connects: Mutex::new(Limits::new(0, 0, Instant::now())),
        pictures: service.join("assets"),
        spool: state.clone(),
        bots: Mutex::new(HashSet::new()),
        only: std::env::var("SERVICES_ONLY_USER").ok(),
        under_way: Mutex::default(),
        counts: executor::Counts::default(),
        help: header.bridge.as_ref().and_then(|bridge| {
            let drawn = help::draw(&name, &bridge.help_url, std::fs::read(service.join("logo.png")).ok().as_deref());
            if drawn.is_none() {
                eprintln!("no help picture");
            }
            drawn
        }),
        wait: help::wait(&name).or_else(|| {
            eprintln!("no wait picture: a sender over a limit hears nothing");
            None
        }),
        partner: header.bridge.as_ref().map(partner),
        header,
        name,
    });

    // Work under way and when the last ended: with nothing for `SERVICES_IDLE_S` it asks to sleep (spec 4.5).
    let activity = Arc::new(Activity::default());
    activity.touch();
    let answering = executor.clone();
    std::thread::spawn(move || answering.answer_all(to_answer));
    // Its web calls (`external`) come through any node (spec 4.5): of a bridge its partner's, else its own.
    if executor.header.external {
        let Some(socket) = mesh::socket() else { fail(USAGE, "external: only on an Oy mesh (OY_SVC_SOCKET)") };
        let (executor, activity) = (executor.clone(), activity.clone());
        std::thread::spawn(move || {
            mesh::hooks(&socket, move |call, claim| {
                activity.during(|| match executor.partner {
                    Some(_) => partner::hooked(&executor, call, claim),
                    None => partner::plain(&executor, call, claim),
                })
            })
        });
    }
    let drain = std::env::var("SERVICES_DRAIN").is_ok_and(|v| v == "1");
    let yo = std::env::var_os("YO_BIN").map_or_else(|| PathBuf::from("yo"), PathBuf::from);
    // On an Oy mesh, an instance without an account is linked by another (mesh.rs).
    if let Some(socket) = mesh::socket() {
        // The CLI's own test of an account here (`account::has_account`).
        if !state.join("account").exists() {
            mesh::link(&socket, &yo, &state).unwrap_or_else(|why| fail(1, &format!("linking: {why}")));
        }
        // Which device this is, asked before the listener has the account (it may be busy for a long while then, a
        // new device's first round to every contact): Oy is told, and the note of a device that never came up goes
        // now, not after that round (`remove_stale_links` would remove a device that is only busy).
        let up = match executor.yo.served() {
            // Through `yo serve`, which has the account ready (no `yo` of its own started).
            true => match executor.yo.device_number() {
                Ok(device) => {
                    mesh::up(&socket, device);
                    Ok(device)
                }
                Err(failure) if failure.code == yo::GONE => Err(mesh::Asked::Gone),
                Err(failure) => Err(mesh::Asked::Failed(format!("yo whoami: code {}", failure.code))),
            },
            false => mesh::came_up(&socket, &yo, &state),
        };
        match up {
            Ok(_) => {}
            Err(mesh::Asked::Gone) => gone(&state),
            // Asked again of its listener, until it answers (a busy one late): then Oy is told and it is up.
            Err(mesh::Asked::Failed(why)) => {
                eprintln!("its device number is not known now ({why}): asked again of its listener");
                let (executor, socket) = (executor.clone(), socket.clone());
                std::thread::spawn(move || loop {
                    std::thread::sleep(Duration::from_secs(30));
                    if let Ok(device) = executor.yo.device_number() {
                        mesh::up(&socket, device);
                        return;
                    }
                });
            }
        }
    }
    // Yos a run before answered at once and did not mark done (Oy spec 4.5, local first): done now, before any Yo
    // comes again, so none is answered twice.
    if let Some(socket) = mesh::socket() {
        executor.done_left(&socket);
    }
    let listen = || {
        let listener = match yo::serve_socket() {
            Some(serve) => yo::Listener::serve(&serve, &state, drain),
            None => yo::Listener::start(&yo, &state, drain),
        };
        listener.unwrap_or_else(|_| fail(1, "yo did not start"))
    };
    let mut listener = listen();
    activity.touch();
    // Its listening, ended from the idle watch (`sleep_when_idle`) to go to sleep.
    let stopper: Arc<Mutex<Option<std::os::unix::net::UnixStream>>> = Arc::new(Mutex::new(listener.stopper()));
    let sleepy = match (mesh::socket(), executor.yo.served()) {
        // It says so itself: never.
        _ if executor.header.awake => 0,
        (Some(_), true) => match std::env::var("SERVICES_IDLE_S") {
            Ok(n) => n.parse().unwrap_or_else(|_| fail(USAGE, "SERVICES_IDLE_S: a number")),
            Err(_) => IDLE_S,
        },
        _ => 0,
    };
    if sleepy > 0 {
        let (executor, activity, stopper) = (executor.clone(), activity.clone(), stopper.clone());
        std::thread::spawn(move || sleep_when_idle(&executor, &activity, sleepy, &stopper));
    }
    let (jobs, queue) = sync_channel::<Job>(WAITING);
    let queue = Arc::new(Mutex::new(queue));
    for _ in 0..if executor.yo.served() { SERVED_WORKERS } else { WORKERS } {
        let (executor, queue, activity) = (executor.clone(), queue.clone(), activity.clone());
        std::thread::spawn(move || work(&executor, &queue, &activity));
    }
    let (drops, drop_queue) = sync_channel::<Job>(DROP_WAITING);
    let drop_queue = Arc::new(Mutex::new(drop_queue));
    for _ in 0..DROP_WORKERS {
        let (executor, drop_queue, activity) = (executor.clone(), drop_queue.clone(), activity.clone());
        std::thread::spawn(move || work(&executor, &drop_queue, &activity));
    }
    let groups_changed = Arc::new(AtomicBool::new(true));
    let mut started = false;
    let mut on_event = |event: serde_json::Value| match event["type"].as_str() {
        Some("ready") if !started => {
            started = true;
            let asked = executor.clone();
            started_as(&event, &executor.name, move || asked.yo.whoami().map(|(_, _, bot)| bot).ok())?;
            if let Some(socket) = mesh::socket() {
                let (executor, activity) = (executor.clone(), activity.clone());
                std::thread::spawn(move || {
                    mesh::approve(&socket.clone(), |code| approve(&executor, &socket, code, &activity))
                });
            }
            start_upkeep(&executor, &jobs, &groups_changed, other_bots(&executor));
            Ok(())
        }
        Some("connect") => {
            executor.connect(&event);
            Ok(())
        }
        Some("decline") => {
            executor.decline(&event);
            Ok(())
        }
        Some("disconnect") => {
            executor.disconnect(&event);
            Ok(())
        }
        Some("group_changed") => {
            groups_changed.store(true, Ordering::Relaxed);
            Ok(())
        }
        _ => {
            if let Some(job) = executor.take(&event) {
                // More than can wait is dropped: a flood holds up nobody's receiving.
                let channel = if job.is_drop() { &drops } else { &jobs };
                let _ = channel.try_send(job);
            }
            Ok(())
        }
    };
    loop {
        let code = listener.events(|event| {
            activity.touch();
            if event["type"] != "ready" {
                activity.worked.store(true, Ordering::SeqCst);
            }
            on_event(event)
        });
        if !activity.stopping.load(Ordering::SeqCst) {
            // `yo serve` starts again: what was on its way when it ended is asked after first (`Yo::once`).
            if executor.yo.served() && code != yo::GONE {
                activity.settle(yo::LOST);
            }
            finish(code, &state)
        }
        // It stopped listening to sleep: what came before is done first, then Oy is asked.
        activity.wait_idle();
        let socket = mesh::socket().unwrap_or_else(|| fail(1, "no Oy"));
        if let Ok(device) = executor.yo.device_id() {
            if mesh::sleep(&socket, &device) {
                eprintln!("asleep after {sleepy} s without work");
                // Oy stops it in a moment (ending on its own counts as a failure); not stopped in a minute: it ends,
                // and the runner starts it again.
                std::thread::sleep(Duration::from_secs(60));
                fail(1, "asleep, and not stopped by Oy")
            }
        }
        // Refused (something came meanwhile): it listens again.
        activity.touch();
        listener = listen();
        *stopper.lock().unwrap_or_else(PoisonError::into_inner) = listener.stopper();
        activity.stopping.store(false, Ordering::SeqCst);
    }
}

/// How long it has had nothing to do.
struct Activity {
    /// Jobs (and web calls, links being approved) running now.
    busy: AtomicUsize,
    /// When it last did something (ms since `since`: a clock that never jumps).
    last: AtomicU64,
    since: Instant,
    /// Whether anything came for it since it started.
    worked: AtomicBool,
    /// It stopped listening to go to sleep.
    stopping: AtomicBool,
}

impl Default for Activity {
    fn default() -> Self {
        Activity {
            busy: AtomicUsize::new(0),
            last: AtomicU64::new(0),
            since: Instant::now(),
            worked: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
        }
    }
}

impl Activity {
    fn now_ms(&self) -> u64 {
        self.since.elapsed().as_millis() as u64
    }

    fn touch(&self) {
        self.last.store(self.now_ms(), Ordering::SeqCst);
    }

    /// Seconds with nothing under way.
    fn idle_s(&self) -> u64 {
        match self.busy.load(Ordering::SeqCst) {
            0 => self.now_ms().saturating_sub(self.last.load(Ordering::SeqCst)) / 1000,
            _ => 0,
        }
    }

    /// Until what it took before it stopped listening is done: nothing under way for a while (a job waiting in the
    /// queue is taken by an idle worker within it).
    fn wait_idle(&self) {
        let mut quiet = 0;
        while quiet < 3 {
            std::thread::sleep(Duration::from_millis(200));
            quiet = if self.busy.load(Ordering::SeqCst) == 0 { quiet + 1 } else { 0 };
        }
    }

    /// Until nothing is under way, for `most` at most.
    fn settle(&self, most: Duration) {
        let started = Instant::now();
        while self.busy.load(Ordering::SeqCst) > 0 && started.elapsed() < most {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Something under way while `work` runs.
    fn during<T>(&self, work: impl FnOnce() -> T) -> T {
        self.worked.store(true, Ordering::SeqCst);
        self.busy.fetch_add(1, Ordering::SeqCst);
        let out = work();
        self.touch();
        self.busy.fetch_sub(1, Ordering::SeqCst);
        out
    }
}

/// With nothing to do for `idle` seconds (no job, no event, no reminder under way): its listening ends (`stopper`),
/// and the main thread, once what came before is done, asks Oy to sleep (or listens again).
fn sleep_when_idle(
    executor: &Executor,
    activity: &Activity,
    idle: u64,
    stopper: &Mutex<Option<std::os::unix::net::UnixStream>>,
) {
    loop {
        std::thread::sleep(Duration::from_secs(2));
        if activity.stopping.load(Ordering::SeqCst) {
            continue;
        }
        // Nothing under way, and no answer whose done is still to be written (`answered-*` in its state).
        let quiet = executor.under_way.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
            && !std::fs::read_dir(&executor.spool)
                .into_iter()
                .flatten()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("answered-"));
        let idle = if activity.worked.load(Ordering::SeqCst) { idle } else { idle.min(FIRST_IDLE_S) };
        if !quiet || activity.idle_s() < idle {
            continue;
        }
        // Events end here; one `yo serve` fetched meanwhile is held for the next listener, never lost.
        if let Some(stream) = stopper.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            activity.stopping.store(true, Ordering::SeqCst);
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The listener ended with `code`: the service stops (a device gone for good sets its state aside first).
fn finish(code: i32, state: &Path) -> ! {
    eprintln!("the listener ended: exit {code}");
    // This device is gone for good (removed, replaced): its state is no account any more. Set aside, the next start
    // links anew (on a mesh); nothing of the account is left behind with it.
    if code == yo::GONE {
        gone(state);
    }
    std::process::exit(if code == 0 { 1 } else { code })
}

/// The device of `state` is gone for good: its state set aside, then stopped (on a mesh the next start links anew).
fn gone(state: &Path) -> ! {
    let aside = state.with_file_name(format!("account.gone-{}", now()));
    match std::fs::rename(state, &aside) {
        Ok(()) => eprintln!("this device is gone for good: its state set aside"),
        Err(e) => eprintln!("this device is gone for good, its state not set aside: {e}"),
    }
    std::process::exit(yo::GONE)
}

/// The start's check, once the listener is ready: the account by its `ready` (never a command to it, which waits its
/// turn: a new device's listener is busy for minutes with its first round to every contact); whether it is a bot is
/// asked beside, and only said.
fn started_as(
    ready: &serde_json::Value,
    name: &str,
    is_bot: impl FnOnce() -> Option<bool> + Send + 'static,
) -> Result<(), i32> {
    check_ready(ready, name)?;
    std::thread::spawn(move || {
        if is_bot() == Some(false) {
            eprintln!("the account is not declared a bot (yo bot on): no app connects it");
        }
    });
    Ok(())
}

/// The listener's `ready`: the account it opened is the one named. Not asked of it (a command waits for its turn).
fn check_ready(ready: &serde_json::Value, name: &str) -> Result<(), i32> {
    match ready["username"].as_str() {
        Some(username) if username.eq_ignore_ascii_case(name) => Ok(()),
        Some(_) => {
            eprintln!("stopped: the account is not the one named");
            Err(USAGE)
        }
        None => {
            eprintln!("stopped: the listener named no account");
            Err(1)
        }
    }
}

/// The other side of its connections, from the environment.
fn partner(bridge: &gatekeeper::header::Bridge) -> partner::Partner {
    let secret = |key: &str| {
        Some(env(key)).filter(|s| s.len() >= 16).unwrap_or_else(|| fail(USAGE, &format!("{key}: too short")))
    };
    let test = std::env::var("SERVICES_TEST_USER").ok().map(|user| {
        if !executor::user_id(&user) {
            fail(USAGE, "SERVICES_TEST_USER: not a user id");
        }
        (user, secret("SERVICES_TEST_KEY"))
    });
    partner::Partner {
        header: bridge.key_header.to_ascii_lowercase(),
        return_url: bridge.return_url.clone(),
        key: secret("SERVICES_KEY"),
        client_id: bridge.client_id.clone(),
        client_secret: secret("SERVICES_CLIENT_SECRET"),
        test,
        client: partner::Partner::client().unwrap_or_else(|_| fail(1, "no HTTP client")),
    }
}

/// Starts the background upkeep loop (which also resolves `SERVICES_BOTS`) without blocking `ready`.
fn start_upkeep(
    executor: &Arc<Executor>,
    jobs: &SyncSender<Job>,
    groups_changed: &Arc<AtomicBool>,
    unknown: Vec<String>,
) {
    let (executor, jobs, changed) = (executor.clone(), jobs.clone(), groups_changed.clone());
    std::thread::spawn(move || upkeep(&executor, &jobs, &changed, unknown));
}

/// A picture or unfinished answered-note left by a run that was cut short.
fn tidy_spool(state: &Path) {
    for entry in std::fs::read_dir(state).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if (name.starts_with("picture-") && name.ends_with(".jpg"))
            || (name.starts_with(".answered-") && name.ends_with(".tmp"))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn work(executor: &Executor, queue: &Mutex<Receiver<Job>>, activity: &Activity) {
    loop {
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        match job {
            Ok(job) => activity.during(|| executor.run(&job)),
            Err(_) => return,
        }
    }
}

fn leave_empty_groups(executor: &Executor) {
    if let Ok((me, ..)) = executor.yo.whoami() {
        let _ = executor.yo.leave_empty_groups(&me);
    }
}

/// The names of the other bots.
fn other_bots(executor: &Executor) -> Vec<String> {
    let names = std::env::var("SERVICES_BOTS").unwrap_or_default();
    let own = &executor.name;
    names.split(',').map(str::trim).filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case(own)).map(Into::into).collect()
}

/// Those of `names` that have an account are known by its id from now on.
fn find(executor: &Executor, names: &mut Vec<String>) {
    names.retain(|name| match executor.yo.whois(name) {
        Ok(Some(user)) => {
            executor.bots.lock().unwrap_or_else(PoisonError::into_inner).insert(user);
            false
        }
        _ => true,
    });
}

/// Approves a link another instance offers, and notes the device it made (`link:N`): one that never comes up goes
/// (`remove_stale_links`), whatever became of the instance that asked.
fn approve(executor: &Arc<Executor>, socket: &Path, code: &str, activity: &Arc<Activity>) -> bool {
    // Under way until its device is noted: it does not sleep meanwhile.
    activity.busy.fetch_add(1, Ordering::SeqCst);
    activity.worked.store(true, Ordering::SeqCst);
    let before = executor.yo.devices().unwrap_or_default();
    if executor.yo.link_approve(code).is_err() {
        activity.busy.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    let (executor, socket, activity) = (executor.clone(), socket.to_owned(), activity.clone());
    // The new device shows once it registered (`yo link` waits as long).
    std::thread::spawn(move || {
        let _under_way = Release(&activity);
        for _ in 0..45 {
            std::thread::sleep(Duration::from_secs(2));
            let now = executor.yo.devices().unwrap_or_default();
            if let Some(new) = now.iter().find(|n| !before.contains(n)) {
                mesh::note_link(&socket, *new);
                return;
            }
        }
    });
    true
}

/// Ends one thing under way (`Activity::busy`) when dropped.
struct Release<'a>(&'a Activity);

impl Drop for Release<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0.busy.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Devices approved for an instance that never came up: removed (a device cannot remove itself), their notes gone.
fn remove_stale_links(executor: &Executor, socket: &Path) {
    let Ok(own) = executor.yo.device_number() else { return };
    for (device, at) in mesh::stale_links(&mesh::noted_links(socket), own, now()) {
        // Taken first, against the note as read: a device marked up since (its instance came up) is left.
        let Some(taken) = mesh::take_for_removal(socket, device, at) else { continue };
        // Read again right before: marked up since (its instance came up), it is left.
        if !mesh::still_taken(socket, device, &taken) {
            continue;
        }
        let gone = match executor.yo.remove_device(device) {
            Ok(()) => true,
            // Not removed: gone already, or not now.
            Err(_) => executor.yo.devices().is_ok_and(|all| !all.contains(&device)),
        };
        if gone {
            eprintln!("removed a device approved for an instance that never came up");
        }
        mesh::removal_ended(socket, device, at, &taken, gone);
    }
}

/// The reminders every few seconds, the rest every minute.
fn upkeep(executor: &Executor, jobs: &SyncSender<Job>, groups_changed: &AtomicBool, mut unknown: Vec<String>) {
    // A service's account runs stateless (Oy spec 4.3), set at every start: it drops a friend list kept from before.
    // Tried each minute until it holds; a yo of before refuses it for good.
    let mut stateless = false;
    loop {
        find(executor, &mut unknown);
        if !stateless {
            match executor.yo.stateless() {
                Ok(()) => stateless = true,
                // A usage error: a yo of before that knows no `stateless`. Anything else is tried again.
                Err(failure) if failure.code == 2 => {
                    eprintln!("stateless: not set (yo {}), a yo of before keeps the friend list", failure.code);
                    stateless = true;
                }
                Err(_) => {}
            }
        }
        if let Ok(contacts) = executor.yo.contacts() {
            stats(&executor.spool, contacts);
        }
        let _ = executor.book.tidy(now());
        if let Some(socket) = mesh::socket() {
            remove_stale_links(executor, &socket);
        }
        if let Some(tally) = executor.tally() {
            eprintln!("{tally}");
        }
        if let Some(times) = executor.times() {
            eprintln!("{times}");
        }
        for _ in 0..12 {
            executor.script.warm();
            if groups_changed.swap(false, Ordering::Relaxed) {
                leave_empty_groups(executor);
            }
            for job in executor.due() {
                if let Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) = jobs.try_send(job) {
                    executor.put_off(&job);
                }
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }
}

/// How many people it knows, for the admin page.
fn stats(state: &Path, contacts: u64) {
    let new = state.join("stats.json.new");
    if std::fs::write(&new, format!("{{\"contacts\": {contacts}}}")).is_ok() {
        let _ = std::fs::rename(new, state.join("stats.json"));
    }
}

/// A test's stand-in program (a `yo`, a script), written by a child process: no file this process runs is ever
/// open for writing here, so no other test's fork inherits it and an `exec` of it never fails with ETXTBSY ("Text
/// file busy", seen under load while tests run side by side).
#[cfg(test)]
pub(crate) fn executable(path: &Path, text: impl AsRef<[u8]>) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer.stdin.take().unwrap().write_all(text.as_ref()).unwrap();
    assert!(writer.wait().unwrap().success(), "{}: not written", path.display());
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    /// The account is checked by the listener's `ready`, never by a command to it: a new device's listener is busy
    /// for minutes with its first round to every contact, and was stopped for not answering (180 s) every time.
    #[test]
    fn the_account_is_known_by_the_listener_s_ready() {
        let ready = |name: &str| json!({ "type": "ready", "user": "ab".repeat(16), "username": name });
        assert_eq!(super::check_ready(&ready("YoGPT"), "YoGPT"), Ok(()));
        assert_eq!(super::check_ready(&ready("yogpt"), "YoGPT"), Ok(()));
        assert_eq!(super::check_ready(&ready("PING"), "YoGPT"), Err(super::USAGE));
        assert_eq!(super::check_ready(&json!({ "type": "ready" }), "YoGPT"), Err(1));
    }

    /// A listener busy with its first round (its control socket takes a command and answers nothing in time): the
    /// instance starts all the same. Before, its start asked `whoami` of it and stopped when no answer came.
    #[test]
    fn a_busy_listener_does_not_stop_the_start() {
        let dir = std::env::temp_dir().join(format!("svc-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(dir.join("control.sock")).unwrap();
        // Takes each command, answers none (held until the test ends).
        std::thread::spawn(move || {
            let held: Vec<_> = listener.incoming().flatten().collect();
            drop(held);
        });
        let yo = std::sync::Arc::new(crate::yo::Yo::with_timeout(&dir, std::time::Duration::from_secs(3)));
        let ready = json!({ "type": "ready", "user": "ab".repeat(16), "username": "YoGPT" });
        let started = std::time::Instant::now();
        let asked = yo.clone();
        let is_bot = move || asked.whoami().map(|(_, _, bot)| bot).ok();
        assert_eq!(super::started_as(&ready, "YoGPT", is_bot), Ok(()));
        assert!(started.elapsed() < std::time::Duration::from_millis(1500), "it waited for the listener");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Starting upkeep from `ready` does not wait synchronously for `SERVICES_BOTS` whois lookups, and `tidy_spool`
    /// clears unfinished `.answered-*.tmp` files.
    #[test]
    fn ready_does_not_block_on_bot_whois_and_tidy_clears_tmp_notes() {
        let dir = std::env::temp_dir().join(format!("svc-ready-async-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("account")).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(dir.join("account/control.sock")).unwrap();
        std::thread::spawn(move || {
            let held: Vec<_> = listener.incoming().flatten().collect();
            drop(held);
        });
        let tmp_note = dir.join(".answered-abcd.tmp");
        let real_note = dir.join("answered-abcd.json");
        std::fs::write(&tmp_note, b"partial").unwrap();
        std::fs::write(&real_note, b"{}").unwrap();
        super::tidy_spool(&dir);
        assert!(!tmp_note.exists(), "unfinished tmp note removed");
        assert!(real_note.exists(), "real answered note kept");

        let header = super::Header::parse("names = [\"PING\"]\nabout = \"a\"\ntriggers = [\"yo\"]\n", "ping").unwrap();
        let book = crate::book::Book::open(&dir.join("book.sqlite"), "PING").unwrap();
        let (answers, _) = std::sync::mpsc::sync_channel(1);
        let executor = std::sync::Arc::new(super::Executor {
            header,
            name: "PING".into(),
            yo: crate::yo::Yo::with_timeout(&dir.join("account"), std::time::Duration::from_secs(3)),
            script: crate::script::Script::new(dir.join("script.sock")),
            book,
            limits: std::sync::Mutex::new(super::Limits::new(100, 0, std::time::Instant::now())),
            connects: std::sync::Mutex::new(super::Limits::new(0, 0, std::time::Instant::now())),
            answers,
            pictures: dir.clone(),
            spool: dir.clone(),
            bots: std::sync::Mutex::default(),
            only: None,
            under_way: std::sync::Mutex::default(),
            counts: crate::executor::Counts::default(),
            partner: None,
            help: None,
            wait: None,
        });
        let (jobs, _rx) = std::sync::mpsc::sync_channel(1);
        let changed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = std::time::Instant::now();
        super::start_upkeep(&executor, &jobs, &changed, vec!["YoGPT".into(), "IFTTT".into()]);
        assert!(started.elapsed() < std::time::Duration::from_millis(500), "blocked on whois: {:?}", started.elapsed());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
