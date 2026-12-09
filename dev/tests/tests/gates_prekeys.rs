//! The prekey gate of Oy 0.7.0 (#37): a stateless bot (a service's account, `set_stateless`) and a person write 50
//! Yos each way; the bot restarts (a new process from its saved state), a second instance of it (a device of its own,
//! as on a second node) answers, then the first again. Each bot instance is a process of its own (the harness's
//! child), as a service is. The person's one-time prekeys on the hub go down by at most one per bot device, and no
//! session is made anew (one per bot device, usable). Needs `set_stateless` (not on main before 0.7.0: N/A there).

mod gate_harness;

use gate_harness::*;
use oy_client::demo::Demo;
use oy_client::{Event, Transport};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
#[ignore = "a gate's child process (the harness runs it)"]
fn gate_child() {
    child_main(|role| (role == "bot").then(role_bot));
}

fn left(c: &Client) -> u32 {
    c.saved().state.prekeys.left
}

/// The id the next prekey made gets: it moves on with every refill, so a spend a refill covered still shows.
fn next_id(c: &Client) -> u32 {
    c.saved().state.prekeys.next_id
}

/// `bot`: the bot's device in `OY_GATE_DIR`: made there if new (a new account `OY_GATE_NAME`, or with
/// `OY_GATE_SECRET` a new device of it), stateless; else opened as a restart opens it. Writes `whoami.json`, then
/// answers each `ask X` with `answer X` until `stop`.
fn role_bot() -> Value {
    let dir = PathBuf::from(env("OY_GATE_DIR"));
    let zk = oyip::unb64(&env("OY_GATE_ZK")).unwrap();
    let line = http(&env("OY_GATE_HUB"));
    let fresh = !dir.join("whoami.json").exists();
    let run = || -> oy_client::Result<Value> {
        let mut c = if !fresh {
            open_device(&dir, line.clone(), &zk)?
        } else if std::env::var("OY_GATE_SECRET").is_ok() {
            link_device(&dir, line.clone(), &zk)?
        } else {
            let store = Arc::new(oy_client::statedb::DbStore::new(
                Arc::new(oy_client::statedb::StateDb::open_fresh(dir.join("state.db"), [7; 32], Arc::new(|_| {}))?),
                None,
                None,
            ));
            let c = Client::register_username_saved(
                line.clone(),
                store,
                [7; 32],
                &env("OY_GATE_NAME"),
                None,
                None,
                None,
                oy_client::Push::none(),
                None,
            )?;
            ready(c, &zk)
        };
        if fresh {
            c.set_stateless()?;
        }
        // Before this start's maintenance: a refill at a restart shows too.
        let id_opened = next_id(&c);
        c.maintenance()?;
        c.sync(0)?;
        c.acknowledge_only(|_| true);
        // A new device's first upload is no refill; at a restart, anything made since it opened is.
        let (left_start, id_start) = (left(&c), if fresh { next_id(&c) } else { id_opened });
        let me = json!({ "user": c.user_id(), "secret": hex(&c.account_secret()), "left": left_start });
        std::fs::write(dir.join("whoami.json.new"), me.to_string()).unwrap();
        std::fs::rename(dir.join("whoami.json.new"), dir.join("whoami.json")).unwrap();
        let (mut answered, mut person) = (0, None);
        let deadline = Instant::now() + Duration::from_secs(300);
        'serve: while Instant::now() < deadline {
            let events = c.sync(1)?;
            c.acknowledge_only(|_| true);
            for event in events {
                if let Event::Message { user, content: Demo::Text(t), .. } = event {
                    if t == "stop" {
                        person = Some(user);
                        break 'serve;
                    }
                    if let Some(x) = t.strip_prefix("ask ") {
                        c.send(&user, Demo::Text(format!("answer {x}")))?;
                        answered += 1;
                    }
                }
            }
        }
        // What the hub said is left, before any refill of this run's end.
        c.sync(0)?;
        c.acknowledge_only(|_| true);
        let (left_end, refilled) = (left(&c), next_id(&c) != id_start);
        let sessions: Vec<Value> = person
            .iter()
            .flat_map(|p| c.sessions_with(p))
            .map(|s| json!({ "usable": s.usable, "retrying": s.retrying }))
            .collect();
        Ok(json!({ "stateless": c.is_stateless(), "fresh": fresh, "answered": answered, "left_start": left_start,
                   "left_end": left_end, "refilled": refilled, "sessions": sessions }))
    };
    run().unwrap_or_else(|e| json!({ "error": e.to_string() }))
}

/// A bot instance started in `dir`, its user id and account secret once it is up.
fn start_bot(hub: &TestHub, dir: &Path, secret: Option<&str>) -> (Child, Value) {
    let mut vars = vec![
        ("OY_GATE_HUB", hub.url.clone()),
        ("OY_GATE_ZK", oyip::b64(&hub.zk)),
        ("OY_GATE_NAME", "PREKEYBOT".to_owned()),
        ("OY_GATE_DIR", dir.display().to_string()),
    ];
    if let Some(secret) = secret {
        vars.push(("OY_GATE_SECRET", secret.to_owned()));
    }
    std::fs::create_dir_all(dir).unwrap();
    // A restart: the old whoami stays, so wait for a new one.
    let before = std::fs::metadata(dir.join("whoami.json")).and_then(|m| m.modified()).ok();
    let bot = spawn("bot", &vars);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let now = std::fs::metadata(dir.join("whoami.json")).and_then(|m| m.modified()).ok();
        if now.is_some() && now != before {
            break;
        }
        assert!(Instant::now() < deadline, "the bot in {} never came up", dir.display());
        std::thread::sleep(Duration::from_millis(50));
    }
    let me = serde_json::from_str(&std::fs::read_to_string(dir.join("whoami.json")).unwrap()).unwrap();
    (bot, me)
}

/// `n` asks of the person, each answered by the bot instance running, then `stop`; what the instance reported.
fn exchange(person: &mut Client, bot_id: &str, bot: Child, n: usize, tag: &str) -> Value {
    for i in 0..n {
        person.send(bot_id, Demo::Text(format!("ask {tag} {i}"))).unwrap();
        until(person, text_is(&format!("answer {tag} {i}")));
    }
    person.send(bot_id, Demo::Text("stop".into())).unwrap();
    let out = bot.finish(Duration::from_secs(120)).unwrap_or_else(|e| json!({ "error": e }));
    eprintln!("gate prekeys, {tag}: {out}");
    out
}

#[test]
#[ignore = "gate (cheap): see gates.rs"]
fn prekeys_a_stateless_bot_spends_one_per_device() {
    let hub = hub();
    let transport: Arc<dyn Transport> = http(&hub.url);
    let scratch = Scratch::new("prekeys");
    let (first, second) = (scratch.0.join("bot1"), scratch.0.join("bot2"));
    let mut person = register(transport.clone(), "PREKEYPAL", None, &hub.zk);
    person.maintenance().unwrap();
    person.sync(0).unwrap();
    let (person_before, person_id) = (left(&person), next_id(&person));
    assert!(person_before > 10, "the person has prekeys: {person_before}");

    let (bot, me) = start_bot(&hub, &first, None);
    let bot_id = me["user"].as_str().unwrap().to_owned();
    let secret = me["secret"].as_str().unwrap().to_owned();
    let mut reports = vec![exchange(&mut person, &bot_id, bot, 50, "first")];
    let (bot, _) = start_bot(&hub, &first, None);
    reports.push(exchange(&mut person, &bot_id, bot, 10, "restarted"));
    let (bot, _) = start_bot(&hub, &second, Some(&secret));
    // The person learns of the bot's new device (it asks the hub about a user's devices once a minute).
    minutes_later(&mut person, 2);
    reports.push(exchange(&mut person, &bot_id, bot, 10, "second"));
    let (bot, _) = start_bot(&hub, &first, None);
    reports.push(exchange(&mut person, &bot_id, bot, 5, "first again"));
    // What the hub says is left (no maintenance: a refill would cover a spend).
    person.sync(0).unwrap();
    person.acknowledge_only(|_| true);

    let spent = person_before.saturating_sub(left(&person));
    let sessions = person.sessions_with(&bot_id);
    println!(
        "GATE-RESULT {}",
        json!({ "person_spent": spent, "person_left": left(&person), "person_sessions": sessions.len(),
                "bots": reports })
    );
    let mut bad = Vec::new();
    // Per device across its runs (first, restarted, first again; second): from its first start to its last end, no
    // refill in between, so every spend counts.
    for (device, runs) in [("first", vec![&reports[0], &reports[1], &reports[3]]), ("second", vec![&reports[2]])] {
        let num = |v: &Value| v.as_u64().unwrap_or(0);
        let spent = num(&runs[0]["left_start"]).saturating_sub(num(&runs[runs.len() - 1]["left_end"]));
        if spent > 2 {
            bad.push(format!("the {device} bot device spent {spent} prekeys over its runs"));
        }
        for pair in runs.windows(2) {
            if num(&pair[1]["left_start"]) > num(&pair[0]["left_end"]) {
                bad.push(format!("the {device} bot device was refilled between runs: {} → {}", pair[0], pair[1]));
            }
        }
    }
    for r in &reports {
        let sessions = r["sessions"].as_array().cloned().unwrap_or_default();
        if sessions.len() != 1 || !sessions.iter().all(|s| s["usable"] == true && s["retrying"] == false) {
            bad.push(format!("a bot instance's sessions with the person (one usable): {r}"));
        }
        if !r["error"].is_null() || r["stateless"] != true || r["refilled"] != false {
            bad.push(format!("a bot instance: {r}"));
        }
        let bot_spent = r["left_start"].as_u64().unwrap_or(0).saturating_sub(r["left_end"].as_u64().unwrap_or(0));
        if bot_spent > 2 {
            bad.push(format!("a bot device spent {bot_spent} prekeys in one run: {r}"));
        }
    }
    if spent > 2 {
        bad.push(format!("the person's prekeys: {spent} spent for 2 bot devices"));
    }
    if next_id(&person) != person_id || left(&person) > person_before {
        bad.push("the person's prekeys were refilled: a spend may be hidden".into());
    }
    if sessions.len() != 2 || !sessions.iter().all(|s| s.usable && !s.retrying) {
        bad.push(format!("the person's sessions with the bot: {sessions:?} (one usable per device)"));
    }
    assert!(bad.is_empty(), "gate red:\n{}", bad.join("\n"));
}
