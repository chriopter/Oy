//! `YO_TEST_WAY_BACK=DIR` (tests of hub processes only, never set on a hub): where a hub on its way back from group
//! messages stops, for the tests to do something at just that moment. Hubs with it may be on the way back at once
//! (`way_back::row`).
//!
//! `NODE.stop`, "STEP N": the hub stops the Nth time it comes to the step, says so (`NODE.stopped`) and goes on once
//! there is a `NODE.on`. The steps: `put`, `asked`, `found`, `deleted` (before a row's envelope is put, after it,
//! before the row is deleted, after it), and of a message that is taken `looked` (they are taken, nothing is stored)
//! and `taken` (before its row is put). "during N US" does not stop: the hub is killed so many us later, as the delete
//! is under way. What it does with each row is a line of `NODE.log`: the id, when, the node, and what.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

fn dir() -> Option<&'static Path> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| std::env::var_os("YO_TEST_WAY_BACK").map(Into::into)).as_deref()
}

pub(super) fn on() -> bool {
    dir().is_some()
}

pub(super) async fn step(node: &str, step: &'static str) {
    static CAME: Mutex<Vec<&str>> = Mutex::new(Vec::new());
    let Some(dir) = dir() else { return };
    let nth = {
        let mut came = CAME.lock().unwrap_or_else(PoisonError::into_inner);
        came.push(step);
        came.iter().filter(|s| **s == step).count().to_string()
    };
    let Ok(stop) = std::fs::read_to_string(dir.join(format!("{node}.stop"))) else { return };
    let stop: Vec<&str> = stop.split(' ').collect();
    if stop[..2] != [step, nth.as_str()] {
        return;
    }
    let _ = std::fs::write(dir.join(format!("{node}.stopped")), "");
    if let Some(us) = stop.get(2).and_then(|us| us.parse().ok()) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_micros(us));
            let _ = std::process::Command::new("/bin/kill").args(["-9", &std::process::id().to_string()]).status();
        });
        return;
    }
    while !dir.join(format!("{node}.on")).exists() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

pub(super) fn note(node: &str, id: &str, what: impl FnOnce() -> String) {
    let Some(dir) = dir() else { return };
    let log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(format!("{node}.log")));
    if let Ok(mut log) = log {
        let line = format!("{id} {} {node} {}\n", crate::now_ms(), what());
        let _ = std::io::Write::write_all(&mut log, line.as_bytes());
    }
}
