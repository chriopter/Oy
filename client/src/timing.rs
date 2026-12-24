//! Timing notes on stderr for latency work, only with `YO_TIMING` set: never on by default.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Whether notes are on: callers skip formatting them otherwise.
pub fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("YO_TIMING").is_some())
}

/// One note, with the wall clock in milliseconds.
pub fn note(what: &str) {
    if on() {
        let ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64() * 1000.0);
        // This thread's CPU time so far (ns), Linux only.
        let cpu = std::fs::read_to_string("/proc/thread-self/schedstat")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|n| n.parse::<u64>().ok()))
            .map_or(String::new(), |ns| format!(" cpu {:.1}", ns as f64 / 1e6));
        eprintln!("yo-timing {ms:.1}{cpu} {what}");
    }
}

/// Why something received was dropped, on stderr only with `YO_DROPS` set (the release gate's), with what is read now
/// (`reading`): the time its sender gave it and the first bytes of its device's key.
pub fn dropped(reason: &str) {
    static ON: OnceLock<bool> = OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("YO_DROPS").is_some()) {
        let ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
        let (sent, device) = READING.get();
        eprintln!("yo-dropped {ms} sent {sent} by {device:08x} {reason}");
    }
}

thread_local!(static READING: std::cell::Cell<(u64, u32)> = const { std::cell::Cell::new((0, 0)) });

/// What this thread reads now, for `dropped`.
pub fn reading(sent_at: u64, device: &[u8; 32]) {
    READING.set((sent_at, u32::from_be_bytes([device[0], device[1], device[2], device[3]])));
}

/// A path's route only (`/v1/inbox`): never an inbox id or a blob's path, which is its capability (spec 4.3).
pub fn route(path: &str) -> &str {
    let path = path.split('?').next().unwrap_or("");
    match path.match_indices('/').nth(2) {
        Some((at, _)) => &path[..at],
        None => path,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_route_names_no_id() {
        assert_eq!(super::route("/v1/inbox/53seDSmg?x=1"), "/v1/inbox");
        assert_eq!(super::route("/v1/inbox?wait=25"), "/v1/inbox");
        assert_eq!(super::route("/v1/ohttp"), "/v1/ohttp");
    }
}
