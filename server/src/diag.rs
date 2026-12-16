use crate::{
    error::{refuse, Res},
    now_ms,
    request::{bad, header, Hubs, Peer},
    support::limited,
    Hub,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use bytes::Bytes;
use oyip::net::api;

const MAX_DIAGNOSTIC: usize = 60 * 1024;

/// `POST /v1/help/error`: an app's error report.
pub(crate) async fn post_error(State(hub): Hubs, peer: Peer, headers: HeaderMap, body: Bytes) -> Res<StatusCode> {
    diagnostic(&hub, "error", peer, &headers, &body)
}

/// `POST /v1/help/crash`: an app's crash report.
pub(crate) async fn post_crash(State(hub): Hubs, peer: Peer, headers: HeaderMap, body: Bytes) -> Res<StatusCode> {
    diagnostic(&hub, "crash", peer, &headers, &body)
}

/// A crash or error report: a JSON object of strings from a fixed list, nothing else; kept with its install id, so
/// the operator counts installs, not reports.
fn diagnostic(hub: &Hub, kind: &str, peer: Peer, headers: &HeaderMap, body: &[u8]) -> Res<StatusCode> {
    if hub.robot(peer.0, headers) {
        return Ok(StatusCode::NO_CONTENT);
    }
    let (install, _) = limited(hub, peer, headers)?;
    if body.len() > MAX_DIAGNOSTIC {
        return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE));
    }
    // Each distinct report is a row of up to `MAX_DIAGNOSTIC` kept 90 days: the disk's floor.
    hub.db_room()?;
    let payload: serde_json::Value = serde_json::from_slice(body).map_err(|_| bad())?;
    let fields = payload.as_object().ok_or_else(bad)?;
    const ALLOWED: [&str; 13] = [
        "uuid",
        "app",
        "os",
        "model",
        "domain",
        "code",
        "place",
        "exception",
        "frames",
        "termination",
        "details",
        "count",
        "severity",
    ];
    let text = |key: &str| payload[key].as_str();
    let filled = |keys: [&str; 3]| keys.iter().all(|key| text(key).is_some_and(|value| !value.is_empty()));
    // `count`: one report for that many of the same, counted on the phone; `severity` "expected": known to happen.
    let count_ok = text("count").is_none_or(|count| count.parse::<u32>().is_ok_and(|n| (1..=100_000).contains(&n)));
    let valid = fields.iter().all(|(key, value)| ALLOWED.contains(&key.as_str()) && value.is_string())
        && count_ok
        && payload.get("severity").is_none_or(|severity| severity == "expected")
        && text("uuid").is_none_or(is_uuid)
        && filled(["app", "os", "model"])
        && match kind {
            "error" => filled(["domain", "code", "place"]),
            _ => ["exception", "frames", "termination"].iter().all(|key| text(key).is_some()),
        };
    if !valid {
        return Err(bad());
    }
    let sender = header(headers, api::HEADER_APP).and_then(crate::config::app_header).map(|(_, build, _)| build);
    if !worth_keeping(kind, &payload, sender) {
        return Ok(StatusCode::NO_CONTENT); // taken: the phone forgets it
    }
    hub.db.diagnostic(kind, &payload, Some(&install), now_ms())?;
    hub.count(
        if kind == "crash" { crate::Event::Crash } else { crate::Event::Error },
        text("count").and_then(|n| n.parse().ok()).unwrap_or(1),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Not kept: an error of an older build than the one sending it (the phone was updated, and what that build queued
/// is known from it already). What the app marks "expected" is kept as counts (`Db::diagnostic`), never a problem.
fn worth_keeping(kind: &str, payload: &serde_json::Value, sender: Option<&str>) -> bool {
    let build = |text: Option<&str>| text.and_then(crate::config::app);
    match (build(payload["app"].as_str()), build(sender)) {
        (Some((platform, built)), Some((sending, current))) if kind == "error" => {
            platform != sending || built >= current
        }
        _ => true,
    }
}

/// `8-4-4-4-12` hex digits.
fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::worth_keeping;
    use serde_json::json;

    fn error(app: &str) -> serde_json::Value {
        json!({"app": app, "domain": "HTTP", "code": "500", "place": "x"})
    }

    #[test]
    fn only_reports_worth_acting_on_are_kept() {
        assert!(worth_keeping("error", &error("ios/5"), Some("ios/5")));
        assert!(worth_keeping("error", &error("ios/5"), None), "no sender build: kept");
        assert!(!worth_keeping("error", &error("ios/4"), Some("ios/5")), "an older build's queue");
        assert!(worth_keeping("error", &error("ios/4"), Some("android/5")));
        assert!(worth_keeping("crash", &error("ios/4"), Some("ios/5")), "crashes of older builds stay");
    }

    /// On a node of a mesh another connection writes `local.db` too (Murmur's checkpoints): a report that meets it
    /// waits for its turn, as any write, and is not refused at once with "database is locked".
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_report_waits_for_another_writer_of_local_db() {
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        tokio::task::block_in_place(|| {
            let db = crate::db::Db::test_mesh(dir.path());
            let mut report = error("ios/5");
            report["uuid"] = "00000000-0000-4000-8000-000000000001".into();
            // Sent twice, as one whose answer was lost: counted once.
            for _ in 0..2 {
                let other = rusqlite::Connection::open(dir.path().join("data/local.db")).unwrap();
                other.busy_timeout(Duration::from_secs(5)).unwrap();
                other.execute_batch("BEGIN IMMEDIATE").unwrap();
                std::thread::scope(|s| {
                    let sent = s.spawn(|| db.diagnostic("error", &report, Some(&[1; 16]), 1));
                    std::thread::sleep(Duration::from_millis(300));
                    assert!(!sent.is_finished(), "neither taken nor refused while the other one writes");
                    other.execute_batch("COMMIT").unwrap();
                    sent.join().unwrap().unwrap();
                });
            }
            let counted: i64 = db.conn().query_row("SELECT sum(count) FROM diag", [], |r| r.get(0)).unwrap();
            assert_eq!(counted, 1);
        });
    }
}
