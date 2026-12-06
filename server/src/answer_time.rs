//! Each node's own answer time (the operator's "server ms"): from a request arriving at this node to its answer being
//! ready, per kind of request, in a histogram with 1 ms buckets below a second, 10 ms buckets to 5 s, then one bucket
//! for everything longer. Counts only, nothing of who or what. Kept in memory between the minute's flushes
//! (`Hub::flush_events`), merged into this node's hour (`local.stat_answer`), and each finished hour once into the
//! mesh's statistics (`stat_hist`, db/mesh_stat.rs). What a user waits for besides (their internet, Cloudflare, the
//! tunnel) is not in it; a long poll (`GET /v1/inbox?wait=N`, N > 0) is not counted at all, nor the operator's own
//! routes.
use axum::http::Method;
use oyip::net::api;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// 1000 buckets of 1 ms (0–999 ms), 400 of 10 ms (1–5 s), one beyond.
pub(crate) const BUCKETS: usize = 1401;
/// The kinds of request, in the order of their counters.
pub(crate) const KINDS: [&str; 7] = ["send", "fetch", "lookup", "register", "blob-up", "blob-down", "other"];

/// A duration's bucket.
pub(crate) fn bucket(elapsed: Duration) -> usize {
    let ms = elapsed.as_millis();
    match ms {
        0..1000 => ms as usize,
        1000..5000 => 1000 + ((ms - 1000) / 10) as usize,
        _ => BUCKETS - 1,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
/// The least time in bucket `i`, in ms (a quantile is reported as its bucket's: below 1 s within 1 ms).
pub(crate) fn floor_ms(i: usize) -> u64 {
    match i {
        0..1000 => i as u64,
        1000..1400 => 1000 + (i as u64 - 1000) * 10,
        _ => 5000,
    }
}

/// A request's kind by its method and path; `None`: not counted (a long poll, the operator's routes).
pub(crate) fn kind(method: &Method, path: &str, query: Option<&str>) -> Option<usize> {
    if path.starts_with("/v1/admin") {
        return None;
    }
    let waits =
        query.is_some_and(|q| q.split('&').any(|p| p.strip_prefix("wait=").is_some_and(|w| w != "0" && !w.is_empty())));
    let blob = path.starts_with(&format!("{}/", api::BLOBS));
    Some(match (method.as_str(), path) {
        ("GET", p) if p == api::INBOX => {
            if waits {
                return None;
            }
            1
        }
        ("POST", p) if p == api::INBOX_ACK => 1,
        ("POST", p) if p.starts_with(&format!("{}/", api::INBOX)) => 0,
        ("POST", p) if p == api::LOOKUP => 2,
        ("GET", p) if p.starts_with("/v1/username/") || p == api::CERTIFICATE => 2,
        ("POST", p) if p == api::REGISTER || p == api::LINK => 3,
        ("PUT", p) if p.starts_with(&format!("{}/", api::LINK)) => 3,
        ("PUT", _) if blob => 4,
        ("GET", _) if blob => 5,
        _ => 6,
    })
}

/// The counters since the last flush: one per kind and bucket.
pub(crate) struct Recorder {
    counts: Vec<AtomicU64>,
}

impl Default for Recorder {
    fn default() -> Self {
        Recorder { counts: (0..KINDS.len() * BUCKETS).map(|_| AtomicU64::new(0)).collect() }
    }
}

impl Recorder {
    pub(crate) fn record(&self, kind: usize, elapsed: Duration) {
        self.counts[kind * BUCKETS + bucket(elapsed)].fetch_add(1, Ordering::Relaxed);
    }

    /// What was counted since the last call, per kind that has any: its histogram as text (`encode`).
    pub(crate) fn take(&self) -> Vec<(&'static str, String)> {
        (0..KINDS.len())
            .filter_map(|k| {
                let hist: Vec<(usize, u64)> = (0..BUCKETS)
                    .filter_map(|i| match self.counts[k * BUCKETS + i].swap(0, Ordering::Relaxed) {
                        0 => None,
                        n => Some((i, n)),
                    })
                    .collect();
                (!hist.is_empty()).then(|| (KINDS[k], encode(&hist)))
            })
            .collect()
    }
}

/// A histogram as text, its non-empty buckets in order: `bucket:count,bucket:count` (the admin reads the same).
pub(crate) fn encode(hist: &[(usize, u64)]) -> String {
    hist.iter().map(|(i, n)| format!("{i}:{n}")).collect::<Vec<_>>().join(",")
}

/// `encode`'s text back; anything it cannot read is left out.
pub(crate) fn decode(text: &str) -> Vec<(usize, u64)> {
    text.split(',')
        .filter_map(|p| {
            let (i, n) = p.split_once(':')?;
            let i: usize = i.parse().ok()?;
            (i < BUCKETS).then_some((i, n.parse().ok()?))
        })
        .collect()
}

/// Two histograms' texts as one.
pub(crate) fn merge(a: &str, b: &str) -> String {
    let mut all = vec![0u64; BUCKETS];
    for (i, n) in decode(a).into_iter().chain(decode(b)) {
        all[i] += n;
    }
    encode(&all.iter().enumerate().filter(|(_, n)| **n > 0).map(|(i, n)| (i, *n)).collect::<Vec<_>>())
}

#[cfg_attr(not(test), allow(dead_code))]
/// The `q` quantile (0–1) of a histogram, in ms: its bucket's least time; `None` for an empty one.
pub(crate) fn quantile(hist: &[(usize, u64)], q: f64) -> Option<u64> {
    let total: u64 = hist.iter().map(|(_, n)| n).sum();
    if total == 0 {
        return None;
    }
    let target = ((q * total as f64).ceil() as u64).max(1);
    let mut seen = 0;
    for (i, n) in hist {
        seen += n;
        if seen >= target {
            return Some(floor_ms(*i));
        }
    }
    hist.last().map(|(i, _)| floor_ms(*i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_one_ms_below_a_second_then_ten_to_five_seconds() {
        let ms = Duration::from_millis;
        assert_eq!(bucket(Duration::from_micros(999)), 0);
        assert_eq!((bucket(ms(1)), bucket(ms(86)), bucket(ms(999))), (1, 86, 999));
        assert_eq!((bucket(ms(1000)), bucket(ms(1009)), bucket(ms(1010)), bucket(ms(4999))), (1000, 1000, 1001, 1399));
        assert_eq!((bucket(ms(5000)), bucket(ms(60_000))), (1400, 1400));
        for i in [0, 86, 999, 1000, 1001, 1399, 1400] {
            assert_eq!(bucket(ms(floor_ms(i))), i, "a bucket's least time is in it");
        }
    }

    /// Against exact percentiles of many durations: below a second within 1 ms (never above), beyond within 10 ms.
    #[test]
    fn quantiles_within_a_bucket_of_the_exact_ones() {
        let rec = Recorder::default();
        let mut exact: Vec<u64> = (0..10_000u64).map(|i| (i * 7919) % 1300 + (i % 3)).collect(); // 0..1300 ms
        for us in &exact {
            rec.record(0, Duration::from_millis(*us) + Duration::from_micros(400));
        }
        exact.sort();
        let hist = decode(&rec.take()[0].1);
        for q in [0.5, 0.9, 0.99] {
            let want = exact[((q * exact.len() as f64).ceil() as usize).max(1) - 1];
            let got = quantile(&hist, q).unwrap();
            let width = if want < 1000 { 1 } else { 10 };
            assert!(got <= want && want - got < width, "q {q}: {got} for {want}");
        }
        assert!(rec.take().is_empty(), "taken: none left");
        assert_eq!(quantile(&[], 0.5), None);
    }

    #[test]
    fn texts_merge_and_survive_garbage() {
        assert_eq!(merge("1:2,80:1", "80:3,1400:1"), "1:2,80:4,1400:1");
        assert_eq!(decode("3:4,x:1,9999:1,7:"), vec![(3, 4)]);
        assert_eq!(merge("", "5:1"), "5:1");
    }

    #[test]
    fn kinds_by_route_long_polls_and_the_operators_left_out() {
        let k = |m: Method, p: &str, q: Option<&str>| kind(&m, p, q).map(|k| KINDS[k]);
        assert_eq!(k(Method::POST, "/v1/inbox/ab12", None), Some("send"));
        assert_eq!(k(Method::GET, "/v1/inbox", Some("wait=0")), Some("fetch"));
        assert_eq!(k(Method::GET, "/v1/inbox", Some("wait=30")), None);
        assert_eq!(k(Method::POST, "/v1/inbox/ack", None), Some("fetch"));
        assert_eq!(k(Method::POST, "/v1/lookup", None), Some("lookup"));
        assert_eq!(k(Method::GET, "/v1/username/x", None), Some("lookup"));
        assert_eq!(k(Method::POST, "/v1/register", None), Some("register"));
        assert_eq!(k(Method::PUT, "/v1/blobs/abc", None), Some("blob-up"));
        assert_eq!(k(Method::GET, "/v1/blobs/abc", None), Some("blob-down"));
        assert_eq!(k(Method::GET, "/v1/admin/diagnostics", None), None);
        assert_eq!(k(Method::PUT, "/v1/push", None), Some("other"));
    }
}
