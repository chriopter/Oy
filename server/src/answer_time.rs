//! Each node's own answer time (the operator's "server ms"): from a request arriving at this node to its answer being
//! ready, per kind of request, in a histogram with 1 ms buckets below a second, 10 ms buckets to 5 s, then one bucket
//! for everything longer. Counts only, nothing of who or what. Kept in memory between the minute's flushes
//! (`Hub::flush_events`), merged into this node's hour (`local.stat_answer`), and each finished hour once into the
//! mesh's statistics (`stat_hist`, db/mesh_stat.rs). What a user waits for besides (their internet, Cloudflare, the
//! tunnel) is not in it; a long poll (`GET /v1/inbox?wait=N`, N > 0) is not counted at all, nor the operator's own
//! routes.
//!
//! Beside them, optional, the ping of a Yo send, fetch or lookup: the round trip between the phone and this node
//! (`ping`), from two parts. The phone's round trip to Cloudflare's edge as Cloudflare measured it (`ping-client`:
//! TCP or QUIC, `Oy-Client-Tcp-Rtt`, `Oy-Client-Quic-Rtt`), and twice the time from the edge's receiving the request
//! (`Oy-Edge-Ts-Sec`, `-Msec`) to its arrival here (`ping-edge`: Cloudflare's network and the tunnel, there and
//! back). Headers a Transform Rule of the operator's sets on requests through the tunnel; taken only when the hub
//! trusts Cloudflare and the request came through it (`request::phone`). Without them nothing is recorded. Accuracy:
//! the phone's part is measured; the edge's is one way doubled (the backbone and tunnel's way back taken as long), and
//! the edge's and this node's clocks are each NTP-synchronized (a few ms between them).
use axum::http::{HeaderMap, Method};
use oyip::net::api;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// 1000 buckets of 1 ms (0–999 ms), 400 of 10 ms (1–5 s), one beyond.
pub(crate) const BUCKETS: usize = 1401;
/// The kinds of request, in the order of their counters; then the ping and its edge part per region of the data
/// centre a request came in through (`ping-eu` … `ping-other`, `ping-edge-eu` …, as `colo::continent`).
pub(crate) const KINDS: [&str; 19] = [
    "send",
    "fetch",
    "lookup",
    "register",
    "blob-up",
    "blob-down",
    "other",
    "ping",
    "ping-client",
    "ping-edge",
    "ping-eu",
    "ping-am",
    "ping-as",
    "ping-other",
    "ping-edge-eu",
    "ping-edge-am",
    "ping-edge-as",
    "ping-edge-other",
    "colo-km10",
];
/// The ping kinds' counters (`Phone`): the whole round trip, the phone's to the edge, the edge's to this node; the
/// first of the four regions' whole round trips, and of their edge parts.
pub(crate) const PING: usize = 7;
pub(crate) const PING_CLIENT: usize = 8;
pub(crate) const PING_EDGE: usize = 9;
pub(crate) const PING_REGION: usize = 10;
pub(crate) const PING_EDGE_REGION: usize = 14;
/// Not a time: the distance from the data centre a request came in through to this node, the node that answered it,
/// in tens of km as if ms (`Recorder::record_km`): 10 km buckets below 10 000 km, 100 km to 50 000 km. Every request
/// through the proxy, counts only (spec 4.1 Relay).
pub(crate) const COLO_KM10: usize = 18;
/// Beyond this a part is taken for a wrong value, not a time (ms).
const PHONE_MOST_MS: u64 = 10_000;

/// A request's two parts from Cloudflare's headers, taken on its arrival here (`request::phone`), recorded by its
/// kind once known (`request::counted`; inside OHTTP, unwrapped): the phone's round trip to the edge, and the edge's
/// receiving it to its arrival here, in ms; and the region of that data centre (`colo::continent`: 0 eu, 1 am, 2 as,
/// 3 other).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Phone {
    pub(crate) rtt: u64,
    pub(crate) edge: u64,
    pub(crate) region: usize,
}

impl Phone {
    /// Into the ping histograms, for a Yo send, fetch or lookup only (small requests: a blob's body would be in it):
    /// all, and its region's.
    pub(crate) fn record(self, answer: &Recorder, kind: usize) {
        if kind <= 2 {
            let ms = Duration::from_millis;
            let region = self.region.min(3);
            answer.record(PING, ms(self.rtt + 2 * self.edge));
            answer.record(PING_CLIENT, ms(self.rtt));
            answer.record(PING_EDGE, ms(2 * self.edge));
            answer.record(PING_REGION + region, ms(self.rtt + 2 * self.edge));
            answer.record(PING_EDGE_REGION + region, ms(2 * self.edge));
        }
    }
}

/// The two parts from Cloudflare's headers, against `now_ms` (this node's clock). None without them, or with a
/// value that cannot be a time (none measured, negative, beyond 10 s).
pub(crate) fn phone_parts(headers: &HeaderMap, now_ms: u64) -> Option<Phone> {
    let number = |name: &str| headers.get(name)?.to_str().ok()?.trim().parse::<u64>().ok();
    let rtt = number("oy-client-tcp-rtt").unwrap_or(0).max(number("oy-client-quic-rtt").unwrap_or(0));
    let (sec, msec) = (number("oy-edge-ts-sec")?, number("oy-edge-ts-msec")?);
    if rtt == 0 || rtt > PHONE_MOST_MS || msec > 999 {
        return None;
    }
    let edge = now_ms.checked_sub(sec.checked_mul(1000)?.checked_add(msec)?)?;
    (edge <= PHONE_MOST_MS).then_some(Phone { rtt, edge, region: 3 })
}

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

    /// A request's distance from its data centre to this node (`COLO_KM10`).
    pub(crate) fn record_km(&self, km: f64) {
        self.record(COLO_KM10, Duration::from_millis((km.max(0.0) / 10.0).round() as u64));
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
    fn the_parts_from_cloudflares_headers_and_nothing_implausible() {
        let headers = |pairs: &[(&'static str, &str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.insert(*k, v.parse().unwrap());
            }
            h
        };
        let now = 1_796_589_084_182;
        let good = [
            ("oy-client-tcp-rtt", "41"),
            ("oy-client-quic-rtt", "0"),
            ("oy-edge-ts-sec", "1796589084"),
            ("oy-edge-ts-msec", "134"),
        ];
        assert_eq!(phone_parts(&headers(&good), now), Some(Phone { rtt: 41, edge: 48, region: 3 }));
        let quic = [
            ("oy-client-tcp-rtt", "0"),
            ("oy-client-quic-rtt", "30"),
            ("oy-edge-ts-sec", "1796589084"),
            ("oy-edge-ts-msec", "182"),
        ];
        assert_eq!(phone_parts(&headers(&quic), now), Some(Phone { rtt: 30, edge: 0, region: 3 }));
        for bad in [
            &good[..2],                                                                       // no edge time
            &[("oy-client-tcp-rtt", "0"), ("oy-client-quic-rtt", "0"), good[2], good[3]][..], // no RTT
            &[("oy-client-tcp-rtt", "10001"), good[1], good[2], good[3]][..],                 // beyond 10 s
            &[("oy-client-tcp-rtt", "-4"), good[1], good[2], good[3]][..],                    // negative
            &[good[0], good[1], good[2], ("oy-edge-ts-msec", "183")][..],                     // after now
            &[good[0], good[1], ("oy-edge-ts-sec", "1796589070"), good[3]][..],               // 14 s ago
            &[good[0], good[1], good[2], ("oy-edge-ts-msec", "1500")][..],                    // not a ms part
        ] {
            assert_eq!(phone_parts(&headers(bad), now), None, "{bad:?}");
        }
    }

    #[test]
    fn a_ping_is_the_phones_round_trip_and_the_edges_twice_for_sends_fetches_lookups_only() {
        let rec = Recorder::default();
        let phone = Phone { rtt: 41, edge: 48, region: 1 };
        for kind in 0..KINDS.len() {
            phone.record(&rec, kind);
        }
        let taken: Vec<(&str, String)> = rec.take();
        assert_eq!(
            taken,
            vec![
                ("ping", "137:3".to_owned()),
                ("ping-client", "41:3".to_owned()),
                ("ping-edge", "96:3".to_owned()),
                ("ping-am", "137:3".to_owned()),
                ("ping-edge-am", "96:3".to_owned())
            ]
        );
        // A region beyond the four (none known) counts as other.
        Phone { rtt: 1, edge: 1, region: 9 }.record(&rec, 0);
        let other: Vec<&str> = rec.take().into_iter().map(|(k, _)| k).collect();
        assert_eq!(other, ["ping", "ping-client", "ping-edge", "ping-other", "ping-edge-other"]);
    }

    #[test]
    fn a_distance_is_kept_in_tens_of_km() {
        let rec = Recorder::default();
        for km in [0.0, 4.0, 396.0, 9_350.0, 12_345.0, 60_000.0] {
            rec.record_km(km);
        }
        let taken = rec.take();
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].0, "colo-km10");
        let hist = decode(&taken[0].1);
        // 0 and 4 km: 0; 396 km: 40 (tens); 9 350 km: 935; 12 345 km: 1 000 + 23; beyond 50 000 km the last.
        assert_eq!(hist, vec![(0, 2), (40, 1), (935, 1), (1023, 1), (1400, 1)]);
        assert_eq!(quantile(&hist, 0.5).map(|t| t * 10), Some(400));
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
