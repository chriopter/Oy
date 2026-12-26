//! The nearest node (spec 4.1 Relay). Beside the shared host, which the proxy sends to any node of the mesh, each node
//! may have a host name of its own that reaches it alone (`[relay]`). Once that host answers as this node (asked through
//! the proxy every minute), the node notes it in the mesh (`node_relay`, its own row, again every hour; removed once it
//! stops answering so). Every answer that came through the proxy then names, as `Oy-Relay`, the live node nearest the
//! data centre the request came in through (`colo`: where each data centre is; a node is where its zone's is). Among
//! nodes about as near (within `TIE_KM` of the nearest), the client's address picks one, the same one each time, so
//! two nodes in one place share the clients. Transport only: what the apps send there and what stays on the shared
//! host is theirs (spec 4.1). A node without `[relay]` names none.

use crate::{colo, now_ms, Hub};
use axum::http::{HeaderMap, HeaderValue};
use oyip::net::api;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// Nodes this much farther (km) than the nearest count as as near.
pub(crate) const TIE_KM: f64 = 100.0;
/// How often a node asks whether its own relay host answers as it.
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// How long that ask may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the live nodes and their rows are looked at again.
const LOOK_EVERY: Duration = Duration::from_secs(2);
/// A row older than this is a node's that stopped writing (each writes every hour).
const FRESH_MS: u64 = 3 * 3_600_000;

/// A node that may be named: its Murmur name, its relay host, where it is.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Candidate {
    pub(crate) node: String,
    pub(crate) host: HeaderValue,
    pub(crate) place: (f64, f64),
}

/// The nodes that may be named now (`Hub::keep_relays`): none until this node's own relay answers. And where this node
/// is, once known (with or without a relay): each request's distance to it.
#[derive(Default)]
pub(crate) struct Relays {
    candidates: RwLock<Arc<Vec<Candidate>>>,
    place: std::sync::OnceLock<(f64, f64)>,
}

impl Relays {
    fn set(&self, candidates: Vec<Candidate>) {
        *self.candidates.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(candidates);
    }

    fn get(&self) -> Arc<Vec<Candidate>> {
        self.candidates.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// The candidate nearest `from`; among those within `TIE_KM` of the nearest, the one `key` ranks first (rendezvous
/// hashing: one key, one node, as long as that node is there; a node going or coming moves only its own keys).
pub(crate) fn nearest<'a>(from: (f64, f64), candidates: &'a [Candidate], key: &[u8]) -> Option<&'a Candidate> {
    let far: Vec<f64> = candidates.iter().map(|c| colo::km(from, c.place)).collect();
    let least = far.iter().copied().fold(f64::INFINITY, f64::min);
    candidates
        .iter()
        .zip(&far)
        .filter(|(_, d)| **d <= least + TIE_KM)
        .map(|(c, _)| c)
        .max_by_key(|c| rank(key, &c.node))
}

fn rank(key: &[u8], node: &str) -> [u8; 32] {
    oyip::sha256(&[key, b"\0", node.as_bytes()].concat())
}

impl Hub {
    /// A request that came through the proxy (`request::relay`), by its data centre (`CF-Ray`): its distance to this
    /// node into the hour's histogram (`colo-km10`), and its `Oy-Relay`, the candidate nearest that data centre, tied
    /// ones by its address (`CF-Connecting-IP`). A data centre missing or not in the list: counted
    /// (`relay-colo-unknown`), nothing else.
    pub(crate) fn relay_for(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        let ray = headers.get("cf-ray").and_then(|v| v.to_str().ok());
        let Some(from) = ray.and_then(colo::of_ray).and_then(colo::place) else {
            self.count(crate::Event::RelayColoUnknown, 1);
            return None;
        };
        if let Some(here) = self.relays.place.get() {
            self.answer.record_km(colo::km(from, *here));
        }
        let candidates = self.relays.get();
        let key = headers.get("cf-connecting-ip").map_or(&b""[..], HeaderValue::as_bytes);
        nearest(from, &candidates, key).map(|c| c.host.clone())
    }

    /// Until the hub closes: asks every minute whether this node's relay host answers as this node and notes that in
    /// the mesh, and every 2 s takes the live nodes with a row as the ones to name. First where this node is
    /// (`[relay] colo`, else its Murmur zone), for the distances, with a relay or without.
    pub(crate) async fn keep_relays(self: Arc<Self>) {
        let me = self.db.murm.as_ref().map(|m| m.node_id().to_owned());
        let zone = self
            .db
            .murm
            .as_ref()
            .and_then(|m| m.handle.members().into_iter().find(|x| x.name == m.node_id()).map(|x| x.zone));
        let colo = self.config.relay.colo.clone().or(zone).map(|c| c.to_ascii_uppercase());
        let place = colo.as_deref().and_then(colo::place);
        if let Some(place) = place {
            let _ = self.relays.place.set(place);
        }
        let Some(host) = self.config.relay.host_of(me.as_deref()) else {
            // None (any more): this node's row, if one is left from before, out of the mesh, until that is done.
            while let Err(error) = self.note_relay(None).await {
                eprintln!("oy: relay, taking this node's row out (again in a minute): {error}");
                tokio::time::sleep(CHECK_EVERY).await;
            }
            return;
        };
        let (Some(colo), Some(place)) = (colo, place) else {
            eprintln!("oy: relay {host}: this node's place is not a data centre of Cloudflare's list ([relay] colo, or its Murmur zone): not named");
            // A row of this node's from before (another place) out of the mesh, until that is done.
            while let Err(error) = self.note_relay(None).await {
                eprintln!("oy: relay, taking this node's row out (again in a minute): {error}");
                tokio::time::sleep(CHECK_EVERY).await;
            }
            return;
        };
        // The host itself must answer: a redirect (to the shared host, say) is no answer of this node's.
        let client = reqwest::Client::builder().timeout(CHECK_TIMEOUT).redirect(reqwest::redirect::Policy::none());
        let Ok(client) = client.build() else { return };
        // What the mesh was last told (whether it answers, the hour), and when it was last asked.
        let mut noted: Option<(bool, u64)> = None;
        let mut asked: Option<Instant> = None;
        let mut answers = false;
        loop {
            if asked.is_none_or(|at| at.elapsed() >= CHECK_EVERY) {
                asked = Some(Instant::now());
                let now = self.answers_as_me(&client, &host).await;
                if now.is_ok() != answers || noted.is_none() {
                    match &now {
                        Ok(()) => eprintln!("oy: relay {host} answers as this node: named to the apps"),
                        Err(why) => eprintln!("oy: relay {host} does not answer as this node ({why}): not named"),
                    }
                }
                answers = now.is_ok();
                let hour = now_ms() / 3_600_000;
                let due = match noted {
                    None => true,
                    Some((was, at)) => was != answers || (answers && at != hour),
                };
                if due {
                    match self.note_relay(answers.then_some((&host, &colo))).await {
                        Ok(()) => noted = Some((answers, hour)),
                        Err(error) => eprintln!("oy: relay, noting it in the mesh (again in a minute): {error}"),
                    }
                }
            }
            if let Some(candidates) = self.relay_candidates(answers, &host, place).await {
                self.relays.set(candidates);
            }
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }

    /// Whether `host` reaches this node: `/.well-known/yo-hub` through the proxy answered, by this node (`Oy-Node`).
    async fn answers_as_me(&self, client: &reqwest::Client, host: &str) -> Result<(), String> {
        // YO_TEST_RELAY_SCHEME=http: the tests' hosts are plain addresses; never set on a hub.
        let scheme = match std::env::var("YO_TEST_RELAY_SCHEME").as_deref() {
            Ok("http") => "http",
            _ => "https",
        };
        self.answers_at(client, &format!("{scheme}://{host}")).await
    }

    /// `answers_as_me` for the address `base`. It names an app this node serves: a request that names none is answered
    /// for `yo` alone, and a network without that app found no node of its own.
    async fn answers_at(&self, client: &reqwest::Client, base: &str) -> Result<(), String> {
        let mut request = client.get(format!("{base}/.well-known/yo-hub"));
        if let Some(app) = self.apps().iter().find(|app| !app.config.disabled) {
            request = request.header(api::HEADER_APP, format!("{}/hub/0", app.name()));
        }
        let answer = request.send().await.map_err(|e| format!("no answer: {}", e.without_url()))?;
        if !answer.status().is_success() {
            return Err(format!("answered {}", answer.status().as_u16()));
        }
        let Some(m) = &self.db.murm else { return Ok(()) };
        match answer.headers().get(api::HEADER_NODE).and_then(|v| v.to_str().ok()) {
            Some(node) if node == m.node_id() => Ok(()),
            Some(node) => Err(format!("answered by {node}")),
            None => Err("answered by no node of a mesh".into()),
        }
    }

    /// This node's row in the mesh: its relay host and data centre, or none. Without Murmur nothing.
    async fn note_relay(&self, relay: Option<(&str, &str)>) -> rusqlite::Result<()> {
        let Some(m) = &self.db.murm else { return Ok(()) };
        let me = m.node_id();
        let statement = match relay {
            Some((host, colo)) => {
                let member = m.handle.members().into_iter().find(|x| x.name == me).map(|x| x.id.to_string());
                let Some(member) = member else { return Ok(()) };
                crate::murmur::statement(
                    "INSERT OR REPLACE INTO node_relay(node, member, host, colo, at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    crate::murmur::params![me, member, host, colo, now_ms() as i64],
                )?
            }
            None => crate::murmur::statement("DELETE FROM node_relay WHERE node = ?1", crate::murmur::params![me])?,
        };
        m.execute(statement).await.map(|_| ())
    }

    /// The nodes to name now: each live member with a fresh row of its own (this node only while its host answers and
    /// it serves). Without Murmur this node alone, while its host answers. None: the rows not read now (as they were).
    async fn relay_candidates(
        self: &Arc<Self>,
        answers: bool,
        host: &str,
        place: (f64, f64),
    ) -> Option<Vec<Candidate>> {
        let mine = answers && !self.halted();
        let Some(m) = &self.db.murm else {
            let host = HeaderValue::from_str(host).ok()?;
            return Some(if mine { vec![Candidate { node: String::new(), host, place }] } else { vec![] });
        };
        let since = now_ms().saturating_sub(FRESH_MS);
        let rows = match self.blocking(move |hub| hub.db.relays(since)).await {
            Ok(Ok(rows)) => rows,
            Ok(Err(error)) => {
                eprintln!("oy: relay, reading the nodes' rows: {error}");
                return None;
            }
            Err(_) => return None,
        };
        let members = m.handle.members();
        let mine = mine && !m.handle.leaving();
        Some(
            rows.into_iter()
                .filter(|(node, member, _, _)| {
                    let own = node == m.node_id();
                    (!own || mine)
                        && members
                            .iter()
                            .any(|x| x.name == *node && x.id.to_string() == *member && (x.live || own) && !x.retired)
                })
                .filter_map(|(node, _, host, colo)| {
                    Some(Candidate { node, host: HeaderValue::from_str(&host).ok()?, place: colo::place(&colo)? })
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use axum::body::Body;
    use axum::extract::{ConnectInfo, Request};
    use tower::ServiceExt;

    /// `GET /.well-known/yo-hub` as Cloudflare's tunnel hands it on (a loopback peer, `CF-Connecting-IP`, `CF-Ray`):
    /// the answer's `Oy-Relay`.
    async fn ask(hub: &Arc<Hub>, ray: Option<&str>, ip: Option<&str>, peer: [u8; 4]) -> Option<String> {
        let mut request = Request::get("/.well-known/yo-hub");
        if let Some(ray) = ray {
            request = request.header("cf-ray", ray);
        }
        if let Some(ip) = ip {
            request = request.header("cf-connecting-ip", ip);
        }
        let request =
            request.extension(ConnectInfo(std::net::SocketAddr::from((peer, 9)))).body(Body::empty()).unwrap();
        let answer = hub.router().oneshot(request).await.unwrap();
        assert!(answer.status().is_success());
        answer.headers().get(api::HEADER_RELAY).map(|v| v.to_str().unwrap().to_owned())
    }

    fn events(hub: &Hub, event: crate::Event) -> u64 {
        hub.events[event as usize].load(std::sync::atomic::Ordering::Relaxed)
    }

    #[tokio::test]
    async fn an_answer_through_the_proxy_names_the_nearest_node_and_no_other_does() {
        let push = Arc::new(crate::push::Recorder::default());
        let hub = Hub::new(Config { trust_cloudflare: true, ..Config::for_tests() }, push.clone()).unwrap();
        let loopback = [127, 0, 0, 1];
        // No relay known (a node without `[relay]`, or before its own answers): none.
        assert_eq!(ask(&hub, Some("a-AMS"), Some("192.0.2.7"), loopback).await, None);
        hub.relays.set(vec![at("hub-2", "FRA"), at("hub-4", "NRT"), at("hub-5", "ORD")]);
        let _ = hub.relays.place.set(colo::place("FRA").unwrap());
        hub.answer.take();
        let named = |ray| ask(&hub, Some(ray), Some("192.0.2.7"), loopback);
        assert_eq!(named("8f1e-AMS").await.as_deref(), Some("hub-2.example.org"));
        assert_eq!(named("8f1e-KIX").await.as_deref(), Some("hub-4.example.org"));
        assert_eq!(named("8f1e-LAX").await.as_deref(), Some("hub-5.example.org"));
        // Each request's distance from its data centre to this node (FRA), in tens of km: AMS ~36, KIX, LAX far.
        let km: Vec<(usize, u64)> = crate::answer_time::decode(
            &hub.answer.take().into_iter().find(|(k, _)| *k == "colo-km10").expect("distances").1,
        );
        assert_eq!(km.iter().map(|(_, n)| n).sum::<u64>(), 3, "{km:?}");
        assert!((30..45).contains(&km[0].0), "{km:?}");
        assert!(km[1].0 > 900 && km[2].0 > 900, "{km:?}");
        // Not through the proxy (another peer, no CF-Connecting-IP): none, nothing counted.
        assert_eq!(ask(&hub, Some("8f1e-AMS"), Some("192.0.2.7"), [192, 0, 2, 1]).await, None);
        assert_eq!(ask(&hub, Some("8f1e-AMS"), None, loopback).await, None);
        assert!(!hub.answer.take().iter().any(|(kind, _)| *kind == "colo-km10"), "no distance");
        // A data centre missing or not in the list: none, and counted.
        assert_eq!(events(&hub, crate::Event::RelayColoUnknown), 0);
        assert_eq!(ask(&hub, Some("8f1e-XQZ"), Some("192.0.2.7"), loopback).await, None);
        assert_eq!(ask(&hub, None, Some("192.0.2.7"), loopback).await, None);
        assert_eq!(ask(&hub, Some("8f1e"), Some("192.0.2.7"), loopback).await, None);
        assert_eq!(events(&hub, crate::Event::RelayColoUnknown), 3);
        // A hub that does not trust Cloudflare names none.
        let untrusted = Hub::new(Config::for_tests(), push).unwrap();
        untrusted.relays.set(vec![at("hub-2", "FRA")]);
        assert_eq!(ask(&untrusted, Some("8f1e-AMS"), Some("192.0.2.7"), loopback).await, None);
    }

    /// A node finds itself behind its relay host whichever apps its network serves, `yo` or not.
    #[tokio::test]
    async fn a_node_knows_itself_whatever_its_apps_are() {
        use crate::config::AppConfig;
        for names in [&["yo"][..], &["alpha"], &["alpha", "beta"]] {
            let apps = names.iter().map(|name| AppConfig::for_tests(name)).collect();
            let push = Arc::new(crate::push::Recorder::default());
            let hub = Hub::new(Config { apps, ..Config::for_tests() }, push).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let serving = tokio::spawn(hub.clone().serve(listener, std::future::pending::<()>()));
            assert_eq!(hub.answers_at(&reqwest::Client::new(), &base).await, Ok(()), "{names:?}");
            serving.abort();
        }
    }

    fn at(node: &str, colo: &str) -> Candidate {
        Candidate {
            node: node.into(),
            host: HeaderValue::from_str(&format!("{node}.example.org")).unwrap(),
            place: colo::place(colo).unwrap(),
        }
    }

    fn named(from: &str, candidates: &[Candidate], key: &str) -> Option<String> {
        nearest(colo::place(from).unwrap(), candidates, key.as_bytes()).map(|c| c.node.clone())
    }

    #[test]
    fn each_data_centre_gets_the_node_nearest_it() {
        let mesh = [at("hub-2", "FRA"), at("hub-4", "NRT"), at("hub-5", "ORD")];
        for (from, node) in [
            ("FRA", "hub-2"),
            ("AMS", "hub-2"),
            ("ARN", "hub-2"),
            ("DXB", "hub-2"),
            ("NRT", "hub-4"),
            ("KIX", "hub-4"),
            ("SIN", "hub-4"),
            ("SYD", "hub-4"),
            ("ORD", "hub-5"),
            ("LAX", "hub-5"),
            ("SEA", "hub-5"),
            ("GRU", "hub-5"),
        ] {
            assert_eq!(named(from, &mesh, "203.0.113.7").as_deref(), Some(node), "{from}");
        }
        assert_eq!(named("FRA", &[], "x"), None, "none to name");
    }

    #[test]
    fn a_node_down_is_left_out_and_the_next_nearest_named() {
        let mesh = [at("hub-4", "NRT"), at("hub-5", "ORD")];
        assert_eq!(named("AMS", &mesh, "a").as_deref(), Some("hub-5"));
        assert_eq!(named("SEA", &mesh[..1], "a").as_deref(), Some("hub-4"));
    }

    #[test]
    fn ties_go_by_the_address_the_same_each_time_and_spread() {
        // Two nodes in one place, a third far away: the far one never, the two each for some addresses.
        let mesh = [at("hub-a", "FRA"), at("hub-b", "FRA"), at("hub-c", "NRT")];
        let mut seen = std::collections::HashMap::new();
        for i in 0..200 {
            let key = format!("198.51.100.{i}");
            let first = named("AMS", &mesh, &key).unwrap();
            assert_eq!(named("AMS", &mesh, &key).unwrap(), first, "the same address, the same node");
            *seen.entry(first).or_insert(0) += 1;
        }
        assert_eq!(seen.get("hub-c"), None);
        assert!(seen["hub-a"] > 50 && seen["hub-b"] > 50, "{seen:?}");
        // Within TIE_KM counts as as near (AMS and a place 60 km from it); beyond, the nearer alone.
        let near = Candidate { place: (52.8, 4.8), ..at("hub-n", "AMS") };
        let pair = [at("hub-m", "AMS"), near];
        let both: std::collections::HashSet<_> =
            (0..100).map(|i| named("AMS", &pair, &i.to_string()).unwrap()).collect();
        assert_eq!(both.len(), 2, "{both:?}");
        assert_eq!(named("AMS", &[at("hub-m", "AMS"), at("hub-f", "FRA")], "k").as_deref(), Some("hub-m"));
        // A node going moves only the addresses it had.
        let without_b = [at("hub-a", "FRA"), at("hub-c", "NRT")];
        for i in 0..100 {
            let key = format!("198.51.100.{i}");
            if named("AMS", &mesh, &key).as_deref() == Some("hub-a") {
                assert_eq!(named("AMS", &without_b, &key).as_deref(), Some("hub-a"));
            }
        }
    }
}
