//! The nearest node (spec 4.1 Relay): transport only. A hub's answers that came through its proxy name the mesh's
//! live node nearest the proxy's data centre the request came in through (`Oy-Relay`, a host name of its own in front
//! of that node alone). The client keeps it (`Relay`, also across restarts by a file of the app's) and sends there what
//! it sends wrapped in OHTTP and its ticket transfers (`Relayed`), nothing else: discovery, help, every direct request
//! and everything that binds the hub's identity (its pinned OHTTP keys, trust roots, the vault's scope) stay with the
//! shared host. A relay that fails is left for a while; the request goes once more to the shared host (whose
//! answer names the next relay) only when no hub can have taken it, or when taking it twice changes nothing
//! (`idempotent`): nothing is lost or taken twice by the relay. What a hub may have had goes in a new wrapping
//! (`Ohttp`): it refuses the same one as a replay (`400`).
//!
//! The platform's transport reaches the relay by `HEADER_HOST` on the request: never sent, it swaps the base URL's host
//! for that one and keeps everything else (scheme, path, connection pools by line). A transport that does not know the
//! header sends it along to the shared host, which ignores it: the request goes as before.

use crate::net::{Response, Transport};
use oyip::net::api;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// On a request to the platform's transport only, never sent: the host to send it to instead of the base URL's.
pub const HEADER_HOST: &str = "oy-relay-host";
/// The longest a relay that failed is left before it is tried again (named again meanwhile or not).
pub const RESTING: Duration = Duration::from_secs(300);
/// How long after its first failure, the second in a row, and each one after: most are the phone's (another network, a
/// connection dead after a sleep) and over at once.
const RESTS: [Duration; 3] = [Duration::from_secs(10), Duration::from_secs(60), RESTING];
/// How long after such a rest a relay still answers before its failures are over: longer than a request may hang there
/// (70 s on Android).
const PROVEN: Duration = Duration::from_secs(90);

/// Whether a request may go to a relay: an OHTTP post or a ticket transfer, nothing else (spec 4.1 Relay). Every
/// direct request stays with the shared host whatever the relay.
pub fn relayed_path(method: &str, path: &str) -> bool {
    // A ticket is one base64url segment: nothing else under the prefix (no `/`, no `..`, no query).
    let ticket = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    (method == "POST" && path == api::OHTTP)
        || (matches!(method, "PUT" | "GET")
            && path.strip_prefix(api::TICKETS).and_then(|t| t.strip_prefix('/')).is_some_and(ticket))
}

/// A line's answer with its headers, or its transport failure.
type Answered = Result<(Response, Vec<(String, String)>), String>;

/// What a relay's answer says of the request.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// Its answer (the hub's, or a refusal of the hub's like a `429`).
    Answered,
    /// Provably never handed to a hub, by the proxy's own word: `421` (the proxy will not answer for that name) and
    /// `530` (no connector of the name's tunnel to hand it to). Nothing else counts as that: the proxy's `404` or
    /// `503` look like a hub's own (a ticket transfer's after a write of unknown outcome), and a `522` may come after
    /// the node had the request.
    NotTaken,
    /// No answer (a timeout, a lost connection, any transport failure) or any other `5xx`: a hub may have taken it.
    Unknown,
}

fn judged(answer: &Answered) -> Outcome {
    match answer {
        Err(_) => Outcome::Unknown,
        Ok((r, _)) if matches!(r.status, 421 | 530) => Outcome::NotTaken,
        Ok((r, _)) if r.status >= 500 => Outcome::Unknown,
        // The proxy's "not here" without a hub's word for it: a hub's own refusal is answered as it is.
        Ok((r, _)) if matches!(r.status, 403 | 404) => Outcome::Unknown,
        Ok(_) => Outcome::Answered,
    }
}

/// Whether a refusal is the hub's own (a blob gone): it names a relay on it, which the proxy never does.
fn refused_by_hub(answer: &Answered) -> bool {
    matches!(answer, Ok((r, headers)) if matches!(r.status, 403 | 404)
        && headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(api::HEADER_RELAY)))
}

/// Whether an answer shows that its host is there. A `408` does not: an app's transport may say it of a request it cut
/// off itself.
fn heard(answer: &Answered) -> bool {
    judged(answer) == Outcome::Answered && !matches!(answer, Ok((r, _)) if r.status == 408)
}

/// How the error of a request begins that the platform's transport cut off itself (Yo left the front, another network):
/// it says nothing of the relay, and nobody waits for its answer any more.
pub const CUT: &str = "cut: ";

std::thread_local! {
    /// The wrapped request this thread sends got no answer from a relay that may have passed it on (`watched`): told to
    /// `Ohttp`, which alone knows the request inside and can wrap it anew.
    static UNANSWERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What this thread sends goes to the shared host, whatever relay is named (`shared`).
    static SHARED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `send` past every relay: a request asked again because its relay gave no answer goes to the shared host, never to
/// a relay named meanwhile. A phone that had just learned a new one and went to the background lost its wait at the old
/// one; asked again without a network, the new one, in order, rested for it.
pub(crate) fn shared<T>(send: impl FnOnce() -> T) -> T {
    let before = SHARED.with(|s| s.replace(true));
    let out = send();
    SHARED.with(|s| s.set(before));
    out
}

/// Runs `send`; whether a relay left its wrapped request without an answer, a hub maybe having taken it.
pub(crate) fn watched<T>(send: impl FnOnce() -> T) -> (T, bool) {
    let before = UNANSWERED.with(|u| u.replace(false));
    let out = send();
    (out, UNANSWERED.with(|u| u.replace(before)))
}

/// Whether a request inside OHTTP changes nothing when a hub takes it twice: a list, never a rule by method. Reads
/// that hand out nothing once (a fetch hands out again what was not acknowledged; a blob's ticket ask spends nothing;
/// a certificate or credential is issued anew) and the acknowledgement. Not on it, among others: a delivery (each node
/// keeps what it takes under its own id), a link's bundle (`GET /v1/link/ID` hands it out once), a challenge, a door.
pub fn idempotent(method: &str, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    let under = |prefix: &str| path.strip_prefix(prefix).and_then(|rest| rest.strip_prefix('/'));
    let one = |rest: Option<&str>| rest.is_some_and(|r| !r.is_empty() && !r.contains('/'));
    match method {
        "POST" => path == api::INBOX_ACK,
        "GET" => {
            [api::INBOX, api::CERTIFICATE, api::DEVICES, api::STORAGE, api::GROUP_AUTH, oyip::net::vault::VAULT]
                .contains(&path)
                || one(under("/v1/username"))
                || one(under(api::BLOBS))
                || one(under(api::STORAGE_PAGES))
                || under(api::LINK).and_then(|r| r.strip_suffix("/key")).is_some_and(|id| one(Some(id)))
        }
        _ => false,
    }
}

/// The host part of a URL or host (`https://hub.example.org:443/x` → `hub.example.org`), lower case.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', ':', '?']).next().unwrap_or("").to_ascii_lowercase()
}

/// A relay `Oy-Relay` may name for the shared host `shared`: one label under the same parent domain
/// (`hub.example.org` → `hub-2.example.org`), never the shared host itself, never anywhere else.
pub fn acceptable(shared: &str, relay: &str) -> bool {
    let shared = host_of(shared);
    let Some((_, parent)) = shared.split_once('.') else { return false };
    let Some((label, under)) = relay.split_once('.') else { return false };
    relay != shared
        && under == parent
        && parent.contains('.')
        && (1..=63).contains(&label.len())
        && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// When a relay failed, by both clocks: `Instant` stands still while a phone sleeps deeply (Android, iOS), so that the
/// rest lasted much longer there than its time; the wall clock goes on, but may be set.
struct Failed {
    host: String,
    at: Instant,
    wall: SystemTime,
    /// Which of `RESTS` it has.
    rest: usize,
    /// The shared host answered since: the relay's fault, not the network's.
    elsewhere: bool,
}

impl Failed {
    fn resting(&self, now: Instant, wall: SystemTime) -> bool {
        self.within(RESTS[self.rest], now, wall)
    }

    /// Over once either clock says so; a wall clock set back since says nothing.
    fn within(&self, time: Duration, now: Instant, wall: SystemTime) -> bool {
        now.saturating_duration_since(self.at) < time && wall.duration_since(self.wall).map_or(true, |past| past < time)
    }
}

#[derive(Default)]
struct State {
    /// The relay named last, if acceptable.
    host: Option<String>,
    /// When each relay last failed (`RESTS`), until it answers `PROVEN` after its rest, whether named now or not: one named
    /// again within its rest still rests. Kept for twice `RESTING` at most, for a next failure to rest longer.
    failed: Vec<Failed>,
}

/// Each process's temporary files of a store (`Relay::keep`) apart from each other's.
static KEEPING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The relay of one shared host: what the hub named last, kept in memory and in `store` (one line: the shared host
/// and the relay).
pub struct Relay {
    shared: String,
    store: Option<std::path::PathBuf>,
    state: Mutex<State>,
}

impl Relay {
    /// For the shared host `shared` (its URL or host), with the relay kept in `store` from before if it is one of
    /// this shared host's.
    pub fn new(shared: &str, store: Option<std::path::PathBuf>) -> Relay {
        let shared = host_of(shared);
        let kept = store.as_ref().and_then(|path| std::fs::read_to_string(path).ok()).unwrap_or_default();
        // "SHARED RELAY": another shared host's relay (a hub of another mesh under the same domain) is not this one's.
        let host = match kept.split_whitespace().collect::<Vec<_>>()[..] {
            [of, host] if of == shared && acceptable(&shared, host) => Some(host.to_owned()),
            _ => None,
        };
        Relay { shared, store, state: Mutex::new(State { host, ..State::default() }) }
    }

    /// Whether this is the relay of the shared host `url` (its URL or host).
    pub fn serves(&self, url: &str) -> bool {
        host_of(url) == self.shared
    }

    /// The relay to send to now: the one named last, unless it rests after a failure (`RESTS`).
    pub fn current(&self, now: Instant) -> Option<String> {
        self.current_at(now, SystemTime::now())
    }

    fn current_at(&self, now: Instant, wall: SystemTime) -> Option<String> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let host = state.host.as_ref()?;
        let resting = state.failed.iter().any(|f| f.host == *host && f.resting(now, wall));
        (!resting).then(|| host.clone())
    }

    /// The relay named last, rested or not (what the app keeps).
    pub fn named(&self) -> Option<String> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).host.clone()
    }

    /// An answer's headers (lower case names): a new acceptable `Oy-Relay` is taken, and kept in `store`.
    pub fn learn(&self, headers: &[(String, String)]) {
        let Some((_, named)) = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case(api::HEADER_RELAY)) else {
            return;
        };
        let named = named.trim().to_ascii_lowercase();
        if !acceptable(&self.shared, &named) {
            return;
        }
        // Taken and kept under one lock: two answers at once never keep the older one last.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.host.as_deref() == Some(named.as_str()) {
            return;
        }
        state.host = Some(named.clone());
        self.keep(&named);
    }

    /// A request sent to `host` at `sent` failed (no answer, a timeout, a `5xx`): the relay is left for a while, named now
    /// or later; longer than the last time only if the shared host answered meanwhile. One sent before the last failure
    /// was known is part of that one.
    pub fn failed(&self, host: &str, sent: Instant, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let wall = SystemTime::now();
        state.failed.retain(|f| f.within(2 * RESTING, now, wall));
        let last = state.failed.iter().position(|f| f.host == host);
        if last.is_some_and(|i| sent < state.failed[i].at) {
            return;
        }
        let rest = last.map(|i| state.failed.swap_remove(i)).map_or(0, |f| f.rest + usize::from(f.elsewhere));
        let rest = rest.min(RESTS.len() - 1);
        state.failed.push(Failed { host: host.to_owned(), at: now, wall, rest, elsewhere: false });
    }

    /// `host` answered: its failures are over once it has done so for `PROVEN` after the last one's rest. Sooner, a node that
    /// answers some requests and leaves others without one would rest 10 s each time, or not at all.
    fn answered(&self, host: &str, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let wall = SystemTime::now();
        state.failed.retain(|f| f.host != host || f.within(RESTS[f.rest] + PROVEN, now, wall));
    }

    /// The shared host answered: the network is there.
    fn elsewhere(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.failed.iter_mut().for_each(|f| f.elsewhere = true);
    }

    /// Into `store`, beside it first (a file of this process's and this write's own) and then renamed over it: a
    /// reader sees the old line or the new one.
    fn keep(&self, host: &str) {
        let Some(path) = &self.store else { return };
        let n = KEEPING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let next = path.with_extension(format!("next-{}-{n}", std::process::id()));
        if std::fs::write(&next, format!("{} {host}\n", self.shared)).is_ok() && std::fs::rename(&next, path).is_ok() {
            return;
        }
        let _ = std::fs::remove_file(&next);
    }
}

/// A line of the platform's transport whose OHTTP posts and ticket transfers go to the relay (`Relay`), every other
/// request as before; every answer's `Oy-Relay` learned. After a relay's failure (an error, a `5xx`) the same request
/// goes once more to the shared host if no hub can have had it; a wrapped one that a hub may have had is `Ohttp`'s to
/// send again.
pub struct Relayed {
    line: Arc<dyn Transport>,
    relay: Arc<Relay>,
}

impl Relayed {
    pub fn new(line: Arc<dyn Transport>, relay: Arc<Relay>) -> Relayed {
        Relayed { line, relay }
    }
}

impl Transport for Relayed {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        self.request_headers(method, path, headers, body).map(|(response, _)| response)
    }

    fn request_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(Response, Vec<(String, String)>), String> {
        // Nobody else names the relay: a header of that name from a caller is dropped, never followed.
        let plain: Vec<(String, String)> =
            headers.iter().filter(|(name, _)| !name.eq_ignore_ascii_case(HEADER_HOST)).cloned().collect();
        let relay = relayed_path(method, path) && !SHARED.with(|s| s.get());
        let relay = relay.then(|| self.relay.current(Instant::now())).flatten();
        if let Some(host) = relay {
            let mut via = plain.clone();
            via.push((HEADER_HOST.to_owned(), host.clone()));
            let sent = Instant::now();
            let answer = self.line.request_headers(method, path, &via, body);
            let outcome = judged(&answer);
            if heard(&answer) {
                self.relay.answered(&host, Instant::now());
            }
            if outcome == Outcome::Answered {
                if let Ok((_, headers)) = &answer {
                    self.relay.learn(headers);
                }
                return answer;
            }
            if matches!(&answer, Err(why) if why.starts_with(CUT)) {
                return answer;
            }
            if path == api::OHTTP || !refused_by_hub(&answer) {
                self.relay.failed(&host, sent, Instant::now());
            }
            // Nothing lost or taken twice: once more to the shared host only when no hub took it, or when taking it
            // twice changes nothing (a ticket's download, which spends no fetch). A wrapped one never as it is: a hub
            // that had it refuses the same wrapping (`Ohttp` wraps a listed one anew). Nor an upload by ticket: its
            // failure is the request's, as without a relay (the app's own retry asks a new ticket, and the hub answers
            // 409 for a blob it holds).
            if outcome == Outcome::Unknown && path == api::OHTTP {
                UNANSWERED.with(|u| u.set(true));
                return answer;
            }
            if outcome == Outcome::Unknown && method != "GET" {
                return answer;
            }
        }
        let answer = self.line.request_headers(method, path, &plain, body);
        if heard(&answer) {
            self.relay.elsewhere();
        }
        let (response, answer) = answer?;
        self.relay.learn(&answer);
        Ok((response, answer))
    }

    fn authenticated(&self) -> bool {
        self.line.authenticated()
    }

    fn warm(&self) {
        self.line.warm()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A status and the relay it names, or a transport failure.
    type Answer = Result<(u16, Option<&'static str>), String>;
    /// How a line answers, by the relay host a request went to (none: the shared host).
    type Answers = Box<dyn Fn(Option<&str>) -> Answer + Send + Sync>;

    /// A line that records each request (path and the relay header) and answers by the host it went to.
    struct Line {
        sent: Mutex<Vec<(String, Option<String>)>>,
        answer: Answers,
    }

    impl Line {
        fn new(answer: impl Fn(Option<&str>) -> Answer + Send + Sync + 'static) -> Arc<Line> {
            Arc::new(Line { sent: Mutex::default(), answer: Box::new(answer) })
        }

        fn sent(&self) -> Vec<(String, Option<String>)> {
            std::mem::take(&mut self.sent.lock().unwrap())
        }
    }

    impl Transport for Line {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> Result<Response, String> {
            unreachable!("Relayed asks for the headers")
        }

        fn request_headers(
            &self,
            _: &str,
            path: &str,
            headers: &[(String, String)],
            _: &[u8],
        ) -> Result<(Response, Vec<(String, String)>), String> {
            let host = headers.iter().find(|(n, _)| n == HEADER_HOST).map(|(_, v)| v.clone());
            self.sent.lock().unwrap().push((path.to_owned(), host.clone()));
            let (status, named) = (self.answer)(host.as_deref())?;
            let answer = named.map(|n| vec![(api::HEADER_RELAY.to_owned(), n.to_owned())]).unwrap_or_default();
            Ok((Response { status, body: vec![] }, answer))
        }
    }

    const SHARED: &str = "https://hub.example.org";

    fn relayed(line: &Arc<Line>, store: Option<std::path::PathBuf>) -> (Relayed, Arc<Relay>) {
        let relay = Arc::new(Relay::new(SHARED, store));
        (Relayed::new(line.clone(), relay.clone()), relay)
    }

    #[test]
    fn the_relay_named_is_learned_and_ohttp_and_tickets_go_there() {
        let line = Line::new(|_| Ok((200, Some("hub-2.example.org"))));
        let (relayed, relay) = relayed(&line, None);
        relayed.request("POST", "/v1/ohttp", &[], b"x").unwrap();
        assert_eq!(line.sent(), [("/v1/ohttp".to_owned(), None)], "none known: the shared host");
        assert_eq!(relay.named().as_deref(), Some("hub-2.example.org"));
        relayed.request("POST", "/v1/ohttp", &[], b"x").unwrap();
        relayed.request("PUT", "/v1/blobs/t/abc", &[], b"x").unwrap();
        relayed.request("GET", "/v1/blobs/t/abc", &[], b"").unwrap();
        let to = Some("hub-2.example.org".to_owned());
        assert_eq!(
            line.sent(),
            [
                ("/v1/ohttp".to_owned(), to.clone()),
                ("/v1/blobs/t/abc".to_owned(), to.clone()),
                ("/v1/blobs/t/abc".to_owned(), to)
            ]
        );
    }

    #[test]
    fn nothing_outside_ohttp_ever_goes_to_a_relay() {
        let line = Line::new(|_| Ok((200, Some("hub-2.example.org"))));
        let (relayed, _) = relayed(&line, None);
        relayed.request("POST", "/v1/ohttp", &[], b"").unwrap();
        line.sent();
        // Direct OyIP routes, discovery, help, admin, a blob by id, the OHTTP keys: the shared host, always; a caller's
        // own relay header is dropped.
        let smuggled = [(HEADER_HOST.to_owned(), "hub-2.example.org".to_owned())];
        for (method, path) in [
            ("POST", "/v1/inbox/abc"),
            ("GET", "/v1/inbox?wait=30"),
            ("POST", "/v1/lookup"),
            ("POST", "/v1/register"),
            ("GET", "/.well-known/yo-hub"),
            ("GET", "/.well-known/yo-ohttp"),
            ("GET", "/.well-known/yo-trust-root"),
            ("POST", "/v1/help/messages"),
            ("GET", "/v1/admin/users"),
            ("PUT", "/v1/blobs/abc"),
            ("GET", "/v1/blobs/abc"),
            ("DELETE", "/v1/blobs/t/abc"),
            ("GET", "/v1/ohttp"),
            ("POST", "/v1/ohttpx"),
            ("POST", "/v1/ohttp?x=1"),
            ("PUT", "/v1/blobs/t/"),
            ("GET", "/v1/blobs/t/a/../../inbox"),
            ("GET", "/v1/blobs/t/abc?wait=1"),
            ("GET", "/v1/blobs/tabc"),
        ] {
            relayed.request(method, path, &smuggled, b"").unwrap();
            assert_eq!(line.sent(), [(path.to_owned(), None)], "{method} {path}");
            assert!(!relayed_path(method, path), "{method} {path}");
        }
    }

    #[test]
    fn a_relay_that_never_passed_it_on_sends_once_more_to_the_shared_host_and_rests() {
        // By the proxy's own word never handed to a hub: 421 (not answered for that name), 530 (no connector).
        for failure in [421u16, 530] {
            let line = Line::new(move |host| match host {
                Some(_) => Ok((failure, None)),
                None => Ok((200, Some("hub-2.example.org"))),
            });
            let (relayed, relay) = relayed(&line, None);
            relayed.request("POST", "/v1/ohttp", &[], b"").unwrap();
            line.sent();
            // Whatever is inside: still once more, as nothing took it.
            let answer = relayed.request("POST", "/v1/ohttp", &[], b"x").unwrap();
            assert_eq!(answer.status, 200, "{failure}: the shared host's answer");
            let to = Some("hub-2.example.org".to_owned());
            assert_eq!(line.sent(), [("/v1/ohttp".to_owned(), to), ("/v1/ohttp".to_owned(), None)], "{failure}");
            // Named again by that answer, it rests: the shared host meanwhile, then the relay again.
            relayed.request("POST", "/v1/ohttp", &[], b"").unwrap();
            assert_eq!(line.sent(), [("/v1/ohttp".to_owned(), None)], "{failure}: resting");
            assert_eq!(relay.current(Instant::now() + RESTS[0]).as_deref(), Some("hub-2.example.org"));
        }
        // The shared host failing too: that failure is the caller's, as without a relay; two tries, no more.
        let line = Line::new(|host| match host {
            Some(_) => Ok((530, None)),
            None => Err("offline".into()),
        });
        let (relayed, relay) = relayed(&line, None);
        relay.learn(&[("oy-relay".into(), "hub-2.example.org".into())]);
        assert_eq!(relayed.request("POST", "/v1/ohttp", &[], b"").unwrap_err(), "offline");
        assert_eq!(line.sent().len(), 2);
    }

    #[test]
    fn a_relay_that_may_have_passed_it_on_sends_again_only_what_is_safe_twice() {
        let to = || Some("hub-2.example.org".to_owned());
        // No answer, a 5xx after the hub may have taken it (522 included: the origin may have had it), and the
        // proxy's 403, 404 or 503, which look like a hub's own.
        let failures = [Err("timed out".to_owned()), Err("connection refused".to_owned())]
            .into_iter()
            .chain([403u16, 404, 502, 503, 504, 520, 522, 524].map(|s| Ok((s, None))));
        for failure in failures {
            let failure: Arc<Answer> = Arc::new(failure);
            let line = {
                let failure = failure.clone();
                Line::new(move |host| match host {
                    Some(_) => (*failure).clone(),
                    None => Ok((200, Some("hub-2.example.org"))),
                })
            };
            let fresh = || {
                let (relayed, relay) = relayed(&line, None);
                relay.learn(&[("oy-relay".into(), "hub-2.example.org".into())]);
                (relayed, relay)
            };
            // A delivery (or any other change inside OHTTP): the relay's failure is the request's, never sent twice.
            let (relayed, relay) = fresh();
            let got = relayed.request("POST", "/v1/ohttp", &[], b"x");
            assert!(
                got.as_ref().map_or(true, |r| r.status != 200),
                "{failure:?}: the relay's own failure, not the shared host's 200"
            );
            assert_eq!(line.sent(), [("/v1/ohttp".to_owned(), to())], "{failure:?}: once only");
            assert_eq!(relay.current(Instant::now()), None, "{failure:?}: resting, the next goes to the shared host");
            // `Ohttp` hears of it, for a read inside to go in a new wrapping.
            let (relayed, _) = fresh();
            assert!(watched(|| relayed.request("POST", "/v1/ohttp", &[], b"x")).1, "{failure:?}");
            assert_eq!(line.sent().len(), 1, "{failure:?}: never the same wrapping twice");
            // A ticket's download spends no fetch: once more. An upload by ticket: never twice from here.
            let (relayed, _) = fresh();
            assert_eq!(relayed.request("GET", "/v1/blobs/t/abc", &[], b"").unwrap().status, 200);
            assert_eq!(line.sent().len(), 2, "{failure:?}: a ticket's download");
            let (relayed, _) = fresh();
            let _ = relayed.request("PUT", "/v1/blobs/t/abc", &[], b"x");
            assert_eq!(line.sent().len(), 1, "{failure:?}: an upload by ticket, once");
        }
        // What the inside is safe to take twice: a list; deliveries, take-once reads and every change not.
        for (method, path, safe) in [
            ("GET", "/v1/link/abc", false),
            ("GET", "/v1/link/abc/key", true),
            ("GET", "/v1/attest/challenge", false),
            ("GET", "/v1/door/abc", false),
            ("GET", "/v1/backup/abc", false),
            ("GET", "/v1/blobs/abc", true),
            ("GET", "/v1/blobs/abc/x", false),
            ("GET", "/v1/username/someone", true),
            ("GET", "/v1/vault", true),
            ("HEAD", "/v1/inbox", false),
            ("GET", "/v1/inbox?wait=0", true),
            ("GET", "/v1/certificate", true),
            ("POST", "/v1/inbox/ack", true),
            ("POST", "/v1/inbox/abc", false),
            ("POST", "/v1/register", false),
            ("PUT", "/v1/storage", false),
            ("GET", "/v1/storage/pages/0", true),
            ("PUT", "/v1/storage/pages", false),
            ("POST", "/v1/groups/abc", false),
            ("PUT", "/v1/blobs/abc", false),
            ("DELETE", "/v1/blobs/abc", false),
        ] {
            assert_eq!(idempotent(method, path), safe, "{method} {path}");
        }
    }

    #[test]
    fn a_failed_relay_rests_even_when_named_again_after_another() {
        let relay = Relay::new(SHARED, None);
        let (now, named) = (Instant::now(), |host: &str| vec![("oy-relay".to_owned(), host.to_owned())]);
        relay.learn(&named("hub-2.example.org"));
        relay.failed("hub-2.example.org", now, now);
        relay.learn(&named("hub-4.example.org"));
        assert_eq!(relay.current(now).as_deref(), Some("hub-4.example.org"));
        relay.learn(&named("hub-2.example.org"));
        assert_eq!(relay.current(now + RESTS[0] / 2), None, "still resting");
        assert_eq!(relay.current(now + RESTS[0]).as_deref(), Some("hub-2.example.org"));
        // A failure of one not named now (a request under way when another was learned) counts too.
        relay.failed("hub-4.example.org", now, now);
        relay.learn(&named("hub-4.example.org"));
        assert_eq!(relay.current(now), None);
    }

    #[test]
    fn a_rest_ends_by_the_wall_clock_too() {
        let relay = Relay::new(SHARED, None);
        relay.learn(&[("oy-relay".into(), "hub-2.example.org".into())]);
        let (now, wall) = (Instant::now(), SystemTime::now());
        relay.failed("hub-2.example.org", now, now);
        // The phone slept: a second by its steady clock, ten minutes in truth.
        let second = now + Duration::from_secs(1);
        assert_eq!(relay.current_at(second, wall + RESTS[0] / 2), None, "still resting");
        assert_eq!(relay.current_at(second, wall + 2 * RESTS[0]).as_deref(), Some("hub-2.example.org"));
        // Its clock set back meanwhile: the steady one counts.
        assert_eq!(relay.current_at(second, wall - 2 * RESTS[0]), None);
        assert_eq!(relay.current_at(now + RESTS[0], wall - 2 * RESTS[0]).as_deref(), Some("hub-2.example.org"));
    }

    const NODE: &str = "hub-2.example.org";

    /// A relay named, and the time `s` seconds from its start.
    fn named() -> (Relay, impl Fn(u64) -> Instant) {
        let relay = Relay::new(SHARED, None);
        relay.learn(&[("oy-relay".into(), NODE.into())]);
        let start = Instant::now();
        (relay, move |s| start + Duration::from_secs(s))
    }

    #[test]
    fn after_one_fault_the_relay_is_back_within_seconds() {
        let (relay, at) = named();
        relay.failed(NODE, at(0), at(1));
        relay.elsewhere();
        assert_eq!(relay.current(at(10)), None, "resting");
        assert_eq!(relay.current(at(11)).as_deref(), Some(NODE));
        // It answers: the next fault is a first one again.
        relay.answered(NODE, at(101));
        relay.failed(NODE, at(110), at(111));
        assert_eq!(relay.current(at(121)).as_deref(), Some(NODE));
    }

    #[test]
    fn a_node_down_for_long_is_asked_ever_more_rarely() {
        let (relay, at) = named();
        // An hour, a request each second; each at the relay fails at once, each at the shared host is answered.
        let mut asked = Vec::new();
        for s in 0..3600 {
            match relay.current(at(s)) {
                Some(_) => {
                    asked.push(s);
                    relay.failed(NODE, at(s), at(s));
                }
                None => relay.elsewhere(),
            }
        }
        assert_eq!(asked[..5], [0, 10, 70, 370, 670]);
        assert_eq!(asked.len(), 14, "two more in the hour than with 5 minutes each time");
    }

    #[test]
    fn without_any_network_the_rest_does_not_grow() {
        let (relay, at) = named();
        // Out of reach for ten minutes: the shared host answers no more than the relay.
        for s in (0..600).step_by(10) {
            assert_eq!(relay.current(at(s)).as_deref(), Some(NODE), "{s}");
            relay.failed(NODE, at(s), at(s));
        }
        assert_eq!(relay.current(at(600)).as_deref(), Some(NODE), "back with the network");
    }

    #[test]
    fn what_was_asked_before_a_fault_was_known_is_the_same_fault() {
        let (relay, at) = named();
        // Five at once, and a long wait that hangs on: one fault, its rest neither longer nor begun anew.
        for _ in 0..5 {
            relay.failed(NODE, at(0), at(2));
            relay.elsewhere();
        }
        assert_eq!(relay.current(at(12)).as_deref(), Some(NODE));
        relay.failed(NODE, at(0), at(60));
        assert_eq!(relay.current(at(60)).as_deref(), Some(NODE));
    }

    #[test]
    fn a_long_rest_ends_and_is_forgotten_while_the_phone_sleeps() {
        let (relay, at) = named();
        for s in [0, 10, 70] {
            relay.failed(NODE, at(s), at(s));
            relay.elsewhere();
        }
        let wall = SystemTime::now();
        assert_eq!(relay.current_at(at(71), wall + RESTING / 2), None, "still resting");
        // Asleep: a second by its steady clock, five minutes in truth.
        assert_eq!(relay.current_at(at(71), wall + RESTING + RESTS[0]).as_deref(), Some(NODE));
        // Faults long ago make no new one longer.
        relay.failed(NODE, at(1000), at(1000));
        assert_eq!(relay.current(at(1010)).as_deref(), Some(NODE));
    }

    /// An hour at a node that answers short requests (each second one) and leaves every tenth, a send, without an answer for
    /// `hangs` seconds: how many sends waited in vain.
    fn waits_in_an_hour(hangs: u64, beside: bool) -> usize {
        let (relay, at) = named();
        let (mut waits, mut pending) = (0, Vec::new());
        for s in 0..3600 {
            pending.retain(|sent: &u64| {
                let over = s >= sent + hangs;
                if over {
                    relay.failed(NODE, at(*sent), at(s));
                }
                !over
            });
            match (relay.current(at(s)), s % 10) {
                (Some(_), 0) => {
                    waits += 1;
                    pending.push(s);
                }
                (Some(_), _) if beside || pending.is_empty() => relay.answered(NODE, at(s)),
                (Some(_), _) => {}
                (None, _) => relay.elsewhere(),
            }
        }
        waits
    }

    #[test]
    fn a_node_that_answers_some_and_not_others_is_asked_ever_more_rarely() {
        for hangs in [5, 15, 70] {
            let (one_at_a_time, beside) = (waits_in_an_hour(hangs, false), waits_in_an_hour(hangs, true));
            eprintln!(
                "in vain in an hour, {hangs} s each: {one_at_a_time} alone, {beside} with others answered beside it"
            );
            assert!(one_at_a_time <= 90 && beside <= 90, "{hangs}: {one_at_a_time} {beside}");
        }
    }

    #[test]
    fn an_answer_does_not_end_a_rest() {
        let (relay, at) = named();
        relay.failed(NODE, at(5), at(20));
        relay.answered(NODE, at(21));
        assert_eq!(relay.current(at(22)), None);
    }

    #[test]
    fn a_node_that_refuses_the_wrapping_itself_or_is_full_rests() {
        // No OHTTP key at that node, or not this one: the hub's own 404, which names a relay.
        for (method, path, status) in [("POST", "/v1/ohttp", 404), ("PUT", "/v1/blobs/t/abc", 507)] {
            let line = Line::new(move |host| Ok((if host.is_some() { status } else { 200 }, Some(NODE))));
            let (relayed, relay) = relayed(&line, None);
            relay.learn(&[("oy-relay".into(), NODE.into())]);
            let _ = relayed.request(method, path, &[], b"");
            let again = relayed.request(method, path, &[], b"").unwrap().status;
            assert_eq!(again, 200, "{path}");
        }
    }

    #[test]
    fn a_hubs_own_refusal_of_a_ticket_leaves_the_relay_in_use() {
        // A photo gone at the hub: the hub's word, as it names a relay; the proxy's own names none. A full store rests: another
        // node has room.
        for (status, by_hub) in [(404, true), (403, true), (507, true), (404, false), (502, true), (530, true)] {
            let line = Line::new(move |_| Ok((status, by_hub.then_some(NODE))));
            let (relayed, relay) = relayed(&line, None);
            relay.learn(&[("oy-relay".into(), NODE.into())]);
            let _ = relayed.request("GET", "/v1/blobs/t/abc", &[], b"");
            assert_eq!(line.sent().len(), 2, "{status}: once more, as before");
            let used = by_hub && matches!(status, 403 | 404);
            assert_eq!(relay.current(Instant::now()).is_some(), used, "{status} {by_hub}");
        }
    }

    #[test]
    fn answers_at_the_relay_and_at_the_shared_host_are_noted() {
        // The status at the relay; the shared host answers always.
        let at_node = Arc::new(std::sync::atomic::AtomicU16::new(530));
        let line = {
            let at_node = at_node.clone();
            Line::new(move |host| Ok((host.map_or(200, |_| at_node.load(std::sync::atomic::Ordering::Relaxed)), None)))
        };
        let (relayed, relay) = relayed(&line, None);
        relay.learn(&[("oy-relay".into(), NODE.into())]);
        let ask = || relayed.request("POST", "/v1/ohttp", &[], b"").unwrap();
        ask();
        // The shared host answered: a second fault rests longer.
        let later = Instant::now() + RESTS[0];
        relay.failed(NODE, later, later);
        assert_eq!(relay.current(later + RESTS[0]), None);
        assert_eq!(relay.current(later + RESTS[1]).as_deref(), Some(NODE));
        // A `408` is the app's own word for a request it cut off (Android): no answer of the relay's.
        for (status, over) in [(408, false), (200, true)] {
            at_node.store(status, std::sync::atomic::Ordering::Relaxed);
            {
                let mut state = relay.state.lock().unwrap();
                state.failed.clear();
                let ago = RESTS[0] + PROVEN;
                state.failed.push(Failed {
                    host: NODE.into(),
                    at: Instant::now() - ago,
                    wall: SystemTime::now() - ago,
                    rest: 0,
                    elsewhere: true,
                });
            }
            ask();
            assert_eq!(relay.state.lock().unwrap().failed.is_empty(), over, "{status}");
        }
    }

    #[test]
    fn a_relays_own_refusal_below_500_is_its_answer() {
        let line = Line::new(|_| Ok((429, Some("hub-2.example.org"))));
        let (relayed, relay) = relayed(&line, None);
        relay.learn(&[("oy-relay".into(), "hub-2.example.org".into())]);
        assert_eq!(relayed.request("POST", "/v1/ohttp", &[], b"").unwrap().status, 429);
        assert_eq!(line.sent().len(), 1, "not sent twice");
    }

    #[test]
    fn only_a_sibling_of_the_shared_host_is_taken() {
        for good in ["hub-2.example.org", "hub-14.example.org", "a.example.org"] {
            assert!(acceptable(SHARED, good), "{good}");
        }
        for bad in [
            "hub.example.org",
            "x.hub.example.org",
            "hub-2.example.net",
            "evil.org",
            "hub-2.example.org.evil.org",
            "-a.example.org",
            "hub_2.example.org",
            "Hub-2.example.org",
            "",
            "example.org",
        ] {
            assert!(!acceptable(SHARED, bad), "{bad}");
        }
        assert!(!acceptable("localhost", "a.localhost"), "no parent domain");
        assert!(!acceptable("hub.org", "a.org"), "a parent that is a top-level domain");
        let line = Line::new(|_| Ok((200, Some("evil.org"))));
        let (relayed, relay) = relayed(&line, None);
        relayed.request("POST", "/v1/ohttp", &[], b"").unwrap();
        assert_eq!(relay.named(), None);
    }

    #[test]
    fn the_relay_is_kept_across_restarts_for_its_shared_host_only() {
        let dir = std::env::temp_dir().join(format!("oy-relay-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("relay");
        let relay = Relay::new(SHARED, Some(store.clone()));
        relay.learn(&[("Oy-Relay".into(), " HUB-5.example.org ".into())]);
        assert_eq!(std::fs::read_to_string(&store).unwrap(), "hub.example.org hub-5.example.org\n");
        assert_eq!(Relay::new(SHARED, Some(store.clone())).named().as_deref(), Some("hub-5.example.org"));
        // Another hub's, even under the same domain (a test network beside the live one): not this one's.
        assert_eq!(Relay::new("https://dev.example.org", Some(store.clone())).named(), None, "another hub's");
        for bad in ["hub.example.org evil.org\n", "hub-5.example.org\n", "", "hub.example.org a.example.org x\n"] {
            std::fs::write(&store, bad).unwrap();
            assert_eq!(Relay::new(SHARED, Some(store.clone())).named(), None, "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
