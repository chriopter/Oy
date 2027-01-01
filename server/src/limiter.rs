//! Rate limits and the replay cache, in memory: a restart forgets them, which costs at most one window.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Limiter {
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl Limiter {
    /// Drops buckets idle for `idle` (a day: full again), run periodically.
    pub fn forget_idle(&self, idle: Duration) {
        let now = Instant::now();
        self.buckets.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, (_, at)| now.duration_since(*at) < idle);
    }

    /// Takes one token from the bucket `key`, which holds `per` and refills `per` every `window`.
    pub fn allow(&self, key: String, per: u32, window: Duration) -> bool {
        per == u32::MAX || self.take(key, 1, per.into(), window).is_ok()
    }

    /// `cost` tokens from the bucket `key`, which holds `size` and gets as many back every `window`; else none, and
    /// the ms until there are enough. `u64::MAX`: no limit.
    pub fn take(&self, key: String, cost: u64, size: u64, window: Duration) -> Result<(), u64> {
        if size == u64::MAX {
            return Ok(());
        }
        let rate = size.max(1) as f64 / window.as_secs_f64();
        let cost = cost.min(size.max(1)) as f64;
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let (tokens, at) = buckets.entry(key).or_insert((size as f64, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * rate).min(size as f64);
        *at = now;
        if *tokens >= cost {
            *tokens -= cost;
            Ok(())
        } else {
            Err((((cost - *tokens) / rate) * 1000.0).ceil() as u64)
        }
    }

    /// One token of `take` back into the bucket `key`, which holds `size`.
    pub fn give_back(&self, key: &str, size: u64) {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((tokens, _)) = buckets.get_mut(key) {
            *tokens = (*tokens + 1.0).min(size as f64);
        }
    }
}

/// Places under way by key: a device's inbox requests, a user's uploads, a blob id's upload.
pub type Places = Mutex<HashMap<[u8; 16], u32>>;

/// A place taken (`take_place`), given back when dropped.
pub struct Place {
    places: Arc<Places>,
    key: [u8; 16],
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut places = self.places.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = places.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                places.remove(&self.key);
            }
        }
    }
}

/// One more place for `key`, if it holds fewer than `most` and all together fewer than `all`.
pub fn take_place(places: &Arc<Places>, key: [u8; 16], most: u32, all: Option<u32>) -> Option<Place> {
    let mut taken = places.lock().unwrap_or_else(PoisonError::into_inner);
    let free = taken.get(&key).is_none_or(|n| *n < most) && all.is_none_or(|all| taken.values().sum::<u32>() < all);
    if free {
        *taken.entry(key).or_default() += 1;
    }
    free.then(|| Place { places: places.clone(), key })
}

/// Requests' buckets (spec 4.1) by kind (`PAIR`, `NEW`, `RECIPIENT`) and key: tokens, and when (ms).
type Buckets = HashMap<(u8, Vec<u8>), (f64, u64)>;

const PAIR: u8 = 0;
const NEW: u8 = 1;
const RECIPIENT: u8 = 2;
/// What a `429` names them (spec 4.1).
const SCOPES: [&str; 3] = ["pair", "new", "recipient"];

/// Messages to strangers by one number (`Limits::new_contacts_per_day`): so many people new to a sender, half as many
/// messages to one of them (at most 10), fifty times as many to one person from everyone (at most 1000). Each at
/// once, and as many back evenly over a day. `u64::MAX`: no limit.
pub struct Requests {
    pub new_contacts: u64,
    buckets: Mutex<Buckets>,
}

/// The buckets a request took from (`Requests::reserve`).
pub struct Reserved(Vec<(u8, Vec<u8>)>);

/// Refund a refused delivery to its local request bucket (its app's).
pub(crate) struct RequestReservation {
    hub: std::sync::Weak<crate::Hub>,
    requests: Arc<Requests>,
    local: Reserved,
    stored: bool,
}

impl RequestReservation {
    pub(crate) fn stored(mut self) {
        self.stored = true;
    }
}

impl Drop for RequestReservation {
    fn drop(&mut self) {
        if self.stored {
            return;
        }
        if let Some(hub) = self.hub.upgrade() {
            self.requests.give_back(Reserved(std::mem::take(&mut self.local.0)), hub.clock_ms());
        }
    }
}

impl crate::Hub {
    /// A request's tokens from its app's buckets (spec 4.1), given back unless it is stored.
    pub(crate) fn reserve_request(
        self: &Arc<Self>,
        app: &crate::apps::App,
        sender: &[u8],
        recipient: &[u8],
    ) -> crate::error::Res<RequestReservation> {
        let at = self.clock_ms();
        let local = app
            .requests
            .reserve(sender, recipient, at)
            .map_err(|(scope, ms)| crate::error::limited(scope, Some(ms)))?;
        Ok(RequestReservation { hub: Arc::downgrade(self), requests: app.requests.clone(), stored: false, local })
    }
}

impl Requests {
    pub fn new(new_contacts: u64) -> Self {
        Requests { new_contacts, buckets: Mutex::default() }
    }

    /// What a kind of bucket holds, and gets back a day.
    fn size(&self, kind: u8) -> f64 {
        match kind {
            PAIR => (self.new_contacts / 2).clamp(1, 10) as f64,
            NEW => self.new_contacts as f64,
            _ => self.new_contacts.saturating_mul(50).min(1000) as f64,
        }
    }

    /// The ms one token takes to come back.
    fn every(&self, kind: u8) -> f64 {
        crate::request::DAY_MS as f64 / self.size(kind).max(1.0)
    }

    /// Tokens in a bucket now (none there: full).
    fn tokens(&self, buckets: &Buckets, bucket: &(u8, Vec<u8>), now: u64) -> f64 {
        let size = self.size(bucket.0);
        buckets
            .get(bucket)
            .map_or(size, |(tokens, at)| (tokens + now.saturating_sub(*at) as f64 / self.every(bucket.0)).min(size))
    }

    /// One token from each bucket a request counts in, before it is stored: requests sent together cannot all pass
    /// one. The buckets taken from, for `give_back` when it is not stored; else none is, and the one that is empty
    /// longest with the ms until it has a token (`Retry-After`).
    pub fn reserve(&self, sender: &[u8], recipient: &[u8], now: u64) -> Result<Reserved, (&'static str, u64)> {
        if self.new_contacts == u64::MAX {
            return Ok(Reserved(Vec::new()));
        }
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let mut counted =
            vec![(PAIR, [sender, recipient].concat()), (NEW, sender.to_vec()), (RECIPIENT, recipient.to_vec())];
        // Nothing sent to them lately: new to the sender.
        if self.tokens(&buckets, &counted[0], now) < self.size(PAIR) {
            counted.retain(|(kind, _)| *kind != NEW);
        }
        let empty = counted.iter().filter_map(|bucket| {
            let missing = 1.0 - self.tokens(&buckets, bucket, now);
            (missing > 0.0).then(|| (SCOPES[bucket.0 as usize], (missing * self.every(bucket.0)).ceil() as u64))
        });
        if let Some(empty) = empty.max_by_key(|(_, wait)| *wait) {
            return Err(empty);
        }
        for bucket in &counted {
            let tokens = self.tokens(&buckets, bucket, now);
            buckets.insert(bucket.clone(), (tokens - 1.0, now));
        }
        Ok(Reserved(counted))
    }

    /// A reserved request not stored after all: its tokens back.
    pub fn give_back(&self, reserved: Reserved, now: u64) {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        for bucket in reserved.0 {
            let tokens = (self.tokens(&buckets, &bucket, now) + 1.0).min(self.size(bucket.0));
            buckets.insert(bucket, (tokens, now));
        }
    }

    /// Drops the buckets full again: run periodically.
    pub fn forget_full(&self, now: u64) {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        buckets.retain(|(kind, _), (tokens, at)| {
            *tokens + now.saturating_sub(*at) as f64 / self.every(*kind) < self.size(*kind)
        });
    }
}

/// Signatures seen within the time window: each signed request is accepted once. Kept per signer (a device, a
/// backup's id), each with at most `REPLAY_PER_SIGNER` live ones: a signer past that (far past any device's budget
/// within the window) is refused until its oldest expire, so no one key fills the hub's memory.
#[derive(Default)]
pub struct ReplayCache {
    seen: Mutex<HashMap<[u8; 16], Expiries>>,
}

/// A signer's signatures, each with when it expires (ms).
type Expiries = HashMap<[u8; 64], u64>;

/// Live signatures one signer may have: 10 minutes of the window at over 3000 requests a minute (a device's budget is
/// 1200, `requests_per_device_minute`; the operator's bots have none).
pub const REPLAY_PER_SIGNER: usize = 32_768;

impl ReplayCache {
    pub fn seen(&self, signer: &[u8; 16], signature: &[u8; 64], now: u64) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(signer)
            .and_then(|m| m.get(signature))
            .is_some_and(|expiry| *expiry > now)
    }

    /// Drops expired signatures: run periodically.
    pub fn forget_expired(&self, now_ms: u64) {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|_, mine| {
            mine.retain(|_, expiry| *expiry > now_ms);
            !mine.is_empty()
        });
    }

    /// Records a signer's signature valid until `expires_ms`; false when it was seen before, or the signer has
    /// `REPLAY_PER_SIGNER` live ones.
    pub fn first_time(&self, signer: [u8; 16], signature: [u8; 64], now_ms: u64, expires_ms: u64) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = seen.entry(signer).or_default();
        match mine.get(&signature) {
            Some(expiry) if *expiry > now_ms => false,
            _ => {
                if mine.len() >= REPLAY_PER_SIGNER {
                    mine.retain(|_, expiry| *expiry > now_ms);
                    if mine.len() >= REPLAY_PER_SIGNER {
                        return false;
                    }
                }
                mine.insert(signature, expires_ms);
                true
            }
        }
    }

    /// How many signatures are held, of all signers.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).values().map(HashMap::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// By default: 20 new people a day, 10 messages to one of them, then one each 2.4 hours.
    #[test]
    fn one_number_bounds_a_sender_to_strangers() {
        let r = Requests::new(20);
        let (ann, ben) = (&[1u8][..], &[2u8][..]);
        for n in 0..10 {
            assert!(r.reserve(ann, ben, 0).is_ok(), "{n}");
        }
        assert_eq!(r.reserve(ann, ben, 0).err(), Some(("pair", 8_640_000)));
        assert_eq!(r.reserve(ann, ben, 4_320_000).err(), Some(("pair", 4_320_000)), "the rest of it");
        assert!(r.reserve(ann, ben, 8_640_000).is_ok(), "one back");
        // Ben was the first of the day's new ones, and no new one any more.
        let r = Requests::new(20);
        for to in 0..20u8 {
            assert!(r.reserve(ann, &[100 + to], 0).is_ok(), "{to}");
        }
        assert_eq!(r.reserve(ann, ben, 0).err(), Some(("new", 4_320_000)), "one back each 1.2 hours");
        assert!(r.reserve(ann, &[100], 0).is_ok(), "one written to already");
        assert!(r.reserve(ben, ann, 0).is_ok(), "another sender is not held");
        r.forget_full(2 * crate::request::DAY_MS);
        assert!(r.buckets.lock().unwrap().is_empty(), "full again: forgotten");
    }

    #[test]
    fn one_person_takes_so_many_requests_a_day_from_everyone() {
        let r = Requests::new(20);
        for sender in 0..1000u16 {
            assert!(r.reserve(&sender.to_be_bytes(), &[9], 0).is_ok(), "{sender}");
        }
        assert_eq!(r.reserve(&[7], &[9], 0).err(), Some(("recipient", 86_400)), "1000 a day");
        assert!(r.reserve(&[7], &[8], 0).is_ok(), "another person's inbox");
        let none = Requests::new(u64::MAX);
        assert!((0..5000).all(|_| none.reserve(&[1], &[2], 0).is_ok()), "no limit");
    }

    #[test]
    fn more_new_contacts_never_raise_the_pair_or_inbox_limit() {
        use axum::response::IntoResponse;
        let mut config = crate::config::Config::for_tests();
        config.yo_mut().limits.new_contacts_per_day = 100;
        let hub = crate::Hub::new(config, Arc::new(crate::push::Recorder::default())).unwrap();
        let app = hub.apps().default_app().unwrap().clone();
        let send = |from: u16, to: u16| {
            hub.reserve_request(&app, &from.to_be_bytes(), &to.to_be_bytes()).map(RequestReservation::stored)
        };
        let refused = |from, to, scope: &str| {
            let error = send(from, to).unwrap_err();
            assert!(error.1.starts_with(format!("{scope} ").as_bytes()));
            let response = error.into_response();
            assert_eq!(response.status(), 429);
            assert!(response.headers().contains_key("retry-after"));
        };
        for to in 1..=100 {
            send(0, to).unwrap();
        }
        refused(0, 101, "new");
        for _ in 1..10 {
            send(0, 1).unwrap();
        }
        refused(0, 1, "pair");
        for from in 1..=1000 {
            send(from, 101).unwrap();
        }
        refused(1001, 101, "recipient");
        send(1001, 102).unwrap();

        for (n, pair, recipient) in [(1, 1, 50), (7, 3, 350), (20, 10, 1000), (100, 10, 1000)] {
            let requests = Requests::new(n);
            for (kind, count) in [(PAIR, pair), (NEW, n), (RECIPIENT, recipient)] {
                assert_eq!(requests.size(kind), count as f64);
                assert_eq!(requests.every(kind), crate::request::DAY_MS as f64 / count as f64);
            }
        }
    }

    #[test]
    fn bucket_runs_dry() {
        let limiter = Limiter::default();
        for _ in 0..3 {
            assert!(limiter.allow("k".into(), 3, Duration::from_secs(3600)));
        }
        assert!(!limiter.allow("k".into(), 3, Duration::from_secs(3600)));
        assert!(limiter.allow("other".into(), 3, Duration::from_secs(3600)));
    }

    #[test]
    fn a_byte_bucket_runs_dry_by_size() {
        let (limiter, hour) = (Limiter::default(), Duration::from_secs(3600));
        assert!(limiter.take("b".into(), 60, 100, hour).is_ok());
        assert!(limiter.take("b".into(), 60, 100, hour).is_err(), "40 left");
        assert!(limiter.take("b".into(), 40, 100, hour).is_ok());
        assert!(limiter.take("b".into(), u64::MAX - 1, u64::MAX, hour).is_ok(), "no limit");
        assert!(limiter.take("none".into(), 1, 0, hour).is_err(), "none allowed");
    }

    /// All 64 outer requests pass before any group size is known. Only paid deliveries may proceed.
    #[test]
    fn parallel_groups_cannot_put_a_shared_address_in_debt() {
        let limiter = Limiter::default();
        let day = Duration::from_secs(86400); // keep refill below one token during the test
        for _ in 0..64 {
            assert!(limiter.allow("wifi".into(), 3000, day));
        }
        let accepted = std::thread::scope(|s| {
            let jobs: Vec<_> =
                (0..64).map(|_| s.spawn(|| limiter.take("wifi".into(), 98, 3000, day).is_ok())).collect();
            jobs.into_iter().filter_map(|job| job.join().unwrap().then_some(())).count()
        });
        assert_eq!(accepted, 29);
        assert!(limiter.take("wifi".into(), 94, 3000, day).is_ok());
        assert!(!limiter.allow("wifi".into(), 3000, day));
        assert!(limiter.allow("elsewhere".into(), 3000, day));
    }

    /// One Wi-Fi at midnight: 50 people send 100 Yos each in one moment. With 3000 a minute the first 3000 go at once
    /// and the last is through after 40 s.
    #[test]
    fn a_full_party_waits_less_than_a_minute() {
        let (limiter, minute) = (Limiter::default(), Duration::from_secs(60));
        let passed = (0..5000).filter(|_| limiter.allow("party".into(), 3000, minute)).count();
        assert!((3000..4000).contains(&passed), "{passed}");
        let wait = limiter.take("party".into(), 5000 - passed as u64, 3000, minute).unwrap_err();
        assert!(wait <= 40_000, "{wait}");
    }

    #[test]
    fn replay_once() {
        let cache = ReplayCache::default();
        assert!(cache.first_time([7; 16], [1; 64], 0, 100));
        assert!(cache.seen(&[7; 16], &[1; 64], 99));
        assert!(!cache.seen(&[7; 16], &[1; 64], 100));
        assert!(!cache.seen(&[8; 16], &[1; 64], 10));
        assert!(!cache.first_time([7; 16], [1; 64], 50, 150));
        assert!(cache.first_time([7; 16], [1; 64], 101, 200));
    }

    /// I4: one signer's live signatures are bounded; another signer is not held back by it, and expired ones make
    /// room again. Each signature once per signer stays.
    #[test]
    fn a_signers_replay_cache_is_bounded() {
        let cache = ReplayCache::default();
        let signature = |n: usize| {
            let mut s = [0u8; 64];
            s[..8].copy_from_slice(&(n as u64).to_be_bytes());
            s
        };
        for n in 0..REPLAY_PER_SIGNER {
            assert!(cache.first_time([1; 16], signature(n), 0, 1000 + n as u64));
        }
        assert!(!cache.first_time([1; 16], signature(REPLAY_PER_SIGNER), 0, 5000), "full: refused, not grown");
        assert_eq!(cache.len(), REPLAY_PER_SIGNER);
        assert!(cache.first_time([2; 16], signature(0), 0, 1000), "another signer");
        // The oldest expire: room again, without the periodic sweep; a replay is still one.
        assert!(cache.first_time([1; 16], signature(REPLAY_PER_SIGNER), 1010, 5000));
        assert!(!cache.first_time([1; 16], signature(REPLAY_PER_SIGNER), 1011, 5000));
        assert!(cache.len() <= REPLAY_PER_SIGNER + 1);
        cache.forget_expired(1_000_000);
        assert_eq!(cache.len(), 0);
        assert!(cache.seen.lock().unwrap().is_empty(), "no empty signer left behind");
    }

    #[test]
    fn a_reservation_holds_its_token_until_given_back() {
        let r = Requests::new(2);
        let (a, b) = (&[1u8][..], &[2u8][..]);
        let first = r.reserve(a, b, 0).expect("a token");
        assert!(r.reserve(a, b, 0).is_err(), "requests sent together share the one token");
        r.give_back(first, 0);
        assert!(r.reserve(a, b, 0).is_ok(), "a request not stored gives its token back");
    }
}
