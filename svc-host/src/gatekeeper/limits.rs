//! How often, the same for every service: a token bucket per sender, a pause per group, an amount an hour in all.
//! A sender over a limit hears "Wait a moment" once (never in a group), then nothing until it is taken again.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const DEFAULT_BURST: f64 = 3.0;
pub const DEFAULT_PER_SECOND: f64 = 1.0;
const GROUP_PAUSE: Duration = Duration::from_secs(30);
/// Senders, or groups, at once. No active one is forgotten for a new one: a flood of fresh ones resets no limit.
const MAX: usize = 1000;
const HOUR: Duration = Duration::from_secs(3600);
/// "Wait a moment" notes an hour, at most: one per sender while a limit holds them, and never more than this.
const WAITS_PER_HOUR: usize = 200;

pub struct Limits {
    senders: HashMap<String, (Instant, f64)>,
    groups: HashMap<String, Instant>,
    hour: VecDeque<Instant>,
    per_hour: usize,
    burst: f64,
    per_second: f64,
    /// Senders told to wait, and when: told once, quiet then until they are taken again.
    told: HashMap<String, Instant>,
    waits: VecDeque<Instant>,
}

/// What becomes of what a sender sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Taken,
    /// Over a limit, quietly: in a group, told already, or no room for a note.
    Refused,
    /// Over a limit, the first time while it holds: the sender gets one "wait a moment".
    Tell,
}

impl Limits {
    /// `sent`: how many went out in the last hour already (before a restart).
    pub fn new(per_hour: usize, sent: usize, now: Instant) -> Limits {
        Limits::with_rate(per_hour, sent, DEFAULT_BURST, DEFAULT_PER_SECOND, now)
    }

    /// Like `new`, with a service's own per-sender bucket size and refill rate.
    pub fn with_rate(per_hour: usize, sent: usize, burst: f64, per_second: f64, now: Instant) -> Limits {
        let burst = if burst.is_finite() { burst.clamp(1.0, 1000.0) } else { DEFAULT_BURST };
        let per_second = if per_second.is_finite() { per_second.clamp(0.01, 1000.0) } else { DEFAULT_PER_SECOND };
        let hour = std::iter::repeat_n(now, sent.min(per_hour)).collect();
        Limits {
            senders: HashMap::new(),
            groups: HashMap::new(),
            hour,
            per_hour,
            burst,
            per_second,
            told: HashMap::new(),
            waits: VecDeque::new(),
        }
    }

    /// `take`, and whether a sender over a limit (its own, or the service's hour) is told to wait: once, alone (never
    /// in a group), until it is taken again. One who keeps sending stays told; one gone quiet for an hour is forgotten.
    /// `may_tell`: whether a note could go at all (a probe's never does): if not, nothing of the notes changes.
    pub fn verdict(&mut self, sender: &str, group: Option<&str>, may_tell: bool, now: Instant) -> Verdict {
        self.told.retain(|_, at| now - *at < HOUR);
        let taken = self.room(now) && self.take(sender, group, now);
        if taken {
            self.told.remove(sender);
            return Verdict::Taken;
        }
        if !may_tell {
            return Verdict::Refused;
        }
        if let Some(at) = self.told.get_mut(sender) {
            *at = now;
            return Verdict::Refused;
        }
        while self.waits.front().is_some_and(|t| now - *t >= HOUR) {
            self.waits.pop_front();
        }
        if group.is_some() || self.told.len() >= MAX || self.waits.len() >= WAITS_PER_HOUR {
            return Verdict::Refused;
        }
        self.told.insert(sender.to_owned(), now);
        self.waits.push_back(now);
        Verdict::Tell
    }

    /// Whether what came from `sender` (in `group`) is taken.
    pub fn take(&mut self, sender: &str, group: Option<&str>, now: Instant) -> bool {
        self.senders.retain(|_, (last, tokens)| *tokens + (now - *last).as_secs_f64() * self.per_second < self.burst);
        self.groups.retain(|_, last| now - *last < GROUP_PAUSE);
        if let Some(group) = group {
            if self.groups.contains_key(group) || self.groups.len() >= MAX {
                return false;
            }
        }
        if !self.senders.contains_key(sender) && self.senders.len() >= MAX {
            return false;
        }
        let (last, tokens) = self.senders.get(sender).copied().unwrap_or((now, self.burst));
        let tokens = (tokens + (now - last).as_secs_f64() * self.per_second).min(self.burst);
        let taken = tokens >= 1.0;
        self.senders.insert(sender.to_owned(), (now, if taken { tokens - 1.0 } else { tokens }));
        if let (true, Some(group)) = (taken, group) {
            self.groups.insert(group.to_owned(), now);
        }
        taken
    }

    /// Whether there is room for one more this hour.
    pub fn room(&mut self, now: Instant) -> bool {
        while self.hour.front().is_some_and(|t| now - *t >= HOUR) {
            self.hour.pop_front();
        }
        self.hour.len() < self.per_hour
    }

    /// Whether one more may go out this hour: then it counts.
    pub fn send(&mut self, now: Instant) -> bool {
        let may = self.room(now);
        if may {
            self.hour.push_back(now);
        }
        may
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn senders_groups_and_the_hour() {
        let (mut limits, now) = (Limits::new(3, 1, Instant::now()), Instant::now());
        assert_eq!((0..9).filter(|_| limits.take("a", None, now)).count(), 3);
        assert!(limits.take("b", None, now));
        assert!(limits.take("a", None, now + Duration::from_secs(1)));
        assert!(limits.take("c", Some("g"), now));
        assert!(!limits.take("d", Some("g"), now + Duration::from_secs(29)));
        assert!(limits.take("d", Some("g"), now + Duration::from_secs(30)));
        assert_eq!((0..5).filter(|_| limits.send(now)).count(), 2);
        assert!(limits.send(now + HOUR));
    }

    #[test]
    fn a_sender_over_its_limit_is_told_once_until_it_is_taken_again() {
        let (mut limits, now) = (Limits::new(100, 0, Instant::now()), Instant::now());
        let verdicts: Vec<Verdict> = (0..6).map(|_| limits.verdict("a", None, true, now)).collect();
        use Verdict::*;
        assert_eq!(verdicts, [Taken, Taken, Taken, Tell, Refused, Refused]);
        // The limit frees up: taken, and told again the next time it holds.
        assert_eq!(limits.verdict("a", None, true, now + Duration::from_secs(1)), Taken);
        assert_eq!(limits.verdict("a", None, true, now + Duration::from_secs(1)), Tell);
        // In a group nobody is told.
        assert_eq!(limits.verdict("b", Some("g"), true, now), Taken);
        assert_eq!(limits.verdict("c", Some("g"), true, now), Refused);
    }

    #[test]
    fn the_service_s_hour_full_tells_each_sender_once() {
        let (mut limits, now) = (Limits::new(2, 2, Instant::now()), Instant::now());
        assert_eq!(limits.verdict("a", None, true, now), Verdict::Tell);
        assert_eq!(limits.verdict("a", None, true, now), Verdict::Refused);
        assert_eq!(limits.verdict("b", None, true, now), Verdict::Tell);
        // The notes have an hour's limit of their own.
        for i in 0..WAITS_PER_HOUR {
            limits.verdict(&format!("s{i}"), None, true, now);
        }
        assert_eq!(limits.verdict("late", None, true, now), Verdict::Refused);
        assert_eq!(limits.verdict("a", None, true, now + HOUR), Verdict::Taken);
    }

    #[test]
    fn a_flood_of_fresh_senders_resets_nobody() {
        let (mut limits, now) = (Limits::new(1, 0, Instant::now()), Instant::now());
        while limits.take("a", None, now) {}
        for i in 0..3 * MAX {
            limits.take(&format!("{i}"), None, now);
        }
        assert!(!limits.take("a", None, now));
        assert!(limits.senders.len() <= MAX);
    }

    #[test]
    fn custom_sender_rate_and_refill_window() {
        let now = Instant::now();
        let mut fast = Limits::with_rate(100, 0, 12.0, 5.0, now);
        assert_eq!((0..15).filter(|_| fast.verdict("a", None, true, now) == Verdict::Taken).count(), 12);
        assert_eq!(fast.verdict("a", None, true, now), Verdict::Refused);
        // At 5/s, 200 ms refills 1 token.
        assert_eq!(fast.verdict("a", None, true, now + Duration::from_millis(200)), Verdict::Taken);

        // Slow refill: retaining for burst/per_second (20 s) must not reset after 3 s.
        let mut slow = Limits::with_rate(100, 0, 10.0, 0.5, now);
        assert_eq!((0..12).filter(|_| slow.take("a", None, now)).count(), 10);
        // After 3 s at 0.5/s only 1.5 tokens refilled (1 taken, 2nd refused — not reset to 10).
        let later = now + Duration::from_secs(3);
        assert!(slow.take("a", None, later));
        assert!(!slow.take("a", None, later));

        // 1,000 senders each taking 1 token from a 1000-burst/0.01-per-s bucket refill after 100 s (not 100,000 s).
        let mut wide = Limits::with_rate(10_000, 0, 1000.0, 0.01, now);
        for i in 0..MAX {
            assert!(wide.take(&format!("u{i}"), None, now));
        }
        assert!(!wide.take("extra", None, now));
        assert!(wide.take("extra", None, now + Duration::from_secs(100)));
    }
}
