//! Who asks the hub about unknown senders: one fetch of a client at a time. Two at once (a listener, and the app opened)
//! read the same page of the inbox and would each ask about all in it.
//!
//! A flag, not a lock around anything: its mutex is held for an instant only, and nobody waits for it within a step, so
//! whoever holds the client's lock never waits here. The one that has it goes on to take the client's lock; the wait of
//! the others ends by itself (`WAIT`), and then they ask as if there was no turn: a request that hangs holds up nobody
//! for longer.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long a step waits in all. One page of 100 unknown senders took an iPhone 3 to 4 s; a silent push gives 30 s,
/// which leaves enough to ask for them itself.
pub(crate) const WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(crate) struct Asking {
    turn: Mutex<Turn>,
    free: Condvar,
}

#[derive(Default)]
struct Turn {
    taken: bool,
    /// How many ended: what they learned is in the state.
    ended: u64,
}

/// The turn: free again when this goes, however its step ends.
pub(crate) struct Mine(Arc<Asking>);

impl Asking {
    fn turn(&self) -> MutexGuard<'_, Turn> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn ended(&self) -> u64 {
        self.turn().ended
    }

    /// The turn, and how many ended before it; waited for as long as `patience`, which is less by that then.
    pub(crate) fn take(self: &Arc<Self>, patience: &mut Duration) -> Option<(Mine, u64)> {
        let mut turn = self.turn();
        if turn.taken && !patience.is_zero() {
            let began = Instant::now();
            turn = (self.free.wait_timeout_while(turn, *patience, |turn| turn.taken))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            *patience = patience.saturating_sub(began.elapsed());
        }
        if turn.taken {
            return None;
        }
        turn.taken = true;
        Some((Mine(self.clone()), turn.ended))
    }
}

impl Drop for Mine {
    fn drop(&mut self) {
        let mut turn = self.0.turn();
        turn.taken = false;
        turn.ended += 1;
        drop(turn);
        self.0.free.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_turn_is_waited_for_so_long_and_free_after_a_panic() {
        let asking = Arc::new(Asking::default());
        let mut patience = Duration::from_millis(300);
        let (mine, ended) = asking.take(&mut patience).unwrap();
        assert_eq!((ended, patience), (0, Duration::from_millis(300)), "at once");
        let began = Instant::now();
        assert!(asking.take(&mut patience).is_none());
        assert!(began.elapsed() >= Duration::from_millis(300) && patience.is_zero());
        let began = Instant::now();
        assert!(asking.take(&mut patience).is_none(), "nothing left to wait");
        assert!(began.elapsed() < Duration::from_millis(200));
        let theirs = asking.clone();
        let waits = std::thread::spawn(move || theirs.take(&mut Duration::from_secs(60)).map(|(_, ended)| ended));
        let died = std::thread::spawn(move || {
            let _mine = mine;
            panic!("in its turn");
        });
        assert!(died.join().is_err());
        assert_eq!(waits.join().unwrap(), Some(1));
        assert_eq!(asking.ended(), 2);
    }
}
