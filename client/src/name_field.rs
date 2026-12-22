//! The sign-up name field (spec 2.2, 4.2), one state machine for every app. No I/O: the app (or the bindings)
//! runs the device check and the hub's name checks and feeds the answers in.
//!
//! - Empty: nothing shows.
//! - Checking: only a spinner, the hint stays empty. A result shows only once the answer for exactly the current
//!   text is back; answers for an older text are dropped, so the field never flips between states.
//! - Forbidden characters are judged here, at once, without asking the hub; they stay typed.
//! - The device check (attestation) starts early (welcome screen). Until it is back the name check waits; any
//!   failure, error or `DEVICE_TIMEOUT_MS` counts as not verifiable: the hub's minimum is then its longer one. It
//!   never blocks sign-up.
//! - An attestation that arrives after `DEVICE_TIMEOUT_MS` still counts, for `Register` and every later check. It
//!   changes nothing shown and no check under way. A name too short without it is asked about once more, with it, only
//!   when the app says so (`check_again`).
//! - Sign Up while checking is pending; the arriving answer decides (go, or shake).

use crate::Attested;
use oyip::net::api::status;
use oyip::net::handle;
use unicode_segmentation::UnicodeSegmentation;

/// How long a name waits for the device check before it is checked without it.
pub const DEVICE_TIMEOUT_MS: u64 = 3000;
/// The minimum assumed when the hub names none (a hub from before `Yo-Name-Min`): the longer one.
pub const FALLBACK_MIN: u32 = 12;

/// Where the device check stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Device {
    /// Started at this time (ms).
    Checking(u64),
    Attested(Attested),
    NotVerifiable,
}

/// What the field shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Empty,
    /// Spinner only.
    Checking,
    /// Free: the checkmark; `Minimum N characters` under it.
    Ok,
    /// Shorter than the hub's minimum.
    TooShort,
    /// Taken or reserved (the hub tells them apart to no one).
    Taken,
    /// Characters a name cannot have (`bad`, as typed, each once), or a form the hub refuses (no letter, `_`
    /// first, too long) with `bad` empty.
    Invalid,
    /// No answer from the hub, or asked too often.
    Offline,
}

/// The field's state for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub phase: Phase,
    /// The hub's minimum for this device, once known (shown as the hint with `Ok`, `TooShort`, `Taken`).
    pub min: Option<u32>,
    pub bad: Vec<String>,
    /// Sign Up was tapped while checking: the button shows a spinner.
    pub signup_pending: bool,
}

/// A name check to run at the hub: its number, the text, the attested challenge to name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub seq: u64,
    pub text: String,
    pub challenge: Option<Vec<u8>>,
}

/// What a tap on Sign Up does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignUp {
    Go,
    /// Checking: the answer decides (`answered` returns it).
    Wait,
    Shake,
}

#[derive(Debug, Clone)]
pub struct NameField {
    text: String,
    seq: u64,
    device: Device,
    /// The device check ran past its time at this start (ms) and has not said anything yet.
    overdue: Option<u64>,
    /// The check handed out last named no attestation (`check_again`).
    bare: bool,
    /// The answered phase for `text`, with the minimum; `None` while checking.
    result: Option<(Phase, Option<u32>)>,
    bad: Vec<String>,
    pending: bool,
    /// This device keeps a new-account key for `text` (its own earlier, interrupted sign-up): taken counts as free.
    own: bool,
    /// How long the device check took (ms), once done or timed out.
    pub device_ms: Option<u64>,
}

impl NameField {
    /// A field whose device check starts now.
    pub fn new(now_ms: u64) -> Self {
        NameField {
            text: String::new(),
            seq: 0,
            device: Device::Checking(now_ms),
            overdue: None,
            bare: false,
            result: None,
            bad: Vec::new(),
            pending: false,
            own: false,
            device_ms: None,
        }
    }

    pub fn device(&self) -> &Device {
        &self.device
    }

    /// The attestation for `Register`, if the device attested.
    pub fn attestation(&self) -> Option<Attested> {
        match &self.device {
            Device::Attested(a) => Some(a.clone()),
            _ => None,
        }
    }

    /// The device check is done: `None` for any failure. Returns the name check now due, if one waited; none
    /// after `DEVICE_TIMEOUT_MS`, when the name went without it (`check_again`).
    pub fn device_done(&mut self, attested: Option<Attested>, now_ms: u64) -> Option<Query> {
        let (started, late) = match (&self.device, self.overdue.take()) {
            (Device::Checking(started), _) => (*started, false),
            (_, Some(started)) => (started, true),
            _ => return None,
        };
        self.device_ms = Some(now_ms.saturating_sub(started));
        self.device = match attested {
            Some(a) if !a.payload.is_empty() => Device::Attested(a),
            _ => Device::NotVerifiable,
        };
        if late {
            return None;
        }
        self.due()
    }

    /// The check to run once more: the name is too short, asked without the attestation that came late. The field is
    /// `Checking` again under a new number, so only for a caller that runs it. `None`: nothing to ask, or asked before.
    /// Call it after `answered` and once the device check is done. A Sign Up the first answer just refused can wait for
    /// the second (`sign_up`).
    pub fn check_again(&mut self) -> Option<Query> {
        let attested = matches!(self.device, Device::Attested(_));
        if !(self.bare && attested && matches!(self.result, Some((Phase::TooShort, _)))) {
            return None;
        }
        self.seq += 1;
        self.result = None;
        self.due()
    }

    /// The clock: a device check past `DEVICE_TIMEOUT_MS` counts as not verifiable until it says otherwise.
    pub fn tick(&mut self, now_ms: u64) -> Option<Query> {
        match self.device {
            Device::Checking(started) if now_ms.saturating_sub(started) >= DEVICE_TIMEOUT_MS => {
                let due = self.device_done(None, now_ms);
                self.overdue = Some(started);
                due
            }
            _ => None,
        }
    }

    /// The text changed: the name check to run, if one is due now (it waits for the device check otherwise).
    pub fn typed(&mut self, text: &str) -> Option<Query> {
        self.typed_own(text, false)
    }

    /// As `typed`; `own`: this device keeps a new-account key for the text (its own earlier sign-up, interrupted
    /// before the hub's answer arrived). The hub then says taken, but the name is this device's: free, sign-up resumes.
    pub fn typed_own(&mut self, text: &str, own: bool) -> Option<Query> {
        self.own = own;
        if text == self.text && (self.result.is_some() || self.seq > 0) {
            return None;
        }
        self.text = text.to_owned();
        self.seq += 1;
        self.result = None;
        self.bad.clear();
        if text.is_empty() {
            self.pending = false;
            return None;
        }
        let bad = forbidden(text);
        if !bad.is_empty() {
            self.bad = bad;
            self.result = Some((Phase::Invalid, None));
            return None;
        }
        self.due()
    }

    /// The current check's number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The name check due now, if any (the text known, the device check back, no answer yet).
    pub fn due_query(&mut self) -> Option<Query> {
        self.due()
    }

    fn due(&mut self) -> Option<Query> {
        if self.text.is_empty() || self.result.is_some() || matches!(self.device, Device::Checking(_)) {
            return None;
        }
        let challenge = self.attestation().map(|a| a.challenge);
        self.bare = challenge.is_none();
        Some(Query { seq: self.seq, text: self.text.clone(), challenge })
    }

    /// The hub's answer to query `seq`: `Err` for no answer. Dropped for an older text. Returns the decision of a
    /// pending Sign Up.
    pub fn answered(&mut self, seq: u64, answer: Result<(u16, Option<u32>), ()>) -> Option<SignUp> {
        if seq != self.seq || self.result.is_some() || self.text.is_empty() {
            return None;
        }
        let min = match &answer {
            Ok((_, Some(min))) => Some(*min),
            Ok((_, None)) => Some(FALLBACK_MIN),
            Err(()) => None,
        };
        let phase = match answer {
            Ok((status::NO_CONTENT, _)) => Phase::Ok,
            Ok((status::CONFLICT, _)) if self.own => Phase::Ok,
            Ok((status::CONFLICT, _)) => Phase::Taken,
            Ok((status::BAD_REQUEST, _)) => match handle::check_username_form(&self.text) {
                Ok(()) => Phase::TooShort,
                Err(_) => Phase::Invalid,
            },
            _ => Phase::Offline,
        };
        // A hub before `Yo-Name-Min` that says free: the name is long enough for it.
        self.result = Some((phase, min));
        if std::mem::take(&mut self.pending) {
            return Some(if self.result.as_ref().is_some_and(|(p, _)| *p == Phase::Ok) {
                SignUp::Go
            } else {
                SignUp::Shake
            });
        }
        None
    }

    /// Sign Up tapped.
    pub fn sign_up(&mut self) -> SignUp {
        match &self.result {
            Some((Phase::Ok, _)) => SignUp::Go,
            Some(_) => SignUp::Shake,
            None if self.text.is_empty() => SignUp::Shake,
            None => {
                self.pending = true;
                SignUp::Wait
            }
        }
    }

    pub fn view(&self) -> View {
        let (phase, min) = match (&self.result, self.text.is_empty()) {
            (_, true) => (Phase::Empty, None),
            (None, false) => (Phase::Checking, None),
            (Some((phase, min)), false) => (phase.clone(), *min),
        };
        View { phase, min, bad: self.bad.clone(), signup_pending: self.pending }
    }
}

/// The characters a name cannot have, as typed, each once (`_` first is a form problem, not a character).
pub fn forbidden(text: &str) -> Vec<String> {
    let mut bad: Vec<String> = Vec::new();
    for g in text.graphemes(true) {
        if g != "_" && handle::canonical(g).is_empty() && !bad.iter().any(|b| b == g) {
            bad.push(g.to_owned());
        }
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;
    type C = crate::demo::Demo;
    #[allow(dead_code)]
    type Client<X = C> = crate::Client<X>;
    #[allow(dead_code)]
    type State<X = C> = crate::state::State<X>;
    #[allow(dead_code)]
    type Event<X = C> = crate::Event<X>;
    #[allow(dead_code)]
    type Message<X = C> = crate::Message<X>;
    #[allow(unused_imports)]
    use crate::demo::Demo;
    #[allow(unused_imports)]
    use oyip::seal::control::Control;

    fn attested() -> Attested {
        Attested { platform: 1, payload: vec![1], challenge: vec![9; 32] }
    }

    #[test]
    fn waits_for_the_device_then_checks_with_its_challenge() {
        let mut f = NameField::new(0);
        assert_eq!(f.typed("Anna"), None, "the device check is not back");
        assert_eq!(f.view().phase, Phase::Checking);
        let q = f.device_done(Some(attested()), 400).unwrap();
        assert_eq!((q.text.as_str(), q.challenge), ("Anna", Some(vec![9; 32])));
        assert_eq!(f.device_ms, Some(400));
        f.answered(q.seq, Ok((204, Some(4))));
        assert_eq!(f.view(), View { phase: Phase::Ok, min: Some(4), bad: vec![], signup_pending: false });
        assert_eq!(f.attestation(), Some(attested()));
    }

    #[test]
    fn any_failure_or_timeout_is_not_verifiable() {
        let mut f = NameField::new(0);
        f.typed("Anna");
        assert_eq!(f.tick(DEVICE_TIMEOUT_MS - 1), None);
        let q = f.tick(DEVICE_TIMEOUT_MS).unwrap();
        assert_eq!(q.challenge, None);
        assert_eq!(f.device(), &Device::NotVerifiable);
        f.answered(q.seq, Ok((400, Some(12))));
        assert_eq!((f.view().phase, f.view().min), (Phase::TooShort, Some(12)));
        let mut g = NameField::new(0);
        g.device_done(Some(Attested { payload: vec![], ..attested() }), 1);
        assert_eq!(g.attestation(), None, "an empty payload is no attestation");
    }

    /// A field whose device check ran past its time, "Anna" typed and asked about without a challenge.
    fn timed_out() -> (NameField, Query) {
        let mut f = NameField::new(0);
        f.typed("Anna");
        let q = f.tick(DEVICE_TIMEOUT_MS).unwrap();
        assert_eq!((q.text.as_str(), &q.challenge), ("Anna", &None));
        (f, q)
    }

    /// `YoNameField::check` of Yo 1.0.3 to 1.1, which knows nothing of a late attestation: it asks once and shows what
    /// `view` says then. `during`: the attestation comes while the hub is asked.
    fn check_as_before(f: &mut NameField, seq: u64, now: u64, hub: u32, during: bool) -> Option<SignUp> {
        assert_eq!(f.seq(), seq);
        let q = f.tick(now).or_else(|| f.due_query()).expect("a check to run");
        assert_eq!(q.seq, seq, "one number for the text and its check");
        if during {
            f.device_done(Some(attested()), now + 2000);
        }
        let answer = if q.challenge.is_some() || hub <= 4 { (204, Some(4)) } else { (400, Some(hub)) };
        f.answered(q.seq, Ok(answer))
    }

    #[test]
    fn a_caller_that_never_asks_again_is_never_left_waiting() {
        // The attestation while the hub is asked, a Sign Up waiting: the one answer decides it.
        let mut f = NameField::new(0);
        f.typed("Anna");
        assert_eq!(f.sign_up(), SignUp::Wait);
        let seq = f.seq();
        assert_eq!(check_as_before(&mut f, seq, DEVICE_TIMEOUT_MS, 8, true), Some(SignUp::Shake));
        assert_eq!(f.view(), View { phase: Phase::TooShort, min: Some(8), bad: vec![], signup_pending: false });
        // The attestation once the name is shown as too short: it stays so, and Sign Up shakes.
        let mut f = NameField::new(0);
        f.typed("Anna");
        let seq = f.seq();
        assert_eq!(check_as_before(&mut f, seq, DEVICE_TIMEOUT_MS, 8, false), None);
        let shown = f.view();
        assert_eq!(f.device_done(Some(attested()), 5000), None);
        assert_eq!((f.view(), f.seq()), (shown, seq));
        assert_eq!(f.sign_up(), SignUp::Shake);
        // The next name has it.
        f.typed("Bert");
        assert_eq!(f.sign_up(), SignUp::Wait);
        let seq = f.seq();
        assert_eq!(check_as_before(&mut f, seq, 6000, 8, false), Some(SignUp::Go));
    }

    #[test]
    fn the_number_is_the_texts_and_its_checks() {
        let mut f = NameField::new(0);
        f.tick(DEVICE_TIMEOUT_MS);
        f.device_done(Some(attested()), 5000);
        assert_eq!(f.seq(), 0, "an empty field has asked nothing");
        for text in ["Anna", "Bert"] {
            assert_eq!(f.typed(text).unwrap().seq, f.seq());
        }
        let (mut f, bare) = timed_out();
        assert_eq!(bare.seq, f.seq());
        f.device_done(Some(attested()), 5000);
        assert_eq!((f.seq(), f.due_query().unwrap().seq), (bare.seq, bare.seq));
    }

    #[test]
    fn a_name_too_short_is_checked_again_with_a_late_attestation() {
        let (mut f, bare) = timed_out();
        f.answered(bare.seq, Ok((400, Some(8))));
        assert_eq!(f.check_again(), None, "no attestation yet");
        f.device_done(Some(attested()), 5000);
        assert_eq!((f.view().phase, f.device_ms), (Phase::TooShort, Some(5000)));
        let q = f.check_again().expect("the same name again");
        assert_eq!((q.text.as_str(), &q.challenge), ("Anna", &Some(vec![9; 32])));
        assert_eq!((f.view().phase, f.seq()), (Phase::Checking, q.seq));
        f.answered(bare.seq, Ok((400, Some(8))));
        assert_eq!(f.view().phase, Phase::Checking, "the first check's number says nothing now");
        assert_eq!(f.sign_up(), SignUp::Wait);
        assert_eq!(f.answered(q.seq, Ok((204, Some(4)))), Some(SignUp::Go));
        assert_eq!((f.view().phase, f.view().min), (Phase::Ok, Some(4)));
        assert_eq!(f.attestation(), Some(attested()), "goes with Register");
        assert_eq!(f.check_again(), None);
    }

    #[test]
    fn a_running_check_keeps_its_answer_when_the_attestation_comes() {
        let waiting = || {
            let (mut f, bare) = timed_out();
            assert_eq!(f.sign_up(), SignUp::Wait);
            assert_eq!(f.device_done(Some(attested()), 5000), None);
            assert_eq!((f.view().phase, f.check_again()), (Phase::Checking, None), "one check at a time");
            (f, bare)
        };
        let (mut f, bare) = waiting();
        assert_eq!(f.answered(bare.seq, Ok((204, Some(8)))), Some(SignUp::Go), "free is free");
        assert_eq!((f.check_again(), f.attestation()), (None, Some(attested())));
        // Too short: the second answer can decide the Sign Up instead, whatever it is.
        for (answer, decided) in [(Ok((204, Some(4))), SignUp::Go), (Err(()), SignUp::Shake)] {
            let (mut f, bare) = waiting();
            assert_eq!(f.answered(bare.seq, Ok((400, Some(8)))), Some(SignUp::Shake));
            let q = f.check_again().unwrap();
            assert_eq!(f.sign_up(), SignUp::Wait);
            assert_eq!(f.answered(q.seq, answer), Some(decided));
            assert!(!f.view().signup_pending);
        }
    }

    #[test]
    fn a_late_attestation_leaves_every_other_result_as_it_is() {
        for (answer, phase) in [
            (Ok((204, Some(8))), Phase::Ok),
            (Ok((409, Some(8))), Phase::Taken),
            (Ok((429, None)), Phase::Offline),
            (Err(()), Phase::Offline),
        ] {
            let (mut f, bare) = timed_out();
            f.answered(bare.seq, answer);
            let shown = f.view();
            assert_eq!(shown.phase, phase);
            f.device_done(Some(attested()), 5000);
            assert_eq!((f.check_again(), f.view()), (None, shown), "no flicker");
            assert_eq!(f.attestation(), Some(attested()), "Register and the next name have it");
        }
        for text in ["", "An na"] {
            let (mut f, _) = timed_out();
            f.typed(text);
            let shown = f.view();
            f.device_done(Some(attested()), 5000);
            assert_eq!((f.check_again(), f.view()), (None, shown), "nothing to ask");
        }
        // Another name typed meanwhile: it has the attestation from the start.
        let (mut f, bare) = timed_out();
        f.answered(bare.seq, Ok((400, Some(8))));
        f.device_done(Some(attested()), 5000);
        let q = f.typed("Bert").unwrap();
        assert_eq!(q.challenge, Some(vec![9; 32]));
        f.answered(q.seq, Ok((400, Some(12))));
        assert_eq!((f.check_again(), f.view().phase), (None, Phase::TooShort), "asked with it: final");
    }

    #[test]
    fn a_check_that_already_had_the_late_attestation_is_not_run_again() {
        // The app asks a moment after the text (its typing pause): the attestation came in between.
        let (mut f, _) = timed_out();
        f.typed("Bob");
        f.device_done(Some(attested()), 5000);
        let q = f.due_query().unwrap();
        assert_eq!(q.challenge, Some(vec![9; 32]));
        f.answered(q.seq, Ok((400, Some(4))));
        assert_eq!((f.check_again(), f.view().phase), (None, Phase::TooShort));
    }

    #[test]
    fn a_late_failure_or_an_expired_challenge_ends_as_too_short() {
        for failed in [None, Some(Attested { payload: vec![], ..attested() })] {
            let (mut f, bare) = timed_out();
            f.answered(bare.seq, Ok((400, Some(8))));
            let shown = f.view();
            f.device_done(failed, 5000);
            assert_eq!((f.check_again(), f.view(), f.attestation()), (None, shown, None));
            f.device_done(Some(attested()), 6000);
            assert_eq!((f.check_again(), f.attestation()), (None, None), "one answer per device check");
        }
        // The hub no longer has the challenge: its longer minimum again, and no third check.
        let (mut f, bare) = timed_out();
        f.answered(bare.seq, Ok((400, Some(8))));
        f.device_done(Some(attested()), 400_000);
        let q = f.check_again().unwrap();
        f.answered(q.seq, Ok((400, Some(8))));
        assert_eq!((f.view().phase, f.view().min), (Phase::TooShort, Some(8)));
        assert_eq!((f.check_again(), f.due_query(), f.tick(500_000)), (None, None, None));
        // A failure in time is final too.
        let mut f = NameField::new(0);
        f.device_done(None, 100);
        f.device_done(Some(attested()), 5000);
        assert_eq!(f.attestation(), None);
    }

    #[test]
    fn stale_answers_are_dropped() {
        let mut f = NameField::new(0);
        f.device_done(None, 0);
        let first = f.typed("Ann").unwrap();
        let second = f.typed("Anna").unwrap();
        assert_eq!(f.answered(first.seq, Ok((409, Some(12)))), None);
        assert_eq!(f.view().phase, Phase::Checking, "the older text's answer shows nothing");
        f.answered(second.seq, Ok((204, Some(12))));
        assert_eq!(f.view().phase, Phase::Ok);
        f.answered(second.seq, Ok((409, Some(12))));
        assert_eq!(f.view().phase, Phase::Ok, "one answer per text");
    }

    #[test]
    fn forbidden_characters_stay_typed_and_need_no_hub() {
        let mut f = NameField::new(0);
        f.device_done(None, 0);
        assert_eq!(f.typed("An na@x.y@"), None);
        let v = f.view();
        assert_eq!((v.phase, v.bad), (Phase::Invalid, vec![" ".into(), "@".into(), ".".into()]));
        assert_eq!(f.sign_up(), SignUp::Shake);
        assert!(forbidden("Anna_1🦄").is_empty());
        let q = f.typed("_Anna").unwrap();
        f.answered(q.seq, Ok((400, Some(12))));
        assert_eq!((f.view().phase, f.view().bad), (Phase::Invalid, vec![]), "a form problem, no characters");
    }

    #[test]
    fn sign_up_while_checking_is_decided_by_the_answer() {
        let mut f = NameField::new(0);
        assert_eq!(f.sign_up(), SignUp::Shake, "empty");
        f.typed("Annabelle");
        assert_eq!(f.sign_up(), SignUp::Wait);
        assert!(f.view().signup_pending);
        let q = f.device_done(None, 10).unwrap();
        assert_eq!(f.answered(q.seq, Ok((409, Some(12)))), Some(SignUp::Shake));
        assert!(!f.view().signup_pending);
        let q = f.typed("Annabelle1234").unwrap();
        assert_eq!(f.sign_up(), SignUp::Wait);
        assert_eq!(f.answered(q.seq, Ok((204, Some(12)))), Some(SignUp::Go));
        assert_eq!(f.sign_up(), SignUp::Go);
    }

    #[test]
    fn no_answer_is_offline_and_an_old_hub_means_twelve() {
        let mut f = NameField::new(0);
        f.device_done(None, 0);
        let q = f.typed("Anna").unwrap();
        f.answered(q.seq, Err(()));
        assert_eq!((f.view().phase, f.view().min), (Phase::Offline, None));
        let q = f.typed("Annabel").unwrap();
        f.answered(q.seq, Ok((429, None)));
        assert_eq!((f.view().phase, f.view().min), (Phase::Offline, Some(FALLBACK_MIN)));
        assert_eq!(f.typed(""), None);
        assert_eq!(f.view().phase, Phase::Empty);
    }

    #[test]
    fn taken_by_this_devices_own_interrupted_sign_up_is_free() {
        let mut f = NameField::new(0);
        f.device_done(None, 0);
        let q = f.typed_own("Annabelle1234", true).unwrap();
        assert_eq!(f.sign_up(), SignUp::Wait);
        assert_eq!(f.answered(q.seq, Ok((409, Some(12)))), Some(SignUp::Go), "its own pending key: sign-up resumes");
        assert_eq!(f.view().phase, Phase::Ok);
        let q = f.typed("Annabelle12345").unwrap();
        f.answered(q.seq, Ok((409, Some(12))));
        assert_eq!(f.view().phase, Phase::Taken, "no key of this device: taken");
    }
}
