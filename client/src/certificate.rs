//! This device's sender certificate (spec 4.1): what goes to someone whose key is here goes sealed with it or waits,
//! never identified instead. Renewed early with what asks the hub anyway; out of date, fetched with the deliveries that
//! wait for it (`Deliveries`), which then go in the same step.

use super::*;

/// A sender certificate holds a day at the hub (spec 4.1); used for an hour less by this device's own clock.
const USED_MS: u64 = 23 * HOUR_MS;
/// Fetched anew with less than this left (3 h old), whenever the hub is asked anyway: a device not used for most of a
/// day still has one.
const RENEW_MS: u64 = 20 * HOUR_MS;
/// Asked for at most this often (spec 4.1); for what waits, one that got no answer does not count.
const ASK_EVERY_MS: u64 = 60 * 1000;
/// How long an inbox answer waits for the certificate asked for beside it (`InboxWait`).
const BESIDE: std::time::Duration = std::time::Duration::from_millis(300);

/// What is known of asking for one, in memory: each process learns it.
#[derive(Clone, Default)]
pub(crate) struct Asked {
    /// When (this clock) last asked; 0: may be asked now.
    at: u64,
    /// No answer came to it (no network): what waits may ask with its next delivery, as it is posted again then.
    unanswered: bool,
    /// Signed anew once after a `401`, by the hub's time if it told it: not again before one came.
    resigned: bool,
    /// The status of the last answer without one (0: no answer): why Yos wait (`waits_for`).
    refused: Option<u16>,
}

/// A certificate asked for beside an inbox request, never holding its answer up for long.
#[derive(Clone)]
pub(crate) struct Beside {
    ask: Request,
    answer: Arc<Mutex<Option<Answer>>>,
}

impl Beside {
    pub(crate) fn new(ask: Request) -> Beside {
        Beside { ask, answer: Default::default() }
    }

    /// Runs `inbox` with the ask beside it.
    pub(crate) fn send<T>(&self, inbox: impl FnOnce() -> T) -> T {
        let (sent, answered) = std::sync::mpsc::channel();
        let ask = self.ask.clone();
        let _ = std::thread::Builder::new().spawn(move || sent.send(ask.answer()));
        let response = inbox();
        *self.answer.lock().unwrap_or_else(PoisonError::into_inner) = answered.recv_timeout(BESIDE).ok();
        response
    }

    pub(crate) fn answer(&self) -> Option<Answer> {
        self.answer.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl<C: AppContent> Client<C> {
    /// This device's sender certificate while in date by this clock and the trust roots are pinned.
    pub(crate) fn certificate(&mut self) -> Option<libsignal_protocol::SenderCertificate> {
        self.state.certificate_clock = self.state.certificate_clock.max((self.clock)());
        self.certificate_in_date()
    }

    fn certificate_in_date(&self) -> Option<libsignal_protocol::SenderCertificate> {
        let left = self.certificate_left((self.clock)()).filter(|left| *left > 0 && !self.trust_roots.is_empty());
        let (bytes, _) = left.and(self.state.sender_certificate.as_ref())?;
        libsignal_protocol::SenderCertificate::deserialize(bytes).ok()
    }

    /// How long the sender certificate is still used, by the time since it came on this clock (never by its own dates:
    /// a clock set wrong changes nothing): none if absent or the clock went back.
    fn certificate_left(&self, now: u64) -> Option<u64> {
        let (_, at) = self.state.sender_certificate.as_ref()?;
        let back = now < *at || now + 60_000 < self.state.certificate_clock;
        (!back).then(|| USED_MS.saturating_sub(now - at))
    }

    /// The request for a new certificate if one is due and may be asked for now: at most once a minute, never while a
    /// `429` holds what goes signed; `awaited`: envelopes wait for it. Its answer goes to `certificate_answered`.
    pub(crate) fn certificate_ask(&mut self, awaited: bool) -> Option<Request> {
        let (now, mono) = ((self.clock)(), self.monotonic());
        let due = self.certificate().is_none() || self.certificate_left(now).is_none_or(|left| left <= RENEW_MS);
        let held = self.held_until.signed.max(self.held_until.deliveries) > mono;
        let again = passed(now, self.asked.at, ASK_EVERY_MS) || awaited && self.asked.unanswered;
        if !due || !again || held || self.replaced.get() || self.trust_roots.is_empty() || self.state.user_id.is_empty()
        {
            return None;
        }
        (self.asked.at, self.asked.unanswered) = (now, false);
        let (headers, _) = self.sign("GET", api::CERTIFICATE, &[]);
        Some(Request {
            transport: self.transport.clone(),
            method: "GET",
            path: api::CERTIFICATE,
            headers,
            body: Vec::new(),
        })
    }

    /// Asked for and nobody will hand in the answer (`forget_deliveries`): asked again.
    pub(crate) fn certificate_unasked(&mut self) {
        self.asked.at = 0;
    }

    #[cfg(test)]
    pub(crate) fn certificate_asked_for_tests(&mut self) {
        self.asked.at = (self.clock)();
    }

    #[cfg(test)]
    pub(crate) fn certificate_unasked_for_tests(&self) -> bool {
        self.asked.at == 0
    }

    /// Takes the hub's answer to `certificate_ask`, a new certificate saved before anything goes with it. True: it is
    /// here, or to be asked for once more at once (a time outside the hub's window). False: not now.
    pub(crate) fn certificate_answered(&mut self, answer: &Answer) -> Result<bool> {
        let refused = match answer {
            Err(_) => {
                self.asked.unanswered = true;
                0
            }
            Ok(response) => {
                self.signed_answer(response);
                match response.status {
                    status::GONE => return Err(Error::Replaced),
                    status::UNAUTHORIZED if !std::mem::replace(&mut self.asked.resigned, true) => {
                        self.asked.at = 0;
                        return Ok(true);
                    }
                    status::OK => match self.own_certificate(&response.body) {
                        Ok(()) => {
                            (self.asked.resigned, self.asked.refused) = (false, None);
                            // Not saved, it may be gone with the next state read: then asked for again at once.
                            return self.persist().map(|()| true).inspect_err(|_| self.asked.at = 0);
                        }
                        Err(error) => self.note(format!("sender certificate: {error}")),
                    },
                    status => {
                        self.limit_holds(response);
                        self.note(format!("sender certificate: {status}"));
                    }
                }
                response.status
            }
        };
        self.asked.refused = Some(refused);
        Ok(false)
    }

    /// Keeps a certificate the hub gave, if it is this device's under a pinned trust root.
    fn own_certificate(&mut self, bytes: &[u8]) -> Result<()> {
        let own = identity::account_pair(&self.state.account_secret)?;
        let user = user_bytes(&self.state.user_id)?;
        let roots = sealed::roots(&self.trust_roots);
        sealed::check_own(bytes, &roots, &user, self.state.device_number, own.identity_key())?;
        let now = (self.clock)();
        self.state.sender_certificate = Some((bytes.to_vec(), now));
        self.state.certificate_clock = now;
        Ok(())
    }

    /// Fetches a certificate if one is due. Quietly: "not now" leaves it for the next occasion.
    pub(crate) fn refresh_certificate(&mut self) -> Result<()> {
        while let Some(ask) = self.certificate_ask(false) {
            let answer = match self.on_line(true, ask.method, ask.path, &ask.headers, &ask.body) {
                Err(error) if line::is_closed(&error) => return Err(error),
                Err(Error::Network(why)) => Err(why),
                answer => Ok(answer?),
            };
            if !self.certificate_answered(&answer)? {
                break;
            }
        }
        Ok(())
    }

    /// A certificate before something timed goes (a probe): fetched now if none is in date.
    pub(crate) fn certificate_first(&mut self) -> Result<()> {
        match self.certificate() {
            Some(_) => Ok(()),
            None => self.refresh_certificate(),
        }
    }

    /// Why what goes sealed to `user` waits, if it does for want of a certificate, and until when if the hub said.
    pub(crate) fn waits_for_certificate(&self, user: &str, now: u64) -> Option<(OutboxReason, Option<u64>)> {
        // One that waits for their new key asks the hub sealed as well.
        let keyed = self.has_key(user) || self.waits_for_key(user);
        if !(keyed || self.group_send_token(user).is_some()) || self.certificate_in_date().is_some() {
            return None;
        }
        let wait = self.held_until.signed.saturating_sub(self.monotonic());
        match self.asked.refused {
            _ if wait > 0 => Some((OutboxReason::RateLimited, Some(now + wait))),
            Some(status::RATE_LIMITED) => Some((OutboxReason::RateLimited, None)),
            Some(_) => Some((OutboxReason::Offline, None)),
            None => None,
        }
    }
}
