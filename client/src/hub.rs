use super::*;
/// The 410 body of a device the hub removed as dormant (Oy spec 2.1).
pub(crate) const REMOVED_INACTIVE: &[u8] = b"inactive";

/// Whether a request changes nothing at the hub.
fn only_reads(method: &str, path: &str) -> bool {
    method == "GET" || matches!(path, api::LOOKUP | api::GROUP_CREDENTIAL)
}

impl<C: AppContent> Client<C> {
    /// The headers that sign a request, and its time.
    pub(super) fn sign(&mut self, method: &str, path: &str, body: &[u8]) -> (Vec<(String, String)>, u64) {
        self.sign_hash(method, path, &sha256(body))
    }

    /// `sign` by the body's hash.
    pub(super) fn sign_hash(&mut self, method: &str, path: &str, body_hash: &[u8; 32]) -> (Vec<(String, String)>, u64) {
        // Each signature once (the hub's replay cache): strictly increasing times across processes and restarts
        // (`signed_until` is saved). A floor far ahead of this clock is dropped so a clock set back does not stall
        // every request; a time the hub saw already is answered `401`, and `signed` signs again.
        let wall = self.wall();
        let floor = self.last_request_ms.max(self.state.signed_until);
        let time = if floor >= wall + SIGN_AHEAD_MS { wall } else { wall.max(floor + 1) };
        self.last_request_ms = time;
        self.state.signed_until = time;
        let mut headers = vec![(HEADER_DEVICE.to_owned(), oyip::b64(&self.state.device_id))];
        if method == "GET" && path.strip_prefix(api::INBOX).is_some_and(|rest| rest.starts_with('?')) {
            // What comes with a key of before is known here (`receive_earlier`).
            headers.push((api::HEADER_TAKES.to_owned(), api::TAKES_EARLIER.to_owned()));
        }
        // The hub password inside OHTTP, where nobody between sees it (spec 2.6); signed everywhere else.
        if let Some(password) = self.state.hub_password.filter(|_| self.transport.authenticated()) {
            headers.push((oyip::net::vault::HEADER_PASSWORD.to_owned(), oyip::b64(&password)));
            return (headers, time);
        }
        let secret = self.state.auth_secret;
        headers.extend(signature_headers(|m| identity::sign_with(&secret, m), method, path, time, body_hash));
        (headers, time)
    }

    /// A signed request; a `401` is retried once, signed anew (the same millisecond from another process makes the same
    /// signature, which the hub takes once; a refused request was not processed), by the hub's time if it told it.
    pub(super) fn signed(&mut self, method: &str, path: &str, body: &[u8]) -> Result<Response> {
        self.signed_as(only_reads(method, path), method, path, body)
    }

    /// `signed`, told whether it changes nothing at the hub (`reads`).
    pub(super) fn signed_as(&mut self, reads: bool, method: &str, path: &str, body: &[u8]) -> Result<Response> {
        let (headers, _) = self.sign(method, path, body);
        let response = self.unsigned_as(reads, method, path, &headers, body)?;
        if response.status != status::UNAUTHORIZED {
            return Ok(response);
        }
        let (headers, _) = self.sign(method, path, body);
        let again = self.unsigned_as(reads, method, path, &headers, body)?;
        self.signed_again(again)
    }

    /// Whether this device is gone (`Error::Replaced`) because the hub removed it as unused for long beside another
    /// device of the account (its 410 `inactive`, Oy spec 2.1), not replaced or removed by the account.
    pub fn removed_as_inactive(&self) -> bool {
        self.removed_inactive.get()
    }

    /// The answer to a request signed anew after a `401`: the time refused again though corrected by the hub's, the
    /// phone's clock is off beyond what this can mend (`Error::Clock`).
    pub(super) fn signed_again(&self, response: Response) -> Result<Response> {
        match response.status == status::UNAUTHORIZED && oyip::net::request::clock_of(&response.body).is_some() {
            true => Err(Error::Clock),
            false => Ok(response),
        }
    }

    pub(super) fn unsigned(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Response> {
        self.unsigned_as(only_reads(method, path), method, path, headers, body)
    }

    fn unsigned_as(
        &mut self,
        reads: bool,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Response> {
        let response = self.on_line(reads, method, path, headers, body)?;
        if headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(HEADER_DEVICE)) {
            self.signed_answer(&response);
        }
        Ok(response)
    }

    /// What the answer to any signed request says besides: the hub's time, or that this device is gone.
    pub(super) fn signed_answer(&self, response: &Response) {
        self.hub_told_time(response);
        if response.status == status::GONE {
            self.replaced.set(true);
            // Removed by the hub after a long time unused beside another device (Oy spec 2.1): the app says "removed,
            // link it again" instead of "in use on another device".
            if response.body.as_slice() == REMOVED_INACTIVE {
                self.removed_inactive.set(true);
            }
        }
    }

    /// Signs a request to send without the client; the signing clock is saved first (spec 4.1).
    pub(super) fn request(&mut self, method: &'static str, path: &'static str, body: Vec<u8>) -> Result<Request> {
        let (headers, _) = self.sign(method, path, &body);
        self.persist()?;
        Ok(Request { transport: self.transport.clone(), method, path, headers, body })
    }

    /// Whether to attest now (spec 4.2): registered, not attested yet, its wait over; a device registered with
    /// attestation in place, or one from before it (`migrations::attest_old_devices`).
    pub fn attest_due(&self, now_ms: u64) -> bool {
        let schedule = &self.state.attestation;
        let asked = schedule.at_registration || crate::migrations::attest_old_devices::due(&self.state);
        asked && !self.state.user_id.is_empty() && !schedule.attested && now_ms >= schedule.next_try_ms
    }

    /// The signed challenge request, to send without the client.
    pub fn attest_challenge_begin(&mut self) -> Result<Request> {
        self.request("GET", api::ATTEST_CHALLENGE, Vec::new())
    }

    /// The signed attestation, to send without the client.
    pub fn attest_send_begin(&mut self, platform: u8, payload: Vec<u8>) -> Result<Request> {
        self.request("POST", api::ATTEST, encode(&api::Attest { platform, payload: payload.into() }))
    }

    /// The hub's challenge; `None`: attestation is off at the hub (`204`, or `404` from a hub before it).
    pub fn attest_challenge(&mut self) -> Result<Option<Vec<u8>>> {
        self.attest_challenge_begin()?.attest_challenge()
    }

    /// The hub's verdict on an attestation.
    pub fn attest_send(&mut self, platform: u8, payload: Vec<u8>) -> Result<u8> {
        self.attest_send_begin(platform, payload)?.attest_send()
    }

    /// The hub has attestation off: look again in a day, no attempt counted.
    pub fn attest_off(&mut self) -> Result<()> {
        self.state.attestation.next_try_ms = wall_ms().saturating_add(24 * HOUR_MS);
        self.persist()
    }

    /// Attested for good, or (failed, unjudged, not sent) the next wait.
    pub fn attest_outcome(&mut self, verdict: Option<u8>) -> Result<()> {
        if verdict == Some(api::ATTEST_ATTESTED) {
            self.state.attestation.attested = true;
            return self.persist();
        }
        self.attest_failed(wall_ms())
    }

    /// A failed attempt: waits 1 h, doubling, at most 7 days.
    pub fn attest_failed(&mut self, now_ms: u64) -> Result<()> {
        let schedule = &mut self.state.attestation;
        let hours = (1u64 << schedule.attempts.min(8)).min(7 * 24);
        schedule.next_try_ms = now_ms.saturating_add(hours * HOUR_MS);
        schedule.attempts = schedule.attempts.saturating_add(1);
        self.persist()
    }

    pub fn set_push(&mut self, push: Push) -> Result<()> {
        let response = self.signed("PUT", api::PUSH, &encode(&push))?;
        // Its signing time kept (spec 4.1: one clock for every process of the device).
        self.persist()?;
        expect(response, status::NO_CONTENT).map(drop)
    }

    /// A lookup (spec 4.1): who a handle is and its username; with `LOOKUP_PREKEYS`, a bundle unless in `except`.
    pub(super) fn lookup(
        &mut self,
        handle: &Handle,
        flags: u8,
        mut except: Vec<Key>,
    ) -> Result<(api::LookupResult, Option<String>)> {
        if handle.kind == oyip::net::handle::KIND_USER {
            self.ask_after(&hex(handle.value.as_slice()), flags & api::LOOKUP_PREKEYS != 0, &mut except);
        }
        let late = except.first().copied().filter(|_| flags & api::LOOKUP_LATE != 0);
        let body = encode(&api::Lookup {
            handle: handle.clone(),
            flags: flags
                | api::LOOKUP_USERNAME
                | api::LOOKUP_BOT
                | api::LOOKUP_IDENTITY
                | if except.is_empty() { 0 } else { api::LOOKUP_REMOVED },
            except,
        });
        let (headers, _) = self.sign("POST", api::LOOKUP, &body);
        let response = self.unsigned("POST", api::LOOKUP, &headers, &body)?;
        let response = match response.status {
            status::UNAUTHORIZED => {
                let (headers, _) = self.sign("POST", api::LOOKUP, &body);
                let again = self.unsigned("POST", api::LOOKUP, &headers, &body)?;
                self.signed_again(again)?
            }
            _ => response,
        };
        match response.status {
            status::OK => {}
            status::NOT_FOUND => return Err(Error::NoSuchAccount),
            _ => return Err(refused(&response)),
        }
        let api::LookupLate { told, proof } = api::LookupLate::read(&response.body)?;
        let api::LookupRemoved {
            identity: api::LookupIdentity { bot: api::LookupBot { named, bot }, identity },
            removed,
        } = told;
        crate::validate_roster(&named.found.devices)?;
        self.check_identity(&named.found, identity.as_ref())?;
        if handle.kind == oyip::net::handle::KIND_USER && handle.value.as_slice() != named.found.user_id {
            return Err(Error::Protocol("the hub answered for another user"));
        }
        let user = hex(&named.found.user_id);
        self.told_removed(&user, &removed);
        if let Some(key) = late {
            self.told_late(&named.found, key, &removed, identity.is_some(), proof.as_ref());
        }
        match bot == 1 {
            true => self.state.bots.insert(user),
            false => self.state.bots.remove(&user),
        };
        Ok((named.found, spelled(named.username)))
    }
}

impl Request {
    pub fn attest_challenge(&self) -> Result<Option<Vec<u8>>> {
        read_challenge(self.response()?)
    }

    pub fn attest_send(&self) -> Result<u8> {
        let result: api::AttestResult = decode(&expect(self.response()?, status::OK)?.body)?;
        Ok(result.verdict)
    }
}

/// A challenge answer; `None`: attestation is off at the hub (`204`, or `404` from a hub before it).
pub(crate) fn read_challenge(response: Response) -> Result<Option<Vec<u8>>> {
    if matches!(response.status, status::NO_CONTENT | status::NOT_FOUND) {
        return Ok(None);
    }
    let challenge: api::AttestChallenge = decode(&expect(response, status::OK)?.body)?;
    if challenge.challenge.as_slice().len() != api::ATTEST_CHALLENGE_LEN {
        return Err(Error::Protocol("invalid attestation challenge"));
    }
    Ok(Some(challenge.challenge.into()))
}
