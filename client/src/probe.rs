use super::*;

/// A probe to echo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRequest {
    pub user: String,
    pub token: [u8; 32],
    /// The inbox id it came in with: which node took it and when (`Client::inbox_of`, Oy spec 4.5). None for one that
    /// waited here for a lookup.
    pub inbox: Option<u64>,
}

impl<C: AppContent> Client<C> {
    /// Silent probe requests for an echo service; never app events or synced content.
    pub fn take_probe_requests(&mut self) -> Vec<(String, [u8; 32])> {
        self.take_probes().into_iter().map(|probe| (probe.user, probe.token)).collect()
    }

    /// `take_probe_requests`, each with where it came in: of a service's instances on a mesh only that node's answers.
    pub fn take_probes(&mut self) -> Vec<ProbeRequest> {
        std::mem::take(&mut self.beside.probe_requests)
    }

    /// Echoes a probe token without app events. Accepts protocol replies so subsequent probes can use sealed delivery
    /// in both directions.
    pub fn echo_probe(&mut self, user: &str, token: [u8; 32]) -> Result<Vec<Event<C>>> {
        let result = self
            .atomic(|c| {
                c.accept_writing(user);
                c.queue_key(user)?;
                c.send_message(user, C::from_control(oyip::seal::control::Control::ProbeReply(token)))?;
                c.encrypt_waiting(user);
                c.persist()
            })
            .and_then(|()| self.deliver_now());
        self.finish_sent(result)
    }

    fn probe_answered(&self, user: &str, ticket: [u8; 32]) -> bool {
        self.state.contacts.get(user).is_some_and(|c| c.probe_reply_tag == ticket)
    }

    /// Wakes a waiting probe once its reply has been recorded.
    pub(super) fn wake_probe_if_answered(&mut self) {
        let answered = self.probe_wake.as_ref().is_some_and(|(user, ticket, _)| self.probe_answered(user, *ticket));
        if answered {
            if let Some((_, _, wake)) = self.probe_wake.take() {
                let _ = wake.send(None);
            }
        }
    }

    /// Starts a probe to the reserved service; events received meanwhile stay queued for the inbox consumer.
    pub fn round_trip_probe_begin(&mut self, target: &str, timeout_ms: u64) -> Result<Probe> {
        if !same_name(target, PROBE_HANDLE) {
            return Err(Error::Protocol("probe target must be PING"));
        }
        self.probe_wake = None;
        let handle = Handle::parse(PROBE_HANDLE)?;
        let user = match self.known_user(&handle).filter(|u| self.has_chat(u)) {
            Some(user) => user,
            None => self.start_chat(&handle)?,
        };
        self.storage_fetched()?;
        self.acknowledge_inbox()?;
        self.certificate_first()?; // its fetch is none of the time measured
        self.drop_probes(&user); // one left behind a flush that failed
        let ticket = identity::random();
        let wait = self.probe_wait(timeout_ms);
        self.atomic(|c| {
            // Written to from here: the key goes with the first one, not beside a later one.
            let service = c.state.contacts.get_mut(&user).ok_or(Error::Internal("service"))?;
            (service.written_to, service.probe_pending) = (true, Some(ticket));
            c.queue_key(&user)?;
            c.send_message(&user, C::from_control(oyip::seal::control::Control::Probe(ticket)))?;
            c.encrypt_waiting(&user);
            c.persist()
        })?;
        // The save above also reserves the signed request for other processes.
        let sending = wait.clone();
        let began = std::time::Instant::now();
        let (received, response) = std::sync::mpsc::channel();
        let wake = received.clone();
        std::thread::spawn(move || {
            let _ = received.send(Some(sending.send()));
        });
        let delivered = self.deliver_now();
        // A probe never becomes a deferred send; the ratchet state stays saved. But for one behind an envelope of
        // another flush on its way to the service (`deliveries` passed it over): that flush sends it next (`send_end`).
        // Dropped, the service never had it and the probe waited out its time for nothing.
        if !self.on_its_way(&user) {
            self.drop_probes(&user);
        }
        self.persist()?;
        delivered?;
        self.unacked.extend(std::mem::take(&mut self.received_ids));
        if self.probe_answered(&user, ticket) {
            let _ = wake.send(None);
        } else {
            self.probe_wake = Some((user.clone(), ticket, wake));
        }
        Ok(Probe { user, ticket, began, wait, response })
    }

    /// The probes still in the outbox for the service, gone.
    fn drop_probes(&mut self, user: &str) {
        self.state.outbox.retain(|item| {
            item.user != user
                || !decode::<Plain>(&item.plain)
                    .ok()
                    .and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok())
                    .is_some_and(|message| {
                        matches!(message.content.control(), Some(oyip::seal::control::Control::Probe(_)))
                    })
        });
    }

    pub(super) fn probe_wait(&mut self, timeout_ms: u64) -> InboxWait {
        let path = api::inbox_path(timeout_ms.div_ceil(1000).clamp(1, 10));
        let (headers, time) = self.sign("GET", &path, &[]);
        InboxWait { transport: self.transport.clone(), path, headers, time, certificate: None }
    }

    /// Processes a completed long poll, preserving ordinary events for the app.
    pub fn round_trip_probe_poll(&mut self, reply: &mut ProbeReply) -> Result<bool> {
        if self.probe_wake.as_ref().is_some_and(|(_, ticket, _)| *ticket == reply.ticket) {
            self.probe_wake = None;
        }
        // Recorded already (another fetch had it): done, whatever this poll brought; what it fetched comes again.
        if self.probe_answered(&reply.user, reply.ticket) {
            return Ok(true);
        }
        if let Some(response) = reply.response.take() {
            let response = response.map_err(Error::Network)?;
            // As `sync_end`: the same signature seen before (sent again after a relay's failure), or a time outside the
            // hub's window: asked anew.
            if response.status == status::UNAUTHORIZED {
                self.hub_told_time(&response);
                let received = self.receive_all(0);
                self.save_received(received)?;
            } else {
                let received = self.inbox(response, reply.wait.time, true);
                let received = received.map(|(_, ids)| self.received_ids.extend(ids));
                self.save_received(received)?;
            }
        }
        Ok(self.probe_answered(&reply.user, reply.ticket))
    }

    /// Saves what a poll took in, all of it or up to a failure, told only then; from now on the hub may forget it. Not
    /// saved: its ids wait for the next save.
    fn save_received(&mut self, received: Result<()>) -> Result<()> {
        if self.received_ids.is_empty() {
            return received;
        }
        let saved = self.persist();
        if saved.is_ok() {
            self.unacked.extend(std::mem::take(&mut self.received_ids));
        }
        received.and(saved)
    }

    /// What was received and saved, to be acknowledged beside the probe's next long poll, not before it: the hub answers
    /// an acknowledgement only once the envelope's other copy is gone too, at another node (~270 ms on the live mesh,
    /// more than the whole probe), and the reply waited behind it. The poll may be answered before the hub has it, with
    /// the same again: known by its bytes, and not acknowledged again while the first is on its way. One that fails is
    /// not repeated here: the hub hands the envelopes out again, and they are acknowledged then.
    fn acknowledge_beside(&mut self) -> Result<Option<(crate::InboxAck, Arc<()>)>> {
        if self.line.is_some() {
            self.acknowledge_inbox()?; // told with the line's next step, no request of its own
            return Ok(None);
        }
        if let Some((ids, _)) = self.probe_ack.as_ref().filter(|(_, under_way)| under_way.strong_count() > 0) {
            self.unacked.retain(|id| !ids.contains(id));
        }
        let Some(ack) = self.ack_begin() else { return Ok(None) };
        self.unacked.retain(|id| !ack.ids.contains(id));
        let under_way = Arc::new(());
        self.probe_ack = Some((ack.ids.clone(), Arc::downgrade(&under_way)));
        Ok(Some((ack, under_way)))
    }

    /// Continues waiting when unrelated mail woke the first long poll.
    pub fn round_trip_probe_wait(&mut self, user: &ProbeReply, timeout_ms: u64) -> Result<Probe> {
        self.probe_wake = None;
        // Recorded since the last poll (another fetch had it): no new long poll, the next poll ends the probe.
        if self.probe_answered(&user.user, user.ticket) {
            let (received, response) = std::sync::mpsc::channel();
            let _ = received.send(None);
            return Ok(Probe {
                began: user.began,
                user: user.user.clone(),
                ticket: user.ticket,
                wait: user.wait.clone(),
                response,
            });
        }
        let ack = self.acknowledge_beside()?;
        let wait = self.probe_wait(timeout_ms);
        self.persist()?; // Reserve the signed requests before another process can sign.
        if let Some((ack, under_way)) = ack {
            std::thread::spawn(move || {
                let _ = ack.send();
                drop(under_way);
            });
        }
        let sending = wait.clone();
        let (received, response) = std::sync::mpsc::channel();
        let wake = received.clone();
        std::thread::spawn(move || {
            let _ = received.send(Some(sending.send()));
        });
        self.probe_wake = Some((user.user.clone(), user.ticket, wake));
        Ok(Probe { began: user.began, user: user.user.clone(), ticket: user.ticket, wait, response })
    }

    /// Locally timed convenience API. No app events are taken from the inbox.
    pub fn round_trip_probe(&mut self, target: &str, timeout_ms: u64) -> Result<Option<u64>> {
        let mut probe = self.round_trip_probe_begin(target, timeout_ms)?;
        let began = probe.began;
        loop {
            let Some(mut reply) = probe.receive(timeout_ms) else { return Ok(None) };
            let done = self.round_trip_probe_poll(&mut reply)?;
            let elapsed = began.elapsed().as_millis() as u64;
            if done || elapsed >= timeout_ms {
                return Ok((done && elapsed < timeout_ms).then_some(elapsed));
            }
            probe = self.round_trip_probe_wait(&reply, timeout_ms - elapsed)?;
        }
    }
}
