use super::*;

/// One side of a safety number: a user id and its account key.
type Side = (Vec<u8>, Key);

/// The safety code waits for the contact's key: asked for as it is opened, so the hub was not reached.
fn no_key_yet() -> Error {
    Error::Network("the contact's key is not here yet".into())
}

impl<C: AppContent> Client<C> {
    /// The person says yes to them here, whichever way (writes, adds, accepts, unblocks): a contact from now on, made if
    /// there is none yet. The one place that notes it (`Contact::written_to`).
    pub(crate) fn said_yes(&mut self, user: &str) -> &mut crate::state::Contact {
        let contact = self.state.contacts.entry(user.to_owned()).or_default();
        (contact.accepted, contact.written_to) = (true, true);
        contact
    }

    /// Says yes to a request (spec 3.3): a contact from now on, sent the profile key and a receipt.
    pub fn accept(&mut self, who: &str) -> Result<Vec<Event<C>>> {
        let result = (|| {
            let user = self.user_named(&Handle::parse(who)?)?.0;
            let stateless = self.state.stateless;
            let contact = self.said_yes(&user);
            contact.key_due = true;
            if !stateless {
                contact.receipt_due = contact.chat;
            }
            self.keep_friend(&user);
            self.persist()?;
            self.profile_keys()?;
            self.deliver()
        })();
        self.finish(result)
    }

    /// Says no to a request: it is gone from the list (`chat` off); what comes from them later is a request again.
    pub fn decline(&mut self, who: &str) -> Result<()> {
        let user = self.user_named(&Handle::parse(who)?)?.0;
        self.atomic(|c| {
            if let Some(contact) = c.state.contacts.get_mut(&user).filter(|c| !c.accepted) {
                contact.chat = false;
            }
            let theirs = |e: &Event<C>| matches!(e, Event::Message { user: from, .. } if *from == user);
            c.state.events.retain(|e| !theirs(e));
            c.persist()
        })
    }

    /// Whether strangers may send requests (spec 3.3); off, the hub refuses them, and only contacts reach this
    /// account.
    pub fn set_requests_open(&mut self, open: bool) -> Result<()> {
        self.state.requests_open = open;
        self.key_told_anew();
        // One choice for the account: kept in the storage, so its other devices take it too (4.3).
        self.storage_requests_open(open);
        self.persist()?;
        self.profile_keys()
    }

    /// Declares this account a bot, or no bot any more, for everyone who looks it up.
    pub fn set_bot(&mut self, bot: bool) -> Result<()> {
        expect(self.signed("PUT", api::BOT, &[u8::from(bot)])?, status::NO_CONTENT)?;
        self.state.bot = bot;
        self.persist()
    }

    /// Whether this device declared the account a bot.
    pub fn is_bot(&self) -> bool {
        self.state.bot
    }

    /// Runs this account stateless from now on (spec 4.3): a service's, set once where it links or signs in. It keeps
    /// no friend list: answering someone befriends nobody. For good: there is no way back.
    /// The friends and profile keys the account's storage holds go, once, in the next storage write (blocks stay).
    pub fn set_stateless(&mut self) -> Result<()> {
        let was_stateless = self.state.stateless;
        self.state.stateless = true;
        self.state.stateless_purge_due = true;
        // Server trust (spec 3.3): an identity hold from before goes; what it held goes out with the next delivery.
        // Every contact, also those not read yet.
        let mut users = Vec::new();
        self.state.contacts.each(|user, c| {
            if c.unconfirmed || !was_stateless && (c.receipt_due || c.turns.iter().any(|t| t.due > 0)) {
                users.push(user.to_owned());
            }
            true
        });
        for user in users {
            let Some(contact) = self.state.contacts.get_mut(&user) else { continue };
            contact.unconfirmed = false;
            if !was_stateless {
                contact.owe_nothing();
            }
        }
        self.purge_stateless();
        self.persist()
    }

    /// Whether this account runs stateless here.
    pub fn is_stateless(&self) -> bool {
        self.state.stateless
    }

    pub fn requests_open(&self) -> bool {
        self.state.requests_open
    }

    /// A new profile key after a block: the blocked one's deliveries become requests, every other contact gets it.
    pub(super) fn rotate_profile_key(&mut self) {
        self.key_untold(self.state.profile_key.filter(|_| !self.key_at_hub()));
        self.state.profile_key = Some(new_profile_key());
        self.state.profile_key_gen = self.state.profile_key_gen.max(1) + 1;
        self.state.profile_key_taken = false;
        self.store_own_key();
        // Begun, not delivered yet: the storage says so, for another device to finish if this one is gone first.
        let now = crate::wall_ms();
        let delivered = &mut self.state.storage.profile_key_delivered;
        let at = now.max(delivered.at + 1);
        delivered.set((self.state.profile_key_gen - 1, String::new()), at);
        self.key_told_anew();
        self.drop_old_key_words();
        self.key_due_to_all();
    }

    /// Sets the local profile name.
    pub fn set_name(&mut self, name: &str) -> Result<Vec<Event<C>>> {
        let result = (|| {
            Message {
                sent_at_ms: 0,
                group: None,
                content: C::from_control(oyip::seal::control::Control::Profile { name: name.to_owned() }),
            }
            .encode()?;
            self.state.name = Some(name.to_owned());
            self.deliver()
        })();
        self.finish(result)
    }

    /// Whether this user has a visible direct chat. Session records can exist without an inbound request.
    pub fn has_direct_chat(&self, user: &str) -> bool {
        self.state.contacts.get(user).is_some_and(|contact| contact.chat)
    }

    /// How many contacts there are, without reading them (svc-host's stats, `yo status`).
    pub fn contact_count(&self) -> usize {
        self.state.contacts.len()
    }

    /// Every contact, read for the asking a page at a time (the app's list): `contact_count` counts them without.
    /// A page of the contacts the app lists (by user, after `after`), read for the asking, and where the next one
    /// starts (none: no more). The contacts screen asks page by page, never for all at once.
    pub fn contacts_page(&self, after: Option<&str>, limit: usize) -> (Vec<ContactInfo>, Option<String>) {
        let limit = limit.max(1);
        let mut users = self.state.contacts.users_after(after, limit + 1);
        let more = users.len() > limit;
        users.truncate(limit);
        let next = more.then(|| users.last().cloned()).flatten();
        let page = users.iter().filter_map(|user| self.contact_info(user)).collect();
        (page, next)
    }

    /// Whether a read of the contacts or the storage's friends failed since the last save (the database not readable
    /// now): what a page or a lookup gave may be short. A caller shows nothing of it, and asks again later.
    pub fn reads_failed(&self) -> bool {
        self.state.contacts.unreadable() || self.state.lists.unreadable()
    }

    /// The users whose contact is a request (listed, not said yes to), from the index: what an extension marks
    /// without reading every contact.
    pub fn request_users(&self) -> Vec<String> {
        self.state.contacts.indexed(&crate::state::Ix::Request)
    }

    /// The users with an open request: they wrote, and the person said neither yes nor no since. Unlike `request_users`
    /// without those declined, taken off the list, blocked or gone, nor one known only from a group: what an app that
    /// lost its own list shows again. After a failed read it may be short (`reads_failed`).
    pub fn open_request_users(&self) -> Vec<String> {
        let mut users = self.request_users();
        let open = |c: &crate::state::Contact| c.chat && !c.accepted && !c.blocked && !c.gone;
        users.retain(|user| self.state.contacts.get(user).is_some_and(|c| open(&c)));
        users
    }

    /// One contact as the app shows it (none: not a contact, or a probe without a chat).
    pub fn contact_info(&self, user: &str) -> Option<ContactInfo> {
        let c = self.state.contacts.get(user).filter(|c| !c.probe_service || c.chat)?;
        Some(ContactInfo {
            user: user.to_owned(),
            handles: c.handles.clone(),
            name: c.name.clone(),
            verified: c.is_verified(),
            code: c.code && !c.verified,
            unconfirmed: c.unconfirmed,
            blocked: c.blocked,
            gone: c.gone,
            outdated: c.outdated_at > 0,
            accepted: c.accepted,
            bot: self.known_bot(user),
        })
    }

    pub fn contacts(&self) -> Vec<ContactInfo> {
        let mut all = Vec::new();
        self.state.contacts.each(|user, c| {
            all.push((user.to_owned(), c.clone()));
            true
        });
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all.into_iter()
            .filter(|(_, c)| !c.probe_service || c.chat)
            .map(|(user, c)| ContactInfo {
                bot: self.known_bot(&user),
                user,
                handles: c.handles.clone(),
                name: c.name.clone(),
                verified: c.is_verified(),
                code: c.code && !c.verified,
                unconfirmed: c.unconfirmed,
                blocked: c.blocked,
                gone: c.gone,
                outdated: c.outdated_at > 0,
                accepted: c.accepted,
            })
            .collect()
    }

    /// The session with a contact's device (user id), with what it is like.
    pub fn sessions_with(&self, user: &str) -> Vec<SessionInfo> {
        let Some(contact) = self.state.contacts.get(user) else { return Vec::new() };
        contact
            .devices
            .iter()
            .map(|device| SessionInfo {
                device: hex(&device.key),
                usable: self.address(user, device.slot).is_ok_and(|a| self.records.usable(&a)),
                retrying: contact.decryption_errors.iter().any(|e| e.device == device.key)
                    || self.state.outbox.iter().any(|item| item.user == user && item.device == Some(device.key)),
            })
            .collect()
    }

    /// The account key a contact is pinned to (hex): what the safety number is made of (2.3). None: not here yet.
    pub fn account_key_of(&self, user: &str) -> Option<String> {
        self.state.contacts.get(user).filter(|c| c.has_key()).map(|c| hex(&c.account_key))
    }

    /// The contact a handle names, as this device knows it.
    pub(super) fn contact_user(&self, who: &str) -> Result<String> {
        self.known_user(&Handle::parse(who)?).ok_or(Error::NoSuchAccount)
    }

    /// Who a name is, asked without holding the client: `whois_begin` (locked) signs the lookup (no prekey spent),
    /// `Whois::send` (unlocked) asks. Nothing is kept until a message.
    pub fn whois_begin(&mut self, who: &str) -> Result<Whois> {
        let handle = Handle::parse(who)?;
        if self.is_me(&handle) {
            return Err(Error::Protocol("oneself"));
        }
        let body = encode(&api::Lookup { handle, flags: api::LOOKUP_USERNAME | api::LOOKUP_BOT, except: Vec::new() });
        let (headers, _) = self.sign("POST", api::LOOKUP, &body);
        // The time signed saved before the request leaves: another process of this device signs later.
        self.persist()?;
        Ok(Whois { transport: self.transport.clone(), headers, body, me: self.state.user_id.clone() })
    }

    /// Takes in what `Whois::send` said before a send by user id (spec 3.1): the contact is known by the name now, and
    /// no other contact any more.
    pub fn whois_end(&mut self, name: &str, user: &str, username: Option<String>) -> Result<()> {
        let Ok(handle) = Handle::parse(name) else { return Ok(()) };
        if !self.state.contacts.contains_key(user) {
            return Ok(());
        }
        self.take_handle(user, username.unwrap_or_else(|| handle.display()));
        self.persist()
    }

    /// The bot flag from the last lookup, including friends without a chat.
    pub fn known_bot(&self, user: &str) -> bool {
        self.state.bots.contains(user)
    }

    /// Takes in whether a user is a bot, as a lookup (`Whois::send`) said: "/" before its name from now on.
    pub fn note_bot(&mut self, user: &str, bot: bool) -> Result<()> {
        let changed = match bot {
            true => self.state.bots.insert(user.to_owned()),
            false => self.state.bots.remove(user),
        };
        if changed {
            self.persist()?;
        }
        Ok(())
    }

    /// Whether `to` names a user by its id (hex), not by a name.
    pub fn is_user_id(to: &str) -> bool {
        Handle::parse(to).is_ok_and(|handle| handle.kind == KIND_USER)
    }

    /// The user a handle names: known here, else asked of the hub (no prekey); with the username its owner writes.
    pub(super) fn user_named(&mut self, handle: &Handle) -> Result<(String, Option<String>)> {
        if self.is_me(handle) {
            return Err(Error::Protocol("oneself"));
        }
        let (user, shown) = match self.known_user(handle) {
            Some(user) => (user, None),
            None => {
                let (found, username) = self.lookup(handle, 0, Vec::new())?;
                let shown = username.or_else(|| (handle.kind != KIND_USER).then(|| handle.display()));
                (hex(&found.user_id), shown)
            }
        };
        if user == self.state.user_id {
            return Err(Error::Protocol("oneself"));
        }
        Ok((user, shown))
    }

    /// The safety number with a contact (spec 2.3): this user's id and account key, and theirs as pinned here. An error
    /// until their key is here (`refresh_contact_identity`), as for the code and what is compared with it.
    pub fn safety_number(&self, who: &str) -> Result<String> {
        let (version, (mine, my_key), (theirs, key)) = self.safety_sides(who)?;
        identity::safety_number(version, (&mine, &my_key), (&theirs, &key))
    }

    /// Both sides of the safety number with a contact: this user's id and key, and theirs as pinned here. Where both
    /// accounts have an identity (spec 2.6), version 3: each id followed by the SHA-256 of its identity key, so a
    /// match also says both see the same identities.
    fn safety_sides(&self, who: &str) -> Result<(u32, Side, Side)> {
        let user = self.contact_user(who)?;
        let contact = self.state.contacts.get(&user).ok_or(Error::NoSuchAccount)?;
        if !contact.has_key() {
            return Err(no_key_yet());
        }
        let key = contact.account_key;
        let (mut mine, mut theirs) = (unhex(&self.state.user_id).unwrap_or_default(), unhex(&user).unwrap_or_default());
        let version = match (self.own_identity_key(), self.state.identities.get(&user)) {
            (Some(own), Some(pin)) => {
                mine.extend_from_slice(&oyip::sha256(&own));
                theirs.extend_from_slice(&oyip::sha256(&pin.key));
                identity::FINGERPRINT_VERSION_IDENTITY
            }
            _ => identity::FINGERPRINT_VERSION,
        };
        Ok((version, (mine, self.my_account_key()), (theirs, key)))
    }

    /// The safety number's QR code payload as this user shows it to a contact (spec 2.3).
    pub fn safety_code(&self, who: &str) -> Result<Vec<u8>> {
        let (version, (mine, my_key), (theirs, key)) = self.safety_sides(who)?;
        identity::safety_code(version, (&mine, &my_key), (&theirs, &key))
    }

    /// Whether the code scanned off the contact's screen matches (spec 2.3, `compare`).
    pub fn safety_code_matches(&self, who: &str, scanned: &[u8]) -> Result<bool> {
        let (version, (mine, my_key), (theirs, key)) = self.safety_sides(who)?;
        identity::safety_code_matches(version, (&mine, &my_key), (&theirs, &key), scanned)
    }

    /// Marks a contact verified (or not) after comparing safety numbers. Any contact whose key is here can be verified
    /// (spec 2.3).
    pub fn set_verified(&mut self, who: &str, verified: bool) -> Result<()> {
        let user = self.contact_user(who)?;
        // Saved, or not made at all: a change kept only in memory would hold until a restart undid it.
        self.atomic(|c| {
            let contact = c.state.contacts.get_mut(&user).ok_or(Error::NoSuchAccount)?;
            if verified && !contact.has_key() {
                return Err(no_key_yet());
            }
            contact.verified = verified;
            contact.code &= verified;
            c.store_binding(&user);
            c.persist()
        })
    }

    /// Accepts a checked contact's new account key: sending to it goes on (unverified until compared again).
    pub fn confirm_identity(&mut self, who: &str) -> Result<()> {
        let user = self.contact_user(who)?;
        self.atomic(|c| {
            c.state.contacts.get_mut(&user).ok_or(Error::NoSuchAccount)?.unconfirmed = false;
            c.store_binding(&user);
            c.persist()
        })
    }

    /// What this account's own code says of its key (spec 2.3), beside the name.
    pub fn code_mark(&self) -> String {
        let user = unhex(&self.state.user_id).unwrap_or_default();
        identity::code_mark(&user, &self.my_account_key())
    }

    /// A contact whose own code was scanned and matched the account key the hub named (`Found::code_matches`): pinned to
    /// that key, and noted as matching. It says less than a verification, which stays, and ends no hold: a code may be
    /// a picture or a link from anyone. Nothing for one who is no contact (a request is not one yet).
    pub fn match_code(&mut self, user: &str, account_key: &Key) -> Result<()> {
        if self.state.stateless || user == self.state.user_id {
            return Ok(());
        }
        self.page_of_opened(user)?;
        self.atomic(|c| {
            if c.state.contacts.get(user).is_none_or(|contact| !contact.accepted) {
                return Err(Error::NoSuchAccount);
            }
            c.pin(user, *account_key, None);
            let contact = c.state.contacts.get_mut(user).ok_or(Error::NoSuchAccount)?;
            if contact.verified || contact.code || contact.unconfirmed {
                return c.persist();
            }
            contact.code = true;
            c.store_binding(user);
            c.persist()
        })
    }

    /// Blocks or unblocks a user by user id or any handle: nothing from them is shown or sent to them (spec 3.3).
    pub fn set_blocked(&mut self, who: &str, blocked: bool) -> Result<()> {
        self.block(who, blocked)?;
        // The new key out now, so the blocked one's next delivery is a request (spec 3.3).
        match self.profile_keys() {
            Err(error) if retryable(&error) => {}
            other => other?,
        }
        self.persist()?;
        // Unblocked: the hub has the key already, so nothing above sent the word of it. Now, not with the next round: what
        // they wrote meanwhile waits for it.
        let delivered = if blocked { Ok(()) } else { self.deliver_now() };
        // What it changed, and what it read if the hub refused a key, whether it went or not; saved, it is acknowledged.
        self.persist()?;
        self.unacked.extend(std::mem::take(&mut self.received_ids));
        delivered
    }

    /// The change itself, saved. What it leaves for the hub is known by the state (`profile_keys`).
    pub(crate) fn block(&mut self, who: &str, blocked: bool) -> Result<()> {
        let (user, shown) = self.user_named(&Handle::parse(who)?)?;
        // Their page of the storage first, if kept unopened: what it holds is applied before this block, not after it.
        self.page_of_opened(&user)?;
        // Saved, or not made at all: a block only in memory would be lost on restart with what came meanwhile.
        self.atomic(|c| {
            let friend = c.state.contacts.get(&user).is_some_and(|c| c.blocked && c.accepted);
            // Known here only as blocked, from the storage, which has them as a friend: one here too from now on. Not
            // `said_yes`: their key goes sealed or waits, as for whom this device never wrote to.
            let stored = !c.state.stateless
                && c.state.lists.friend(&user).is_some_and(|f| !f.removed.value && !f.removed.unset());
            if let (false, true, Some(contact)) = (blocked, stored, c.state.contacts.get_mut(&user)) {
                contact.accepted |= contact.blocked;
            }
            c.apply_block(&user, blocked);
            if friend && !blocked {
                c.said_yes(&user);
            }
            if blocked {
                c.state.block_access_due = true;
                if c.state.profile_key.is_some() {
                    c.rotate_profile_key();
                }
            }
            if let Some(shown) = shown {
                note_handle(c.state.contacts.get_mut(&user).expect("blocked"), shown);
            }
            // Kept in the storage too, so a new phone has it (spec 4.3).
            c.storage_block(&user, blocked);
            c.persist()
        })
    }

    /// Blocks or unblocks a user on this device, also hiding what of theirs waits to be handed out.
    pub(crate) fn apply_block(&mut self, user: &str, blocked: bool) {
        let in_group = self.in_joined_group(user);
        let contact = self.state.contacts.entry(user.to_owned()).or_default();
        // Unblocked: the key made at the block goes to them, else what they send is refused (spec 3.3).
        if contact.blocked && !blocked && (contact.accepted || in_group) {
            (contact.key_due, contact.key_tries) = (true, 0);
        }
        contact.blocked = blocked;
        if blocked {
            // From waiting and from handed-out, unacknowledged events, which a restart hands out again.
            let theirs = |e: &Event<C>| {
                matches!(e, Event::Message { user: from, .. }
                    | Event::GroupMessage { user: from, .. } if from == user)
            };
            self.state.events.retain(|e| !theirs(e));
            self.state.handed.retain(|e| !theirs(e));
            self.waits_no_more(|w| hex(&w.user) == user);
        }
    }

    /// Reports a user to the operator (spec 4): `api::REPORT_*`, by the install id, not by this account. Nothing
    /// they sent goes with it.
    pub fn report(&mut self, who: &str, reason: u8, install: &str) -> Result<()> {
        let (user, _) = self.user_named(&Handle::parse(who)?)?;
        crate::help::report(&*self.transport, install, user_bytes(&user)?, reason)
    }

    /// A read-only connectivity check (`Request::status`).
    pub fn status_probe_begin(&mut self) -> Result<Request> {
        self.request("GET", api::CERTIFICATE, Vec::new())
    }

    /// Deletes the account at the hub with everything it holds (spec 4.2); the app then forgets its state. `Replaced`:
    /// this device was out already.
    pub fn delete_account(&mut self) -> Result<()> {
        let response = self.signed("DELETE", api::ACCOUNT, &[])?;
        expect(response, status::NO_CONTENT).map(drop)
    }

    /// Usernames are fixed at registration.
    pub fn set_username(&mut self, _name: Option<&str>) -> Result<()> {
        Err(Error::Protocol("username is fixed"))
    }
}
