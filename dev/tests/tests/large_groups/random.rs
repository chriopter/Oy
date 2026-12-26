//! Random orders of events against a real hub, by seed: people with a vault, two devices each and one that comes and
//! goes, sharing three groups, friends or not. They send, read, change groups, restart, block and unblock each other (a
//! new key each time, on two devices of an account at once too); devices are offline for a while, receipts get lost, the
//! hub fails here and there, and a device goes to an app of before and comes back. Then it answers again, everyone reads, and writes to each other once more: each Yo is shown
//! once at each device that should have it or told as not sent (never both), and what is then sent as a request arrives
//! and brings both keys; nothing waits, nothing went signed to a friend or a fellow member but that, a blocked one's Yos
//! show nowhere and they do not have the blocker's key. Every device has each group as the others have it, and one made
//! without an answer is there once. A seed that fails: `SEED=n`, and its steps are told.

use super::*;
use oyip::net::{api, request, vault as wire};
use oyip::seal::control::Control;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU64;

/// SplitMix64: the seed's own numbers.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn one<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// What the hub answers instead of itself.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    Lookup,
    /// The groups whose path has this parity: one of several, or all with both.
    Groups(u8),
    Deliver,
    Endorsed,
    /// A delivery that shows the recipient's key.
    Keyed,
    /// To several accounts at once.
    Once,
    Vault,
    Inbox,
    Ack,
    Storage,
}

#[derive(Clone, Copy, Debug)]
struct Fault {
    route: Route,
    /// 0: the hub does it, its answer is lost. With the body `STORED`: it does it and says this status.
    status: u16,
    body: &'static str,
    left: usize,
}

const STORED: &str = "stored";
/// Messages the hub took for several accounts at once: from as many on as apps need, and from however few.
static ONCE: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

#[derive(Default)]
struct Net {
    faults: Vec<Fault>,
    few: bool,
    /// A fault met since the start of the process: what it holds in memory may keep things waiting.
    hurt: bool,
    /// The paths of those this device shares a group with, joined and known to it, and of its friends whose key it has
    /// or had (one whose key never came is written to as anyone: signed).
    sealed_to: BTreeSet<String>,
    /// Deliveries to them that went signed: when, by path.
    signed: Vec<(usize, String)>,
    step: usize,
}

struct Line(Mutex<Arc<dyn Transport>>, Arc<Mutex<Net>>);

impl Line {
    fn route(method: &str, path: &str, endorsed: bool, keyed: bool) -> Vec<Route> {
        let deliver = path.starts_with(&format!("{}/", api::INBOX)) && path != api::INBOX_ACK;
        match path {
            _ if deliver && endorsed => vec![Route::Endorsed, Route::Deliver],
            _ if deliver && keyed => vec![Route::Keyed, Route::Deliver],
            _ if deliver => vec![Route::Deliver],
            api::INBOX_ACK => vec![Route::Ack],
            api::GROUP_SEND => vec![Route::Once],
            api::LOOKUP => vec![Route::Lookup],
            wire::VAULT if method == "GET" => vec![Route::Vault],
            _ if path.starts_with(api::INBOX) => vec![Route::Inbox],
            _ if path.starts_with(api::STORAGE) => vec![Route::Storage],
            _ if path.starts_with(&format!("{}/", api::GROUPS)) => {
                vec![Route::Groups(path.bytes().fold(0, |a, b| a ^ b) & 1)]
            }
            _ => Vec::new(),
        }
    }
}

impl Transport for Line {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let hub = self.0.lock().unwrap().clone();
        let has = |wanted: &str| headers.iter().any(|(name, _)| name == wanted);
        let endorsed = has(api::HEADER_GROUP_SEND);
        let routes = Line::route(method, path, endorsed, has(api::HEADER_ACCESS));
        let fault = {
            let mut net = self.1.lock().unwrap();
            let fault = net.faults.iter_mut().find(|f| f.left > 0 && routes.contains(&f.route)).map(|f| {
                f.left -= 1;
                *f
            });
            net.hurt |= fault.is_some();
            if routes.contains(&Route::Deliver) && has(request::HEADER_SIGNATURE) && net.sealed_to.contains(path) {
                let step = net.step;
                net.signed.push((step, path.to_owned()));
            }
            fault
        };
        match fault {
            Some(f) if f.status == 0 => {
                let _ = hub.request(method, path, headers, body);
                Err("the answer is lost".into())
            }
            Some(f) if f.body == STORED => {
                hub.request(method, path, headers, body).map(|_| Response { status: f.status, body: Vec::new() })
            }
            Some(f) => Ok(Response { status: f.status, body: f.body.as_bytes().to_vec() }),
            None => {
                let answer = hub.request(method, path, headers, body);
                let once = routes == [Route::Once] && answer.as_ref().is_ok_and(|a| a.status == 202);
                ONCE[usize::from(self.1.lock().unwrap().few)].fetch_add(once.into(), Ordering::Relaxed);
                answer
            }
        }
    }
}

struct Device {
    person: usize,
    client: Mutex<Client>,
    net: Arc<Mutex<Net>>,
    line: Arc<Line>,
    /// On a release before that does not read what is encrypted once for a group.
    old: bool,
    /// The step it came in.
    born: usize,
    gone: bool,
    /// Offline until this step.
    away: usize,
    /// How often each text was shown here (as sent, for the account's own).
    shown: BTreeMap<String, usize>,
}

struct Yo {
    text: String,
    from: usize,
    step: usize,
    /// Who should have it, but the sender's own account.
    to: BTreeSet<usize>,
    direct: bool,
    /// The account's own devices it goes to as well (a 1:1 one): those the sender knew, never one it hears of later.
    own: BTreeSet<usize>,
    /// Who alone it went to.
    peer: Option<usize>,
    /// The devices that had its sender blocked, or could still read so: another of the account's unblocked them, and its
    /// word is not in the storage yet.
    deaf: BTreeSet<usize>,
}

/// A group made on the way: its name (its own), by which device, with whom, and whether that said it was made.
struct Made {
    name: String,
    by: usize,
    with: BTreeSet<usize>,
    said: bool,
}

struct World<'a> {
    url: &'a str,
    zk: &'a [u8],
    seed: u64,
    random: Random,
    /// Messages go once to however few accounts.
    few: bool,
    names: Vec<String>,
    ids: Vec<String>,
    devices: Vec<Device>,
    /// The groups and who is in them.
    groups: Vec<(String, BTreeSet<usize>)>,
    yos: Vec<Yo>,
    /// Who blocks whom: what an account's devices said last.
    blocks: BTreeSet<(usize, usize)>,
    /// What was told as not sent: by which device, which Yo, to whom.
    ended: BTreeSet<(usize, String, usize)>,
    /// What showed though its sender was blocked there.
    broken: Vec<String>,
    made: Vec<Made>,
    /// People a device of theirs registered for, not let in: copies for it wait.
    half_come: BTreeSet<usize>,
    /// Each change of a group, by which device.
    changes: Vec<(String, usize)>,
    /// Devices that may not have heard of a change of a group (`GAPS=1`: counted all the same): of the changer's own
    /// account, which did not know of them; or any, the changer removed before they read (a removed one's word is not
    /// taken).
    unheard: BTreeSet<(String, usize)>,
    /// Which person's device had a group at a revision first: they made it, unless only others tried to (`tried`).
    authors: BTreeMap<(String, u32), usize>,
    /// Who set out to make a group's revision: done by the hub with its answer lost, another one's device has it first.
    tried: BTreeMap<(String, u32), BTreeSet<usize>>,
    /// Pairs, both ways, of whom one had the other blocked once: what one did with a group need not reach the other,
    /// who hears of it with the next Yo there.
    were_apart: BTreeSet<(usize, usize)>,
    log: Vec<String>,
    step: usize,
    /// How often something was sent as a request at the end.
    taps: usize,
    /// How far the clocks of all are ahead, ms.
    ahead: Arc<AtomicU64>,
}

type Checked = Result<(), String>;

impl World<'_> {
    fn new<'a>(url: &'a str, zk: &'a [u8], seed: u64) -> World<'a> {
        let mut random = Random(seed);
        // In two of three worlds as many at once as apps need, with groups about that size; else however few.
        let few = seed.is_multiple_of(3);
        let people = if few { 3 + random.below(2) } else { 6 };
        let names: Vec<String> = (0..people).map(|p| format!("RND{seed}P{p}")).collect();
        let mut world = World {
            url,
            zk,
            seed,
            random,
            few,
            names,
            ids: Vec::new(),
            devices: Vec::new(),
            groups: Vec::new(),
            yos: Vec::new(),
            blocks: BTreeSet::new(),
            ended: BTreeSet::new(),
            broken: Vec::new(),
            made: Vec::new(),
            half_come: BTreeSet::new(),
            changes: Vec::new(),
            unheard: BTreeSet::new(),
            authors: BTreeMap::new(),
            tried: BTreeMap::new(),
            were_apart: BTreeSet::new(),
            log: Vec::new(),
            step: 0,
            taps: 0,
            ahead: Default::default(),
        };
        for person in 0..people {
            let (net, line) = world.line();
            let client = client_on(line.clone(), zk, &world.names[person]);
            world.ids.push(client.user_id().to_owned());
            world.add(person, client, net, line);
        }
        // In two of three worlds everyone is a friend of everyone; else they know each other from the groups.
        if world.random.below(3) > 0 {
            for from in 0..people {
                for to in (0..people).filter(|to| *to != from) {
                    let id = world.ids[to].clone();
                    if from < to {
                        world.client(from).send(&id, Demo::Text("hello".into())).unwrap();
                    } else {
                        world.client(from).sync(0).unwrap();
                        world.client(from).accept(&id).unwrap();
                        world.client(from).acknowledge_only(|_| true);
                    }
                }
            }
        }
        for g in 0..3 {
            let in_it: BTreeSet<usize> = (0..people).filter(|p| *p < 2 || (*p + g) % 3 != 0).collect();
            let others: Vec<String> = in_it.iter().filter(|p| **p > 0).map(|p| world.ids[*p].clone()).collect();
            let id = world.client(0).create_group(&format!("G{g}"), &others).unwrap().0;
            world.groups.push((id, in_it));
        }
        for person in 1..people {
            world.client(person).sync(0).unwrap();
            for (id, in_it) in world.groups.clone() {
                if in_it.contains(&person) {
                    world.client(person).accept_group(&id).unwrap();
                }
            }
        }
        for person in 0..people {
            world.let_in(person, person).unwrap();
        }
        for _ in 0..2 {
            for d in 0..world.devices.len() {
                world.read(d, 0).unwrap();
                world.client(d).after_sync().unwrap();
            }
        }
        // Everyone wrote to each group, so everyone knows who reads what is encrypted once.
        for d in 0..world.devices.len() {
            for (id, in_it) in world.groups.clone() {
                if in_it.contains(&world.devices[d].person) {
                    world.client(d).send_group(&id, Demo::Text("hello".into())).unwrap();
                }
            }
        }
        for _ in 0..2 {
            for d in 0..world.devices.len() {
                world.read(d, 0).unwrap();
                world.client(d).after_sync().unwrap();
            }
        }
        for device in &mut world.devices {
            *device.net.lock().unwrap() = Net { few, ..Default::default() };
            device.shown.clear();
        }
        world.log.clear();
        world
    }

    fn line(&self) -> (Arc<Mutex<Net>>, Arc<Line>) {
        let net = Arc::new(Mutex::new(Net { few: self.few, ..Default::default() }));
        (net.clone(), Arc::new(Line(Mutex::new(line(self.url)), net)))
    }

    fn add(&mut self, person: usize, client: Client, net: Arc<Mutex<Net>>, line: Arc<Line>) -> usize {
        let mut client = client;
        clock(&self.ahead, &mut client);
        client.set_group_send(!self.seed.is_multiple_of(4)).unwrap();
        if self.few {
            client.set_least_at_once_for_tests(1);
        }
        let (client, born) = (Mutex::new(client), self.step);
        self.devices.push(Device {
            person,
            client,
            net,
            line,
            old: false,
            born,
            gone: false,
            away: 0,
            shown: BTreeMap::new(),
        });
        self.devices.len() - 1
    }

    fn client(&mut self, d: usize) -> &mut Client {
        self.devices[d].client.get_mut().unwrap()
    }

    fn say(&mut self, what: String) {
        self.log.push(format!("{:3} {what}", self.step));
    }

    fn alive(&self) -> Vec<usize> {
        (0..self.devices.len()).filter(|d| !self.devices[*d].gone).collect()
    }

    /// The person's next device, let in by their device `by`.
    fn let_in(&mut self, person: usize, by: usize) -> Result<usize, Error> {
        let (net, line) = self.line();
        let secret = self.client(by).account_secret();
        let admit = self.client(by).admit_device()?;
        let store = Arc::new(oy_client::Memory::<Demo>::default());
        let name = self.names[person].clone();
        let added =
            Client::register_admitted(line.clone(), store, [8; 32], &name, secret, admit, None, Push::none(), scope())?;
        let mut added = ready(added, self.zk);
        added.set_vault_enforced(true)?;
        self.client(by).vault_sync()?;
        added.vault_sync()?;
        Ok(self.add(person, added, net, line))
    }

    /// What the device shows now, counted.
    fn read(&mut self, d: usize, wait: u64) -> Result<(), Error> {
        let events = self.client(d).sync(wait);
        self.client(d).acknowledge_only(|_| true);
        self.take(d, events?);
        Ok(())
    }

    fn take(&mut self, d: usize, events: Vec<Event<Demo>>) {
        for event in events {
            if let Event::Message { user, .. } | Event::GroupMessage { user, .. } = &event {
                if self.has_blocked(d, user) {
                    self.broken.push(format!("device {d}, step {}: shown though blocked: {event:?}", self.step));
                }
            }
            if let Event::NotSent { user, content: Demo::Text(text), .. } = &event {
                let to = self.ids.iter().position(|id| id == user).unwrap();
                self.say(format!("device {d}: {text} to {to} told as not sent"));
                self.ended.insert((d, text.clone(), to));
            }
            if let Event::Message { content: Demo::Text(text), .. }
            | Event::GroupMessage { content: Demo::Text(text), .. }
            | Event::Sent { content: Demo::Text(text), .. } = event
            {
                *self.devices[d].shown.entry(text).or_default() += 1;
            }
        }
    }

    /// What a change of a group read on its way counts as well.
    fn took(&mut self, d: usize, done: Result<Vec<Event<Demo>>, Error>) -> Result<(), Error> {
        self.client(d).acknowledge_only(|_| true);
        done.map(|events| self.take(d, events))
    }

    /// The device's next `times` receives fail at their end. A send reads the inbox too, so one may leave something.
    fn failing(&mut self, d: usize, times: usize) {
        self.client(d).fail_receives_for_tests(times);
        self.devices[d].net.lock().unwrap().hurt = true;
    }

    /// The process ends and starts again, as `change` finds its state.
    fn restart(&mut self, d: usize, change: impl FnOnce(&mut oy_client::state::State<Demo>)) {
        self.restart_as(d, |saved| change(&mut saved.state));
    }

    fn restart_as(&mut self, d: usize, change: impl FnOnce(&mut oy_client::Saved<Demo>)) {
        let mut saved = self.client(d).saved();
        change(&mut saved);
        let line = self.devices[d].line.clone();
        let mut client = ready(Client::restore(line, &saved).unwrap(), self.zk);
        clock(&self.ahead, &mut client);
        if self.few {
            client.set_least_at_once_for_tests(1);
        }
        if self.devices[d].old {
            client.say_no_reads_for_tests();
        }
        *self.client(d) = client;
        self.devices[d].net.lock().unwrap().hurt = false;
    }

    /// The device goes to a release before, or to this one again.
    fn turn(&mut self, d: usize) {
        let (old, leaves) = (!self.devices[d].old, self.random.below(2) == 0);
        self.devices[d].old = old;
        *self.devices[d].line.0.lock().unwrap() = if old { line_of(self.url, "demo/cli/0") } else { line(self.url) };
        self.restart_as(d, |saved| one_node::left_by_a_release_before(saved, leaves));
        let on = !old && !self.seed.is_multiple_of(4);
        self.client(d).set_group_send(on).unwrap();
        self.say(format!("device {d} is on a release before: {old}, which leaves others' keys: {leaves}"));
    }

    /// Whether something this device did (a block, say) has not reached the storage yet.
    fn unsaid(&mut self, d: usize) -> bool {
        let state = self.client(d).saved().state;
        state.storage_dirty || !state.storage_touched.is_empty() || !state.storage_pages_due.is_empty()
    }

    fn has_blocked(&mut self, d: usize, user: &str) -> bool {
        self.client(d).saved().state.contacts.get(user).is_some_and(|c| c.blocked)
    }

    /// Device `d` blocks `whom`, or has them blocked and unblocks them. As far as it knows: another of the account's may
    /// have said otherwise since; the last word stands.
    fn block(&mut self, d: usize, whom: usize) {
        let (person, id) = (self.devices[d].person, self.ids[whom].clone());
        let blocked = !self.has_blocked(d, &id);
        // Two devices' words in the same millisecond have no order.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let done = self.client(d).set_blocked(&id, blocked);
        // As the apps do after every tap: the storage goes out.
        if let Ok(events) = self.client(d).maintenance() {
            self.client(d).acknowledge_only(|_| true);
            self.take(d, events);
        }
        self.say(format!("device {d} of {person} {}blocks {whom}: {done:?}", if blocked { "" } else { "un" }));
        if blocked {
            self.part(person, whom);
        }
        if self.has_blocked(d, &id) != blocked {
            return;
        }
        if !blocked {
            self.blocks.remove(&(person, whom));
            return;
        }
        self.blocks.insert((person, whom));
        // What they sent before may be read before the block or after it.
        let devices: Vec<usize> = self.devices.iter().map(|d| d.person).collect();
        for yo in self.yos.iter_mut().filter(|y| devices[y.from] == whom) {
            yo.to.remove(&person);
        }
        // Off the list by it: a copy for this account's other devices that still waits goes no more.
        for yo in self.yos.iter_mut().filter(|y| devices[y.from] == person && y.peer == Some(whom)) {
            yo.own.clear();
        }
    }

    /// A Yo from device `d`; `group`: which, else to `to`.
    fn send(&mut self, d: usize, group: Option<usize>, to: usize) -> Checked {
        let from = self.devices[d].person;
        let text = format!("yo {}", self.yos.len());
        let direct = group.is_none();
        let (target, to) = match group {
            Some(g) => (Target::Group(self.groups[g].0.clone()), self.groups[g].1.clone()),
            None => (Target::User(self.ids[to].clone()), BTreeSet::from([to])),
        };
        let may = direct || to.contains(&from);
        let quiet = {
            let net = self.devices[d].net.lock().unwrap();
            !net.hurt && net.faults.iter().all(|f| f.left == 0)
        } && self.client(d).waiting() == 0;
        let state = self.client(d).saved().state;
        let known: Vec<_> = state.siblings.iter().map(|s| s.key).collect();
        // (A copy makes no new chat: only where the one it went to is known.)
        let peer = to.first().copied().filter(|_| direct);
        let hidden = peer.is_some_and(|to| self.blocks.contains(&(from, to)));
        let peer_id = peer.map(|to| self.ids[to].clone()).unwrap_or_default();
        let own: BTreeSet<usize> = (0..self.devices.len())
            .filter(|o| {
                let client = self.client(*o);
                // (Blocked by another device: a copy that waits here goes no more once this one hears of it.)
                direct
                    && !hidden
                    && known.contains(&client.device_key())
                    && client.saved().state.contacts.get(&peer_id).is_some()
            })
            .collect();
        let sender = self.ids[from].clone();
        let alive = self.alive();
        let unsaid: Vec<usize> = alive.iter().copied().filter(|o| self.unsaid(*o)).collect();
        let unsaid: BTreeSet<usize> = unsaid.into_iter().map(|o| self.devices[o].person).collect();
        let deaf = (alive.into_iter())
            .filter(|o| self.has_blocked(*o, &sender) || unsaid.contains(&self.devices[*o].person))
            .collect();
        let sent = shared::send(&Shared(&self.devices[d].client), &target, Demo::Text(text.clone()));
        let told = match &sent {
            Ok(_) => "ok".to_owned(),
            Err(error) => error.to_string(),
        };
        self.say(format!("device {d} of {from}: {text} to {target:?}: {told}"));
        if let Ok(events) = sent {
            self.client(d).acknowledge_only(|_| true);
            self.take(d, events);
            let to = to.into_iter().filter(|p| *p != from && may && !self.blocks.contains(&(*p, from))).collect();
            self.yos.push(Yo { text, from: d, step: self.step, to, direct, own, peer, deaf });
            // The CLI ends now: nothing may be left for a later start when nothing went wrong.
            // (Its copy to a new device of this account waits for that one's keys.)
            let mut left = self.client(d).outbox_view();
            // (And who has a new key: it waits for that.)
            left.retain(|entry| entry.user != self.ids[from] && entry.reason != oy_client::OutboxReason::TheirKey);
            left.retain(|entry| entry.reason != oy_client::OutboxReason::Blocked);
            // (And this account's key to one asked for theirs a moment ago: it goes so often only, and holds up nothing.)
            left.retain(|entry| !self.client(d).only_key_words_wait_for_tests(&entry.user));
            if quiet && !left.is_empty() {
                return Err(format!("left waiting by a send: {left:?}"));
            }
        } else {
            // Told as not sent: whether it went or not. Never twice, which `end` sees all the same.
            self.yos.push(Yo {
                text,
                from: d,
                step: self.step,
                to: BTreeSet::new(),
                direct: false,
                own: BTreeSet::new(),
                peer: None,
                deaf: BTreeSet::new(),
            });
        }
        Ok(())
    }

    /// `person` is out of the group (or was a moment ago): what was sent there by or to them may or may not show.
    fn out(&mut self, g: usize, person: usize, text_from: usize) {
        self.groups[g].1.remove(&person);
        let devices: Vec<usize> = self.devices.iter().map(|d| d.person).collect();
        for yo in self.yos[text_from..].iter_mut().filter(|y| !y.direct) {
            match devices[yo.from] == person {
                true => yo.to.clear(),
                false => _ = yo.to.remove(&person),
            }
        }
    }

    /// The person's third device goes, if there is one, and another comes that sends at once; their second hears of
    /// neither before it reads.
    fn swap(&mut self, first: usize) -> Checked {
        let person = self.devices[first].person;
        if let Some(third) = self.alive().into_iter().filter(|d| self.devices[*d].person == person).nth(2) {
            // A block of its own that never reached the storage would go with it.
            if self.unsaid(third) {
                return Ok(());
            }
            let number = self.client(third).device_number();
            let removed = self.client(first).remove_device(number);
            self.say(format!("device {third} of {person} removed: {removed:?}"));
            if removed.is_err() {
                return Ok(());
            }
            self.devices[third].gone = true;
            let changed: Vec<String> =
                self.changes.iter().filter(|(_, by)| *by == third).map(|(id, _)| id.clone()).collect();
            for id in changed {
                self.unheard.extend(self.alive().into_iter().map(|d| (id.clone(), d)));
            }
            // What a removed device sent counts or not, wherever it is read after.
            for yo in self.yos.iter_mut().filter(|y| y.from == third) {
                (yo.to, yo.own) = (BTreeSet::new(), BTreeSet::new());
            }
        }
        match self.let_in(person, first) {
            Ok(d) => {
                self.say(format!("device {d} of {person} comes"));
                // The person's second device reads what the new one sends, asks who that is, and takes all of it back.
                let other =
                    self.alive().into_iter().find(|o| self.devices[*o].person == person && *o != first && *o != d);
                if let Some(other) = other.filter(|_| self.random.below(2) == 0) {
                    let times = 1 + self.random.below(3);
                    self.failing(other, times);
                    self.say(format!("device {other} fails at the end of {times} receives"));
                }
                let to = (person + 1) % self.ids.len();
                self.send(d, None, to)
            }
            Err(error) => {
                self.say(format!("a device of {person} did not come: {error}"));
                self.half_come.insert(person);
                Ok(())
            }
        }
    }

    /// Device `d` is about to change this group.
    fn changes(&mut self, d: usize, id: &str) {
        let known: Vec<_> = self.client(d).saved().state.siblings.iter().map(|s| s.key).collect();
        for o in self.alive().into_iter().filter(|o| *o != d) {
            if self.devices[o].person == self.devices[d].person && !known.contains(&self.client(o).device_key()) {
                self.unheard.insert((id.to_owned(), o));
            }
        }
        self.changes.push((id.to_owned(), d));
        let next = self.client(d).groups().into_iter().find(|g| g.id == id).map(|g| g.revision + 1);
        if let Some(next) = next {
            let person = self.devices[d].person;
            self.tried.entry((id.to_owned(), next)).or_default().insert(person);
        }
    }

    fn of(&self, person: usize) -> Vec<usize> {
        self.alive().into_iter().filter(|d| self.devices[*d].person == person).collect()
    }

    /// Whether one of the two has the other blocked, at any of their devices: nothing goes between them.
    fn apart(&mut self, a: usize, b: usize) -> bool {
        let ids = (self.ids[a].clone(), self.ids[b].clone());
        self.blocks.contains(&(a, b))
            || self.blocks.contains(&(b, a))
            || self.of(a).into_iter().any(|d| self.has_blocked(d, &ids.1))
            || self.of(b).into_iter().any(|d| self.has_blocked(d, &ids.0))
    }

    /// One blocked the other: a group either made and the other did not read of yet does not reach them.
    fn part(&mut self, a: usize, b: usize) {
        self.were_apart.extend([(a, b), (b, a)]);
        let makers: Vec<usize> = self.devices.iter().map(|d| d.person).collect();
        for made in &mut self.made {
            match makers[made.by] {
                by if by == a => _ = made.with.remove(&b),
                by if by == b => _ = made.with.remove(&a),
                _ => {}
            }
        }
    }

    /// A new group with everyone; without an answer the person tries again, or does not.
    fn make(&mut self, d: usize) {
        let name = format!("MADE{}", self.made.len());
        let person = self.devices[d].person;
        let with: BTreeSet<usize> = (0..self.ids.len()).collect();
        let others: Vec<String> = with.iter().filter(|p| **p != person).map(|p| self.ids[*p].clone()).collect();
        let mut said = false;
        for _ in 0..1 + self.random.below(3) {
            let made = self.client(d).create_group(&name, &others).map(|(_, events)| events);
            let made = self.took(d, made);
            self.say(format!("device {d} makes {name}: {made:?}"));
            said = made.is_ok();
            if said {
                break;
            }
            if self.random.below(3) == 0 {
                self.restart(d, |_| {});
            }
        }
        let with = with.into_iter().filter(|p| *p == person || !self.apart(person, *p)).collect();
        self.made.push(Made { name, by: d, with, said });
    }

    /// Whoever has a group at a revision nobody had before made it: called after each thing a device did.
    fn note_authors(&mut self) {
        for d in self.alive() {
            for group in self.client(d).groups() {
                self.authors.entry((group.id, group.revision)).or_insert(self.devices[d].person);
            }
        }
    }

    /// Every device that has a group has it as the hub does: nobody missed a change, nor being out of it.
    fn groups_agree(&mut self, alive: &[usize]) -> Vec<String> {
        let mut wrong = Vec::new();
        let mut views: BTreeMap<String, Vec<(usize, oy_client::groups::GroupView)>> = BTreeMap::new();
        for d in alive {
            for group in self.client(*d).groups() {
                views.entry(group.id.clone()).or_default().push((*d, group));
            }
        }
        let gaps = std::env::var("GAPS").is_ok();
        for (id, has) in &views {
            let heard = |d: usize| gaps || !self.unheard.contains(&(id.clone(), d));
            let has: Vec<_> = has.iter().filter(|(d, _)| heard(*d)).cloned().collect();
            let newest = has.iter().map(|(_, g)| g).filter(|g| !g.left).max_by_key(|g| g.revision);
            let Some(newest) = newest.cloned() else { continue };
            let at = (id.clone(), newest.revision);
            let mut author: BTreeSet<usize> = self.authors.get(&at).copied().into_iter().collect();
            if let Some(tried) = self.tried.get(&at).filter(|tried| tried.is_disjoint(&author)) {
                author = tried.clone();
            }
            let told = |person: usize| gaps || !author.iter().any(|by| self.were_apart.contains(&(*by, person)));
            for (d, g) in has.iter().filter(|(_, g)| !g.left) {
                let same = (g.revision, &g.name, &g.members) == (newest.revision, &newest.name, &newest.members);
                if !same && told(self.devices[*d].person) {
                    let (at, last) = (g.revision, newest.revision);
                    wrong.push(format!("device {d} has {} at {at}, not {last} (by {author:?})", g.name));
                }
            }
            for person in (0..self.ids.len()).filter(|p| has.iter().any(|(d, _)| self.devices[*d].person == *p)) {
                let theirs = has.iter().any(|(d, g)| self.devices[*d].person == person && !g.left);
                if newest.members.contains(&self.ids[person]) != theirs && told(person) {
                    wrong.push(format!("{person} has {}: {theirs}, not as its members say", newest.name));
                }
            }
        }
        for made in &self.made {
            let ids: Vec<&String> = views
                .iter()
                .filter(|(_, has)| has.iter().any(|(_, g)| g.name == made.name))
                .map(|(id, _)| id)
                .collect();
            // Its maker removed before it knew: nobody else can tell.
            if ids.len() > 1 || (ids.is_empty() && made.said && !self.devices[made.by].gone) {
                wrong.push(format!("{} is there {} times", made.name, ids.len()));
            }
            if let (Some(id), false) = (ids.first(), self.devices[made.by].gone) {
                let have: BTreeSet<usize> = views[*id].iter().map(|(d, _)| self.devices[*d].person).collect();
                if !have.is_superset(&made.with) {
                    wrong.push(format!("{} is known to {have:?} only, not to all of {:?}", made.name, made.with));
                }
            }
        }
        wrong
    }

    /// Whom each device must not write to signed.
    fn note_sealed(&mut self) {
        for device in &mut self.devices {
            // Of the groups the device knows as joined, those it is in at the hub too: only they vouch for it.
            let client = device.client.get_mut().unwrap();
            let groups = client.groups();
            let known = |id: &String| groups.iter().find(|g| g.id == *id && g.accepted && !g.left);
            let shared =
                self.groups.iter().filter(|(id, people)| people.contains(&device.person) && known(id).is_some());
            let fellows: BTreeSet<usize> = shared.flat_map(|(_, people)| people).copied().collect();
            let contacts = client.saved().state.contacts.clone();
            let friend = |id: &String| {
                contacts.get(id).is_some_and(|c| c.accepted && (c.profile_key.is_some() || c.key_refused_at > 0))
            };
            let mut net = device.net.lock().unwrap();
            net.sealed_to = (0..self.ids.len())
                .filter(|p| *p != device.person && (fellows.contains(p) || friend(&self.ids[*p])))
                .map(|p| path_to(&self.ids[p]))
                .collect();
            net.step = self.step;
        }
    }

    fn act(&mut self) -> Checked {
        let alive: Vec<usize> = self.alive().into_iter().filter(|d| self.devices[*d].away < self.step).collect();
        let Some(d) = alive.first().map(|_| *self.random.one(&alive)) else { return Ok(()) };
        let person = self.devices[d].person;
        let other = (person + 1 + self.random.below(self.ids.len() - 1)) % self.ids.len();
        match self.random.below(100) {
            0..12 => {
                self.block(d, other);
                return Ok(());
            }
            // Two devices of an account at once, neither knowing of the other's.
            12..16 => {
                let two: Vec<usize> = alive.iter().copied().filter(|o| self.devices[*o].person == person).collect();
                for d in two.into_iter().take(2) {
                    let whom = (person + 1 + self.random.below(self.ids.len() - 1)) % self.ids.len();
                    self.block(d, whom);
                }
                return Ok(());
            }
            // Blocked by mistake.
            16..18 => {
                self.block(d, other);
                self.block(d, other);
                return Ok(());
            }
            18..21 => {
                let steps = 5 + self.random.below(15);
                self.devices[d].away = self.step + steps;
                self.say(format!("device {d} is offline for {steps} steps"));
                return Ok(());
            }
            // What it read is answered by nothing: its receipts are lost.
            21..25 => {
                let read = self.read(d, 0);
                self.restart(d, |state| {
                    for (user, contact) in
                        state.contacts.iter().map(|(u, c)| (u.clone(), c.clone())).collect::<Vec<_>>()
                    {
                        let mut contact = oy_client::state::Contact::clone(&contact);
                        contact.receipt_due = false;
                        state.contacts.insert(user, contact);
                    }
                    let receipt = |plain: &[u8]| {
                        let plain = oyip::decode::<oyip::seal::envelope::Plain>(plain).unwrap();
                        let message = oy_client::Message::<Demo>::decode(plain.content.as_slice());
                        message
                            .is_ok_and(|m| matches!(oy_client::AppContent::control(&m.content), Some(Control::Receipt)))
                    };
                    state.outbox.retain(|item| item.device.is_some() || !receipt(&item.plain));
                });
                self.say(format!("device {d} reads, its receipts are lost: {read:?}"));
                return Ok(());
            }
            _ => {}
        }
        let g = self.random.below(self.groups.len());
        let id = self.groups[g].0.clone();
        match self.random.below(100) {
            0..25 => {
                let more = 1 + self.random.below(self.ids.len() - 1);
                self.send(d, None, (person + more) % self.ids.len())?;
            }
            25..45 => {
                for _ in 0..1 + self.random.below(3) {
                    self.send(d, Some(g), person)?;
                }
            }
            45..62 => {
                let read = self.read(d, 0);
                self.say(format!("device {d} reads: {read:?}"));
                if self.random.below(2) == 0 {
                    let after = self.client(d).after_sync();
                    self.say(format!("device {d} after it: {after:?}"));
                }
            }
            62..64 => self.turn(d),
            64..67 => {
                self.restart(d, |_| {});
                self.say(format!("device {d} restarts"));
            }
            // Started again after days: the endorsements are out of date, and somebody's key is not here.
            67..75 => {
                let other = self.ids[(person + 1 + self.random.below(self.ids.len() - 1)) % self.ids.len()].clone();
                self.restart(d, |state| {
                    state.groups.values_mut().for_each(|g| g.endorsed_until = 0);
                    let contact = state.contacts.get(&other).map(|c| oy_client::state::Contact::clone(&c));
                    if let Some(mut contact) = contact {
                        contact.profile_key = None;
                        state.contacts.insert(other.clone(), contact);
                    }
                });
                self.say(format!("device {d} restarts after days, without the key of {other}"));
            }
            75..77 => self.make(d),
            77..80 => {
                let name = format!("N{}", self.random.below(1000));
                self.changes(d, &id);
                let named = self.client(d).rename_group(&id, &name);
                let named = self.took(d, named);
                self.say(format!("device {d} renames group {g}: {named:?}"));
            }
            80..82 if self.groups[g].1.contains(&person) && self.groups[g].1.len() > 2 && person > 0 => {
                self.changes(d, &id);
                let left = self.client(d).leave_group(&id);
                let left = self.took(d, left);
                self.say(format!("device {d} leaves group {g}: {left:?}"));
                self.out(g, person, 0);
            }
            82..84 if person == 0 && self.groups[g].1.len() > 2 => {
                let last = *self.groups[g].1.last().unwrap();
                let who = [self.ids[last].clone()];
                self.changes(d, &id);
                let removed = self.client(d).remove_from_group(&id, &who);
                let removed = self.took(d, removed);
                self.say(format!("device {d} removes {last} from group {g}: {removed:?}"));
                self.out(g, last, 0);
            }
            84..88 => {
                let first = alive.iter().copied().find(|o| self.devices[*o].person == person).unwrap();
                self.swap(first)?;
            }
            88 if !self.devices[d].old => {
                let on = self.random.below(3) > 0;
                self.client(d).set_group_send(on).unwrap();
                self.say(format!("device {d} sends to several at once: {on}"));
            }
            89 => {
                let times = 1 + self.random.below(4);
                self.failing(d, times);
                self.say(format!("device {d} fails at the end of {times} receives"));
            }
            _ => {
                let routes = [
                    Route::Lookup,
                    Route::Groups(0),
                    Route::Groups(1),
                    Route::Deliver,
                    Route::Endorsed,
                    Route::Keyed,
                    Route::Once,
                    Route::Once,
                    Route::Vault,
                    Route::Inbox,
                    Route::Ack,
                    Route::Storage,
                ];
                let route = *self.random.one(&routes);
                let kinds: &[(u16, &'static str)] = match route {
                    Route::Endorsed | Route::Keyed => &[(403, "")],
                    Route::Once => &[
                        (503, ""),
                        (503, STORED),
                        (429, "ip 20"),
                        (429, "pair 20"),
                        (0, ""),
                        (403, ""),
                        (404, ""),
                        (400, ""),
                    ],
                    Route::Deliver => &[(503, ""), (429, "ip 20"), (429, "pair 20"), (507, ""), (0, "")],
                    Route::Groups(_) => &[(503, ""), (503, STORED), (429, "device 20"), (429, ""), (0, "")],
                    Route::Lookup => &[(503, ""), (429, "device 20"), (429, ""), (0, "")],
                    _ => &[(503, ""), (429, ""), (0, "")],
                };
                let (status, body) = *self.random.one(kinds);
                let mut fault = Fault { route, status, body, left: 1 + self.random.below(5) };
                // The vault away for long: until the end.
                if route == Route::Vault && self.random.below(2) == 0 {
                    fault.left = usize::MAX;
                }
                self.say(format!("the hub to device {d}: {fault:?}"));
                self.devices[d].net.lock().unwrap().faults.push(fault);
            }
        }
        if self.random.below(6) == 0 {
            let ms = *self.random.one(&[5_000, 31_000, 61_000]);
            self.client(d).pass_time_for_tests(ms);
        }
        if self.random.below(10) == 0 {
            self.ahead.fetch_add(*self.random.one(&[MINUTE, 5 * MINUTE, 20 * MINUTE]), Ordering::Relaxed);
        }
        Ok(())
    }

    /// More group Yos than are held, to groups changed since the others read.
    fn burst(&mut self) -> Checked {
        for g in 0..self.groups.len() {
            let Some(d) = self.alive().into_iter().find(|d| self.groups[g].1.contains(&self.devices[*d].person)) else {
                continue;
            };
            let id = self.groups[g].0.clone();
            self.changes(d, &id);
            let named = self.client(d).rename_group(&id, "BURST");
            let named = self.took(d, named);
            self.say(format!("device {d} renames group {g} for many: {named:?}"));
            for _ in 0..26 {
                self.send(d, Some(g), self.devices[d].person)?;
            }
        }
        Ok(())
    }

    /// The hub answers again and everyone reads, ten rounds with `ms` before each; what went wrong in the last.
    fn settle(&mut self, ms: u64) -> Vec<String> {
        let alive = self.alive();
        let mut last = Vec::new();
        for round in 0..10 {
            last.clear();
            self.step += 1;
            self.note_sealed();
            self.ahead.fetch_add(ms, Ordering::Relaxed);
            for d in &alive {
                self.devices[*d].net.lock().unwrap().faults.clear();
                self.client(*d).fail_receives_for_tests(0);
                self.client(*d).pass_time_for_tests(3_600_001);
                self.client(*d).reset_recovery_limits_for_tests();
                let read = self.read(*d, 0);
                let after = self.client(*d).after_sync();
                let events = self.client(*d).maintenance();
                self.client(*d).acknowledge_only(|_| true);
                for error in [read.err(), after.err(), events.as_ref().err().cloned()].into_iter().flatten() {
                    last.push(format!("round {round}, device {d}: {error}"));
                }
                self.take(*d, events.unwrap_or_default());
                self.note_authors();
            }
        }
        last
    }

    /// Everything settles, and everyone writes to everyone once more: everything is where it should be.
    fn end(&mut self) -> Checked {
        // What a hub keeps from a release before comes once the device has this one again.
        let old: Vec<usize> = self.alive().into_iter().filter(|d| self.devices[*d].old).collect();
        old.into_iter().for_each(|d| self.turn(d));
        let mut last = self.settle(16 * MINUTE);
        self.say("everyone writes to everyone".into());
        for from in 0..self.ids.len() {
            let own: Vec<usize> = self.alive().into_iter().filter(|d| self.devices[*d].person == from).collect();
            for to in (0..self.ids.len()).filter(|to| *to != from) {
                let d = *self.random.one(&own);
                if !self.blocks.contains(&(from, to)) {
                    self.send(d, None, to)?;
                }
            }
        }
        // Over a day: what waits for a key ends.
        last.extend(self.settle(3 * HOUR));
        let devices: Vec<usize> = self.devices.iter().map(|d| d.person).collect();
        // Not sent, the person sends it again, as a request: that arrives, and both have the other's key.
        let ended = std::mem::take(&mut self.ended);
        let pairs: BTreeSet<(usize, usize)> = ended.iter().map(|(d, _, to)| (*d, *to)).collect();
        for (d, to) in pairs {
            let from = devices[d];
            if self.blocks.contains(&(to, from)) || self.blocks.contains(&(from, to)) || self.devices[d].gone {
                continue;
            }
            let path = path_to(&self.ids[to]);
            self.devices[d].net.lock().unwrap().sealed_to.remove(&path);
            self.send(d, None, to)?;
            let id = self.ids[to].clone();
            let sent = self.client(d).send_as_request(&id);
            self.say(format!("device {d} sends it to {to} as a request: {:?}", sent.as_ref().err()));
            self.take(d, sent.unwrap_or_default());
            self.taps += 1;
            last.extend(self.settle(MINUTE));
        }
        for (_, text, to) in &self.ended {
            last.push(format!("{text} to {to}: not sent, though as a request"));
        }
        // What someone still blocked was sent waits for the unblock.
        for yo in &mut self.yos {
            yo.to.retain(|to| !self.blocks.contains(&(devices[yo.from], *to)));
        }
        for (from, text, to) in ended {
            let yo = self.yos.iter_mut().find(|y| y.from == from && y.text == text).unwrap();
            yo.to.remove(&to);
            let shown = |d: &Device| d.person == to && d.shown.contains_key(&text);
            if let Some(there) = self.devices.iter().position(shown) {
                last.push(format!("{text} told as not sent, but shown at device {there}"));
            }
        }
        let alive = self.alive();
        last.append(&mut self.broken);
        for d in &alive {
            let person = self.devices[*d].person;
            let state = self.client(*d).saved().state;
            for other in (0..self.ids.len()).filter(|p| *p != person) {
                let contact = state.contacts.get(&self.ids[other]);
                let blocked = contact.as_ref().is_some_and(|c| c.blocked);
                if blocked != self.blocks.contains(&(person, other)) {
                    last.push(format!("device {d} of {person}: {other} blocked: {blocked}"));
                }
                // The key of who blocked them is not here; nor is an old one, or none, of whom they wrote to just now.
                let theirs = alive.iter().copied().find(|o| self.devices[*o].person == other).unwrap();
                let now = self.client(theirs).saved().state.profile_key;
                let Some(contact) = contact else { continue };
                let mut held = contact.keys_aside.iter().map(|k| k.key).chain(contact.profile_key);
                if self.blocks.contains(&(other, person)) && held.any(|key| Some(key) == now) {
                    last.push(format!("device {d} of {person} has the key of {other}, who blocked them"));
                }
                let apart = self.blocks.contains(&(other, person)) || self.blocks.contains(&(person, other));
                if contact.accepted && !apart && contact.profile_key != now {
                    let held = contact.profile_key.is_some();
                    last.push(format!("device {d} of {person}: not the key of {other} (one held: {held})"));
                }
            }
        }
        let mut wrong = last;
        wrong.extend(self.groups_agree(&alive));
        for d in &alive {
            let saved = self.client(*d).saved();
            let parked = self.client(*d).deferred();
            let held = saved.state.group_held.len();
            let mut view = self.client(*d).outbox_view();
            // For whom this account has blocked itself it waits; for who blocked this account, a day (a key, a receipt).
            let me = self.devices[*d].person;
            let blockers: Vec<&String> =
                self.blocks.iter().filter(|(_, whom)| *whom == me).map(|(by, _)| &self.ids[*by]).collect();
            view.retain(|entry| entry.reason != oy_client::OutboxReason::Blocked && !blockers.contains(&&entry.user));
            // A copy for a device registered and never let in waits.
            view.retain(|entry| !self.half_come.contains(&me) || entry.user != self.ids[me]);
            let waiting = view.len();
            if (waiting, parked, held) != (0, 0, 0) {
                wrong.push(format!("device {d}: {waiting} wait, {parked} parked, {held} held: {view:?}"));
            }
            let own = &self.devices[*d];
            for (text, times) in own.shown.iter().filter(|(_, times)| **times > 1) {
                wrong.push(format!("device {d}: {text} shown {times} times"));
            }
            for yo in self.yos.iter().filter(|y| y.from != *d && own.born < y.step) {
                let theirs = yo.to.contains(&own.person) && !yo.deaf.contains(d) || yo.own.contains(d);
                if theirs && !own.shown.contains_key(&yo.text) {
                    wrong.push(format!(
                        "device {d} of {}: {} of step {} by device {} of {} missing",
                        own.person, yo.text, yo.step, yo.from, self.devices[yo.from].person
                    ));
                }
            }
            // Signed names its sender: never to a friend or a fellow member.
            for (step, path) in &own.net.lock().unwrap().signed {
                let to = self.ids.iter().position(|id| path_to(id) == *path);
                wrong.push(format!("device {d} of {}: signed to {to:?} at step {step}", own.person));
            }
        }
        if wrong.is_empty() {
            return Ok(());
        }
        for d in &alive {
            let reasons = self.client(*d).drop_reasons().to_vec();
            wrong.push(format!("device {d} of {} says: {reasons:?}", self.devices[*d].person));
        }
        Err(wrong.join("\n"))
    }

    fn run(&mut self, steps: usize) -> Checked {
        let burst = (self.random.below(4) == 0).then(|| self.random.below(steps));
        for step in 0..steps {
            self.step = step + 1;
            self.note_sealed();
            if burst == Some(step) {
                self.burst()?;
            }
            self.act()?;
            self.note_authors();
        }
        self.end()
    }
}

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;

/// The client's clock, as far ahead as all of them are.
fn clock(ahead: &Arc<AtomicU64>, client: &mut Client) {
    let ahead = ahead.clone();
    client.set_clock(Arc::new(move || oy_client::wall_ms() + ahead.load(Ordering::Relaxed)));
}

fn path_to(user: &str) -> String {
    let user: Vec<u8> = user.as_bytes().chunks(2).map(hex_byte).collect();
    api::deliver_path(&user.try_into().unwrap())
}

/// `hub`, the node of a mesh: it takes messages to several accounts.
fn in_mesh() -> one_node::OneNode {
    let mut app = AppConfig::for_tests("demo");
    (app.group_size, app.add_devices, app.vault, app.vault_enforce) = (GROUP_SIZE, true, true, true);
    one_node::serve(app)
}

/// `seeds` seeds, some at a time; how many Yos they sent.
fn seeds(from: u64, count: u64, steps: usize, threads: usize) -> usize {
    let next = std::sync::atomic::AtomicU64::new(from);
    let (sent, wrong) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let node = in_mesh();
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= from + count {
                        return;
                    }
                    let mut world = World::new(&node.url, &node.zk, seed);
                    if let Err(why) = world.run(steps) {
                        let (mut log, mut why) = (world.log.join("\n"), why);
                        for (p, id) in world.ids.iter().enumerate() {
                            (log, why) = (log.replace(id, &format!("P{p}")), why.replace(id, &format!("P{p}")));
                        }
                        wrong
                            .lock()
                            .unwrap()
                            .push(format!("=== seed {}\n{log}\n--- seed {}\n{why}", world.seed, world.seed));
                    }
                    sent.fetch_add(world.yos.len(), Ordering::Relaxed);
                }
            });
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "{} of {count} seeds wrong\n{}", wrong.len(), wrong.join("\n"));
    sent.into_inner()
}

fn setting(name: &str, or: u64) -> u64 {
    std::env::var(name).ok().map_or(or, |v| v.parse().unwrap())
}

#[test]
fn a_few_random_orders_lose_nothing() {
    match std::env::var("SEED") {
        Ok(seed) => _ = seeds(seed.parse().unwrap(), 1, setting("STEPS", 60) as usize, 1),
        Err(_) => {
            seeds(1, 12, 60, 6);
            assert!(ONCE.iter().all(|n| n.load(Ordering::Relaxed) > 0), "none went to several at once: {ONCE:?}");
        }
    }
}

/// `SEEDS` seeds from `SEED_FROM` on, `STEPS` steps each.
#[test]
#[ignore = "minutes: run by hand, with SEEDS"]
fn many_random_orders_lose_nothing() {
    let (from, count) = (setting("SEED_FROM", 1000), setting("SEEDS", 300));
    let sent = seeds(from, count, setting("STEPS", 60) as usize, 8);
    println!("{count} seeds from {from}, {sent} Yos; requests to several accounts at once, as apps and however few: {ONCE:?}");
}
