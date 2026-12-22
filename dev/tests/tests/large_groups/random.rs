//! Random orders of events against a real hub, by seed: people with a vault, two devices each and one that comes and
//! goes, sharing three groups. They send, read, change groups, restart; the hub fails here and there. Then it answers
//! again and everyone reads: each Yo is shown once at each device that should have it, nothing waits any more, and
//! nothing went signed to a fellow member that could go sealed. A seed that fails: `SEED=n`, and its steps are told.

use super::*;
use oyip::net::{api, request, vault as wire};
use std::collections::{BTreeMap, BTreeSet};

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
    Vault,
    Inbox,
    Ack,
    Storage,
}

#[derive(Clone, Copy, Debug)]
struct Fault {
    route: Route,
    /// 0: the hub does it, its answer is lost.
    status: u16,
    body: &'static str,
    left: usize,
}

#[derive(Default)]
struct Net {
    faults: Vec<Fault>,
    /// A fault met since the start of the process: what it holds in memory may keep things waiting.
    hurt: bool,
    /// The vault was not to be had once.
    no_vault: bool,
    /// Endorsements refused, by the path of who it went to.
    refused: BTreeMap<String, usize>,
    /// The paths of those this device shares a group with, joined and known to it.
    fellows: BTreeSet<String>,
    /// Deliveries to them that went signed, without their key: when, by path. (With their key: for want of a
    /// certificate only.)
    signed: Vec<(usize, String)>,
    step: usize,
}

struct Line(Arc<dyn Transport>, Arc<Mutex<Net>>);

impl Line {
    fn route(method: &str, path: &str, endorsed: bool) -> Vec<Route> {
        let deliver = path.starts_with(&format!("{}/", api::INBOX)) && path != api::INBOX_ACK;
        match path {
            _ if deliver && endorsed => vec![Route::Endorsed, Route::Deliver],
            _ if deliver => vec![Route::Deliver],
            api::INBOX_ACK => vec![Route::Ack],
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
        let has = |wanted: &str| headers.iter().any(|(name, _)| name == wanted);
        let endorsed = has(api::HEADER_GROUP_SEND);
        let routes = Line::route(method, path, endorsed);
        let fault = {
            let mut net = self.1.lock().unwrap();
            let fault = net.faults.iter_mut().find(|f| f.left > 0 && routes.contains(&f.route)).map(|f| {
                f.left -= 1;
                *f
            });
            net.hurt |= fault.is_some();
            net.no_vault |= fault.is_some_and(|f| f.route == Route::Vault);
            if fault.is_some_and(|f| f.route == Route::Endorsed) {
                *net.refused.entry(path.to_owned()).or_default() += 1;
            }
            let signed = has(request::HEADER_SIGNATURE) && !has(api::HEADER_ACCESS);
            if routes.contains(&Route::Deliver) && signed && net.fellows.contains(path) {
                let step = net.step;
                net.signed.push((step, path.to_owned()));
            }
            fault
        };
        match fault {
            Some(f) if f.status == 0 => {
                let _ = self.0.request(method, path, headers, body);
                Err("the answer is lost".into())
            }
            Some(f) => Ok(Response { status: f.status, body: f.body.as_bytes().to_vec() }),
            None => self.0.request(method, path, headers, body),
        }
    }
}

struct Device {
    person: usize,
    client: Mutex<Client>,
    net: Arc<Mutex<Net>>,
    line: Arc<dyn Transport>,
    /// The step it came in.
    born: usize,
    gone: bool,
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
    /// Those of them the signed roster, as the sender had it, did not list yet: with the vault not to be had just then
    /// their copy is lost (known, from before groups past 20). `STRICT=1`: counted all the same.
    unlisted: BTreeSet<usize>,
}

struct World<'a> {
    url: &'a str,
    zk: &'a [u8],
    seed: u64,
    random: Random,
    names: Vec<String>,
    ids: Vec<String>,
    devices: Vec<Device>,
    /// The groups and who is in them.
    groups: Vec<(String, BTreeSet<usize>)>,
    yos: Vec<Yo>,
    log: Vec<String>,
    step: usize,
}

type Checked = Result<(), String>;

impl World<'_> {
    fn new<'a>(url: &'a str, zk: &'a [u8], seed: u64) -> World<'a> {
        let mut random = Random(seed);
        let people = 3 + random.below(2);
        let names: Vec<String> = (0..people).map(|p| format!("RND{seed}P{p}")).collect();
        let mut world = World {
            url,
            zk,
            seed,
            random,
            names,
            ids: Vec::new(),
            devices: Vec::new(),
            groups: Vec::new(),
            yos: Vec::new(),
            log: Vec::new(),
            step: 0,
        };
        for person in 0..people {
            let (net, line) = world.line();
            let client = client_on(line.clone(), zk, &world.names[person]);
            world.ids.push(client.user_id().to_owned());
            world.add(person, client, net, line);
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
        for device in &world.devices {
            *device.net.lock().unwrap() = Net::default();
        }
        world.log.clear();
        world
    }

    fn line(&self) -> (Arc<Mutex<Net>>, Arc<dyn Transport>) {
        let net = Arc::new(Mutex::new(Net::default()));
        (net.clone(), Arc::new(Line(line(self.url), net)))
    }

    fn add(&mut self, person: usize, client: Client, net: Arc<Mutex<Net>>, line: Arc<dyn Transport>) -> usize {
        let (client, born) = (Mutex::new(client), self.step);
        self.devices.push(Device { person, client, net, line, born, gone: false, shown: BTreeMap::new() });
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
        let mut saved = self.client(d).saved();
        change(&mut saved.state);
        let line = self.devices[d].line.clone();
        *self.client(d) = ready(Client::restore(line, &saved).unwrap(), self.zk);
        self.devices[d].net.lock().unwrap().hurt = false;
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
        let own: BTreeSet<usize> =
            (0..self.devices.len()).filter(|o| direct && known.contains(&self.client(*o).device_key())).collect();
        let listed = |key| state.roster_devices.iter().any(|(k, _)| *k == key);
        let unlisted = own.iter().copied().filter(|o| !listed(self.client(*o).device_key())).collect();
        let sent = shared::send(&Shared(&self.devices[d].client), &target, Demo::Text(text.clone()));
        let told = match &sent {
            Ok(_) => "ok".to_owned(),
            Err(error) => error.to_string(),
        };
        self.say(format!("device {d} of {from}: {text} to {target:?}: {told}"));
        if let Ok(events) = sent {
            self.client(d).acknowledge_only(|_| true);
            self.take(d, events);
            let to = to.into_iter().filter(|p| *p != from && may).collect();
            self.yos.push(Yo { text, from: d, step: self.step, to, direct, own, unlisted });
            // The CLI ends now: nothing may be left for a later start when nothing went wrong.
            // (Its copy to a new device of this account waits for that one's keys.)
            let mut left = self.client(d).outbox_view();
            left.retain(|entry| entry.user != self.ids[from]);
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
                unlisted: BTreeSet::new(),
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
            let number = self.client(third).device_number();
            let removed = self.client(first).remove_device(number);
            self.say(format!("device {third} of {person} removed: {removed:?}"));
            if removed.is_err() {
                return Ok(());
            }
            self.devices[third].gone = true;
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
                Ok(())
            }
        }
    }

    fn note_fellows(&mut self) {
        for device in &mut self.devices {
            // Of the groups the device knows as joined, those it is in at the hub too: only they vouch for it.
            let groups = device.client.get_mut().unwrap().groups();
            let known = |id: &String| groups.iter().find(|g| g.id == *id && g.accepted && !g.left);
            let shared =
                self.groups.iter().filter(|(id, people)| people.contains(&device.person) && known(id).is_some());
            let fellows = shared.flat_map(|(_, people)| people).filter(|p| **p != device.person);
            let mut net = device.net.lock().unwrap();
            net.fellows = fellows.map(|p| path_to(&self.ids[*p])).collect();
            net.step = self.step;
        }
    }

    fn act(&mut self) -> Checked {
        let alive = self.alive();
        let d = *self.random.one(&alive);
        let person = self.devices[d].person;
        let g = self.random.below(self.groups.len());
        let id = self.groups[g].0.clone();
        match self.random.below(100) {
            0..25 => {
                let more = 1 + self.random.below(self.ids.len() - 1);
                self.send(d, None, (person + more) % self.ids.len())?;
            }
            25..45 => self.send(d, Some(g), person)?,
            45..62 => {
                let read = self.read(d, 0);
                self.say(format!("device {d} reads: {read:?}"));
                if self.random.below(2) == 0 {
                    let after = self.client(d).after_sync();
                    self.say(format!("device {d} after it: {after:?}"));
                }
            }
            62..67 => {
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
            75..80 => {
                let name = format!("N{}", self.random.below(1000));
                let named = self.client(d).rename_group(&id, &name);
                let named = self.took(d, named);
                self.say(format!("device {d} renames group {g}: {named:?}"));
            }
            80..82 if self.groups[g].1.contains(&person) && self.groups[g].1.len() > 2 && person > 0 => {
                // Nobody vouches for this account in it any more: its word to the others may go signed.
                self.devices[d].net.lock().unwrap().fellows.clear();
                let left = self.client(d).leave_group(&id);
                let left = self.took(d, left);
                self.say(format!("device {d} leaves group {g}: {left:?}"));
                self.out(g, person, 0);
            }
            82..84 if person == 0 && self.groups[g].1.len() > 2 => {
                let last = *self.groups[g].1.last().unwrap();
                let who = [self.ids[last].clone()];
                self.devices[d].net.lock().unwrap().fellows.clear();
                let removed = self.client(d).remove_from_group(&id, &who);
                let removed = self.took(d, removed);
                self.say(format!("device {d} removes {last} from group {g}: {removed:?}"));
                self.out(g, last, 0);
            }
            84..88 => {
                let first = alive.iter().copied().find(|o| self.devices[*o].person == person).unwrap();
                self.swap(first)?;
            }
            88..90 => {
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
                    Route::Vault,
                    Route::Inbox,
                    Route::Ack,
                    Route::Storage,
                ];
                let route = *self.random.one(&routes);
                let kinds: &[(u16, &'static str)] = match route {
                    Route::Endorsed => &[(403, "")],
                    Route::Deliver => &[(503, ""), (429, "ip 20"), (429, "pair 20"), (507, ""), (0, "")],
                    Route::Lookup | Route::Groups(_) => &[(503, ""), (429, "device 20"), (429, ""), (0, "")],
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
        Ok(())
    }

    /// More group Yos than are held, to groups changed since the others read.
    fn burst(&mut self) -> Checked {
        for g in 0..self.groups.len() {
            let Some(d) = self.alive().into_iter().find(|d| self.groups[g].1.contains(&self.devices[*d].person)) else {
                continue;
            };
            let id = self.groups[g].0.clone();
            let named = self.client(d).rename_group(&id, "BURST");
            let named = self.took(d, named);
            self.say(format!("device {d} renames group {g} for many: {named:?}"));
            for _ in 0..26 {
                self.send(d, Some(g), self.devices[d].person)?;
            }
        }
        Ok(())
    }

    /// The hub answers again, everyone reads a few rounds: everything is where it should be.
    fn end(&mut self) -> Checked {
        let alive = self.alive();
        let mut last = Vec::new();
        for round in 0..8 {
            last.clear();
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
            }
        }
        let mut wrong = last;
        let strict = std::env::var("STRICT").is_ok();
        for d in &alive {
            let saved = self.client(*d).saved();
            let (waiting, parked) = (self.client(*d).waiting(), self.client(*d).deferred());
            let held = saved.state.group_held.len();
            if (waiting, parked, held) != (0, 0, 0) {
                let view = self.client(*d).outbox_view();
                wrong.push(format!("device {d}: {waiting} wait, {parked} parked, {held} held: {view:?}"));
            }
            let own = &self.devices[*d];
            for (text, times) in own.shown.iter().filter(|(_, times)| **times > 1) {
                wrong.push(format!("device {d}: {text} shown {times} times"));
            }
            for yo in self.yos.iter().filter(|y| y.from != *d && own.born < y.step) {
                let lost = !strict && yo.unlisted.contains(d) && self.devices[yo.from].net.lock().unwrap().no_vault;
                let theirs = yo.to.contains(&own.person) || (yo.own.contains(d) && !lost);
                if theirs && !own.shown.contains_key(&yo.text) {
                    wrong.push(format!(
                        "device {d} of {}: {} of step {} by device {} of {} missing",
                        own.person, yo.text, yo.step, yo.from, self.devices[yo.from].person
                    ));
                }
            }
            // Signed names its sender: never to a fellow member, but after the hub refused two endorsements for them.
            let net = own.net.lock().unwrap();
            for (step, path) in &net.signed {
                let to = self.ids.iter().position(|id| path_to(id) == *path);
                let Some(to) = to.filter(|p| *p != own.person) else { continue };
                let fellow = self.groups.iter().any(|(_, m)| m.contains(&to) && m.contains(&own.person));
                if fellow && net.refused.get(path).copied().unwrap_or(0) < 2 {
                    wrong.push(format!("device {d} of {}: signed to {to} at step {step}", own.person));
                }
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
            self.note_fellows();
            if burst == Some(step) {
                self.burst()?;
            }
            self.act()?;
        }
        self.step += 1;
        self.end()
    }
}

fn path_to(user: &str) -> String {
    let user: Vec<u8> = user.as_bytes().chunks(2).map(hex_byte).collect();
    api::deliver_path(&user.try_into().unwrap())
}

/// `seeds` seeds, some at a time; how many Yos they sent.
fn seeds(from: u64, count: u64, steps: usize, threads: usize) -> usize {
    let next = std::sync::atomic::AtomicU64::new(from);
    let (sent, wrong) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let (url, zk) = hub(GROUP_SIZE);
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= from + count {
                        return;
                    }
                    let mut world = World::new(&url, &zk, seed);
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
        Err(_) => _ = seeds(1, 12, 60, 6),
    }
}

/// `SEEDS` seeds from `SEED_FROM` on, `STEPS` steps each.
#[test]
#[ignore = "minutes: run by hand, with SEEDS"]
fn many_random_orders_lose_nothing() {
    let (from, count) = (setting("SEED_FROM", 1000), setting("SEEDS", 300));
    let sent = seeds(from, count, setting("STEPS", 60) as usize, 8);
    println!("{count} seeds from {from}, {sent} Yos");
}
