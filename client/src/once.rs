//! What a caller must not have carried out twice, under an id of its own: the id is in the state, in the very save that
//! has the message queued or the group made. A caller that got no answer (the process that had it was killed) asks
//! what became of it (`command`) before it runs it again.

use super::*;
use serde::{Deserialize, Serialize};

/// How long an id is known: a caller asks again within a minute.
const KEPT_MS: u64 = 3_600_000;
/// The most ids known; beyond, the oldest go.
const MOST: usize = 1_000;

/// What an id's command did, as saved.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Done {
    at: u64,
    /// Its messages the hub has not taken (`Outgoing::seq`): they wait, or were dropped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    seqs: Vec<u64>,
    /// The hub took one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    taken: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<String>,
}

#[cfg(test)]
impl Done {
    pub(crate) fn for_tests(at: u64) -> Done {
        Done { at, seqs: vec![at], taken: at.is_multiple_of(2), group: None }
    }
}

/// What became of a command that was saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Became {
    /// Its message, or one of a group's, is in the outbox.
    Waits,
    /// The hub has it (a group's: none waits, and the hub has one).
    Taken,
    /// It left the outbox and the hub never took it: refused for good, or not to be sent any more.
    Dropped,
    /// The group it made.
    Group(String),
}

impl<C: AppContent> Client<C> {
    /// Runs `step` for the command `id`: what it queues or makes is saved with the id. For one step of the client, as
    /// long as the caller holds it.
    pub fn for_command<T>(&mut self, id: Option<&str>, step: impl FnOnce(&mut Self) -> T) -> T {
        self.command = id.map(str::to_owned);
        let result = step(self);
        self.command = None;
        result
    }

    /// What became of the command `id`. None: nothing of it was saved, it may run (again).
    pub fn command(&self, id: &str) -> Option<Became> {
        let done = self.state.commands.get(id)?;
        if let Some(group) = &done.group {
            // Asked for, not known to be made (`Group::asked`): run again it is the same one.
            let made = self.state.groups.get(group).is_some_and(|g| g.revision > 0);
            return made.then(|| Became::Group(group.clone()));
        }
        let waits = || self.state.outbox.iter().filter(|item| done.seqs.contains(&item.seq));
        Some(match waits().next().is_some() {
            // For a friend's key alone: as if taken (`waits_untold`).
            true if waits().all(|item| self.waits_untold(item)) => Became::Taken,
            true => Became::Waits,
            false if done.taken => Became::Taken,
            false => Became::Dropped,
        })
    }

    /// The message just queued is the command's under way.
    pub(crate) fn command_queued(&mut self) {
        let seq = self.state.next_seq;
        self.command_did(|done| done.seqs.push(seq));
    }

    pub(crate) fn command_made(&mut self, group: &str) {
        self.command_did(|done| done.group = Some(group.to_owned()));
    }

    fn command_did(&mut self, did: impl FnOnce(&mut Done)) {
        let Some(id) = self.command.clone() else { return };
        let now = (self.clock)();
        let commands = &mut self.state.commands;
        commands.retain(|_, done| now.saturating_sub(done.at) <= KEPT_MS);
        while commands.len() >= MOST && !commands.contains_key(&id) {
            let oldest = commands.iter().min_by_key(|(_, done)| done.at).map(|(id, _)| id.clone());
            commands.remove(&oldest.expect("not empty"));
        }
        did(commands.entry(id).or_insert_with(|| Done { at: now, ..Done::default() }));
    }

    /// The hub took these messages.
    pub(crate) fn commands_taken(&mut self, taken: &BTreeSet<u64>) {
        if taken.is_empty() {
            return;
        }
        for done in self.state.commands.values_mut() {
            let before = done.seqs.len();
            done.seqs.retain(|seq| !taken.contains(seq));
            done.taken |= done.seqs.len() < before;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::Demo;
    use oyip::seal::control::Control;

    struct Offline;
    impl Transport for Offline {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            Err("offline".into())
        }
    }

    fn client() -> Client<Demo> {
        Client::registering(Arc::new(Offline), "ONCE", None, None, None, Push::none(), None).unwrap()
    }

    fn users(n: u8) -> Vec<String> {
        (1..=n).map(|i| hex(&[i; 16])).collect()
    }

    /// The hub's answer to each message waiting.
    fn answered(c: &mut Client<Demo>, statuses: &[u16]) {
        let items = (c.state.outbox.iter().zip(statuses))
            .map(|(item, _)| Delivery {
                word: false,
                access: None,
                endorsed: false,
                sealed: false,
                seq: item.seq,
                user: item.user.clone(),
                path: String::new(),
                headers: vec![],
                envelope: vec![],
                once: Vec::new(),
            })
            .collect();
        let answers = statuses.iter().map(|&status| Some(Ok(Response { status, body: vec![] }))).collect();
        c.delivered(
            &Deliveries {
                transport: Arc::new(Offline),
                to: None,
                items,
                certificate: None,
                awaited: false,
                again: 0,
                last_seq: 0,
                _going: Default::default(),
            },
            answers,
        )
        .unwrap();
    }

    #[test]
    fn a_command_is_known_by_what_became_of_its_own_message() {
        let mut c = client();
        let to = users(2);
        assert_eq!(c.command("a"), None);
        for (id, user) in [("a", &to[0]), ("b", &to[1])] {
            // The key that goes ahead is none of the command's.
            c.for_command(Some(id), |c| {
                c.queue(std::slice::from_ref(user), None, Demo::from_control(Control::ProfileKey([1; 32])))?;
                c.queue(std::slice::from_ref(user), None, Demo::Ping)
            })
            .unwrap();
        }
        // One without an id leaves none.
        c.for_command(None, |c| c.queue(&to[..1], None, Demo::Ping)).unwrap();
        assert_eq!(c.state.commands.len(), 2);
        assert_eq!((c.command("a"), c.command("b")), (Some(Became::Waits), Some(Became::Waits)));
        // The keys are taken, the first message is refused for good, the second not answered for now.
        answered(&mut c, &[202, 413, 202, 503]);
        assert_eq!((c.command("a"), c.command("b")), (Some(Became::Dropped), Some(Became::Waits)));
        answered(&mut c, &[202, 202]);
        assert_eq!((c.command("a"), c.command("b")), (Some(Became::Dropped), Some(Became::Taken)));
    }

    #[test]
    fn a_groups_message_waits_while_one_does_and_is_taken_if_one_was() {
        let mut c = client();
        let tag = oyip::seal::control::GroupTag { key: [1; 32], revision: 1 };
        c.for_command(Some("g"), |c| c.queue(&users(3), Some(tag), Demo::Ping)).unwrap();
        answered(&mut c, &[202, 400, 429]);
        assert_eq!(c.command("g"), Some(Became::Waits));
        c.state.outbox.clear();
        assert_eq!(c.command("g"), Some(Became::Taken));
        c.for_command(Some("made"), |c| c.command_made("ab"));
        assert_eq!(c.command("made"), None, "asked for only");
        c.state.groups.insert("ab".into(), crate::state::Group { revision: 1, ..Default::default() });
        assert_eq!(c.command("made"), Some(Became::Group("ab".into())));
    }

    #[test]
    fn what_was_taken_back_was_never_done() {
        let mut c = client();
        let failed = c.for_command(Some("a"), |c| {
            c.atomic(|c| {
                c.queue(&users(1), None, Demo::Ping)?;
                Err::<(), _>(Error::Save("full".into()))
            })
        });
        assert!(failed.is_err() && c.command("a").is_none() && c.state.outbox.is_empty());
    }

    #[test]
    fn ids_are_bounded_in_number_and_time() {
        let mut c = client();
        c.state.groups.insert("g".into(), crate::state::Group { revision: 1, ..Default::default() });
        for i in 0..MOST as u64 + 5 {
            c.set_clock(Arc::new(move || i));
            c.for_command(Some(&format!("{i:032}")), |c| c.command_made("g"));
        }
        assert_eq!(c.state.commands.len(), MOST);
        assert!(c.command(&format!("{:032}", 4)).is_none() && c.command(&format!("{:032}", 5)).is_some());
        c.set_clock(Arc::new(|| KEPT_MS + 2 * MOST as u64));
        c.for_command(Some("new"), |c| c.command_made("g"));
        assert_eq!(c.state.commands.len(), 1);
    }
}
