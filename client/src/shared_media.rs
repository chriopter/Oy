//! One upload for a photo or video sent to several chats at once (spec 4.3). The first chat's is uploaded "open" and
//! its message goes at once; every further one names the same blob. Once nobody was added for a while, this device names
//! the number of fetches, and the hub deletes the blob with the last of them. Until then nothing deletes it, whoever
//! fetched already. Everything a crash could lose is in the state: who counts is saved with their queued message, and
//! that the number is decided is saved before the hub is told, so no message ever names a blob that may be gone.

use crate::media::{Media, Upload};
use crate::{decode, AppContent, Client, Error, Message, Result};
use oyip::net::api::{self, status};
use oyip::net::limits::MAX_BLOB_FETCHES;
use oyip::seal::control::{BlobId, GroupTag};
use oyip::seal::envelope::Plain;
use serde::{Deserialize, Serialize};

/// Nobody added for this long: the number is named.
const QUIET_MS: u64 = 60_000;
/// How old an upload may be for a further chat: its blob then still has nearly all of its time for them.
const SHARED_MS: u64 = 3_600_000;
/// How long one is remembered: longer than any hub keeps a blob.
const KEPT_MS: u64 = 31 * 24 * 3_600_000;
/// How long the hub's word that it knows open blobs holds, and that it does not.
const KNOWS_MS: u64 = 7 * 24 * 3_600_000;
const KNOWS_NOT_MS: u64 = 3_600_000;

/// The key of an upload that began and nobody heard the end of: no chat finds it to share it. Its message may still name
/// it, after another try or an upload beside it found it there, and then its number has to be named like any other's.
const UNSURE: &str = "";

/// An upload several chats share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMedia {
    /// The app's name for what was picked, one per selection. `UNSURE` until this device knows the hub has it open.
    key: String,
    media: Media,
    made_at: u64,
    /// When a chat was last added, or the hub last failed to take the number.
    used_at: u64,
    /// The chats it was given to (user id, name or `group:ID`), so a second time in the same chat is an upload of its own.
    given: Vec<String>,
    /// Who was sent it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    to: Vec<Recipient>,
    /// The number of fetches, once decided: nobody is added any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fetches: Option<u32>,
    /// The hub has it (or never will).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    told: bool,
}

/// One user in one conversation: in two, they are sent it twice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Recipient {
    user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    /// Their devices as it was queued.
    devices: u32,
}

/// How media goes to one more chat (`Client::share_media`).
pub enum Share {
    /// Uploaded already: name this in the message.
    Uploaded(Media),
    /// Upload it, then, if that stored it, `Client::shared`.
    Open(Upload),
    /// Not to be shared: upload it for this chat alone (`Client::upload`).
    Alone,
}

impl<C: AppContent> Client<C> {
    /// How the media the app names `key` goes to `chat`: `media` is what it sealed for this one. Two calls with the same
    /// key wait for each other (the caller's part), or both upload.
    pub fn share_media(&mut self, key: &str, chat: &str, media: &Media) -> Result<Share> {
        if !self.hub_shares()? {
            return Ok(Share::Alone);
        }
        let now = self.wall();
        let open = (self.state.shared_media.iter_mut())
            .find(|s| key != UNSURE && s.key == key && s.fetches.is_none() && now.abs_diff(s.made_at) < SHARED_MS);
        let Some(shared) = open else {
            let upload = self.upload_at(media, api::blob_open_path(&media.id))?;
            // Saved before it goes: its answer may be lost, and the app may end during it.
            if !self.state.shared_media.iter().any(|s| s.media.id == media.id) {
                self.add_shared(UNSURE, chat, media, Vec::new());
                self.persist()?;
            }
            return Ok(Share::Open(upload));
        };
        if shared.given.iter().any(|given| given == chat) {
            return Ok(Share::Alone);
        }
        shared.given.push(chat.to_owned());
        shared.used_at = now;
        let media = shared.media.clone();
        self.persist()?;
        Ok(Share::Uploaded(media))
    }

    /// The hub has `media`, uploaded open for `chat`: further chats may share it.
    pub fn shared(&mut self, key: &str, chat: &str, media: &Media) -> Result<()> {
        let known = self.state.shared_media.iter_mut().find(|s| s.media.id == media.id);
        // Its number is decided: the hub deletes it with the last of those, so nobody more is given it.
        if known.as_ref().is_some_and(|s| s.fetches.is_some()) {
            return Ok(());
        }
        // Who was sent it meanwhile, by an upload beside this one, still counts.
        let to = known.map_or_else(Vec::new, |s| std::mem::take(&mut s.to));
        self.add_shared(key, chat, media, to);
        self.persist()
    }

    fn add_shared(&mut self, key: &str, chat: &str, media: &Media, to: Vec<Recipient>) {
        let now = self.wall();
        self.state.shared_media.retain(|s| now.abs_diff(s.made_at) < KEPT_MS && s.media.id != media.id);
        self.state.shared_media.push(SharedMedia {
            key: key.to_owned(),
            media: media.clone(),
            made_at: now,
            used_at: now,
            given: vec![chat.to_owned()],
            to,
            fetches: None,
            told: false,
        });
    }

    /// Whether the hub knows open blobs: one that does has none of this new id (`404`), one from before no such request
    /// (`405`). Asked before the first upload that could be shared, then once in a while.
    fn hub_shares(&mut self) -> Result<bool> {
        let now = self.wall();
        if let Some((at, knows)) = self.state.hub_shares {
            if now.abs_diff(at) < if knows { KNOWS_MS } else { KNOWS_NOT_MS } {
                return Ok(knows);
            }
        }
        let id: BlobId = self.random_for(&[b"open blobs"])[..16].try_into().expect("16 of 32");
        // Of no blob there is: it changes nothing.
        let knows = match self.signed_as(true, "POST", &api::blob_close_path(&id, 0), &[])?.status {
            status::NOT_FOUND => true,
            METHOD_NOT_ALLOWED => false,
            status::GONE => return Err(Error::Replaced),
            other => return Err(Error::Refused(other)),
        };
        self.state.hub_shares = Some((now, knows));
        self.persist()?;
        Ok(knows)
    }

    /// `users` are sent the blob `id` in this conversation: counted, in the save that queues it, and for good, as one that
    /// was not sent can be sent again (`Event::NotSent`). Refused once the number is decided, but for who is in it.
    pub(crate) fn share_with(&mut self, id: &BlobId, users: &[String], group: Option<&GroupTag>) -> Result<()> {
        let now = self.wall();
        let devices: Vec<u32> = users.iter().map(|user| self.devices_of(user).len().max(1) as u32).collect();
        let Some(shared) = self.state.shared_media.iter_mut().find(|s| s.media.id == *id) else { return Ok(()) };
        let group = group.map(|tag| crate::groups::group_id_of(&tag.key));
        if shared.fetches.is_some() {
            let counted = shared.to.iter().any(|to| to.group == group && users.contains(&to.user));
            return if counted { Ok(()) } else { Err(Error::MediaClosed) };
        }
        shared.used_at = now;
        for (user, devices) in users.iter().zip(devices) {
            match shared.to.iter_mut().find(|to| to.user == *user && to.group == group) {
                Some(to) => to.devices = to.devices.max(devices),
                None => shared.to.push(Recipient { user: user.clone(), group: group.clone(), devices }),
            }
        }
        Ok(())
    }

    /// Names the number of fetches of each upload nobody was added to for a while, also after a restart. Never in the
    /// way of a sync: what fails is tried again later, and a blob whose number is never named goes with its time.
    pub(crate) fn close_shared_media(&mut self) {
        // A guest (an extension) leaves it to the app.
        if self.guest_events.is_some() || self.state.shared_media.iter().all(|s| s.told) {
            return;
        }
        let now = self.wall();
        let due: Vec<usize> = (0..self.state.shared_media.len())
            .filter(|&at| {
                let shared = &self.state.shared_media[at];
                // One nobody heard of may still be on its way, or tried again, until a message names it.
                let named = shared.key != UNSURE || !shared.to.is_empty();
                // While one waits here, its receiver may get another device.
                named && !shared.told && now.abs_diff(shared.used_at) >= QUIET_MS && !self.media_waits(&shared.media.id)
            })
            .collect();
        for at in due {
            if let Err(error) = self.close_shared(at) {
                if crate::line::is_closed(&error) {
                    return;
                }
                self.note(format!("a shared upload stays open: {error}"));
                self.state.shared_media[at].used_at = now;
            }
        }
    }

    fn close_shared(&mut self, at: usize) -> Result<()> {
        let shared = self.state.shared_media[at].clone();
        let fetches = match shared.fetches {
            Some(fetches) => fetches,
            None => {
                let of = |to: &Recipient| to.devices.max(self.devices_of(&to.user).len() as u32);
                let fetches = shared.to.iter().map(of).fold(0, u32::saturating_add);
                // Saved first: from here on no message names it (`share_with`), whatever becomes of the request.
                self.state.shared_media[at].fetches = Some(fetches);
                if let Err(error) = self.persist() {
                    self.state.shared_media[at].fetches = None;
                    return Err(error);
                }
                fetches
            }
        };
        // More than a hub counts: it goes with its time.
        if fetches <= MAX_BLOB_FETCHES {
            match self.signed("POST", &api::blob_close_path(&shared.media.id, fetches), &[])?.status {
                // `409`: named before, its answer lost, or never open: an upload beside it was there first. `404`: gone.
                status::NO_CONTENT | status::CONFLICT | status::NOT_FOUND => {}
                // A hub of before again.
                METHOD_NOT_ALLOWED => self.state.hub_shares = Some((self.wall(), false)),
                other => return Err(Error::Refused(other)),
            }
        }
        self.state.shared_media[at].told = true;
        self.persist()
    }

    /// For tests: as if nobody was added for a while.
    #[cfg(any(test, feature = "test-support"))]
    pub fn age_shared_media_for_tests(&mut self) {
        for shared in &mut self.state.shared_media {
            shared.used_at = shared.used_at.saturating_sub(QUIET_MS);
        }
        self.persist().expect("saved");
    }

    /// Whether a message naming the blob `id` waits in the outbox.
    fn media_waits(&self, id: &BlobId) -> bool {
        self.state.outbox.iter().filter(|item| item.device.is_none()).any(|item| {
            let plain = decode::<Plain>(&item.plain).ok();
            let message = plain.and_then(|plain| Message::<C>::decode(plain.content.as_slice()).ok());
            message.is_some_and(|m| m.content.media().is_some_and(|media| media.id == *id))
        })
    }
}

/// What a hub from before open blobs answers (axum's, for a path without this method).
const METHOD_NOT_ALLOWED: u16 = 405;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::Demo;
    use crate::state::Contact;
    use crate::{Push, Response, Transport};
    use std::sync::{Arc, Mutex};

    /// A hub that answers every request with the status set, and what it was asked.
    struct Says(Mutex<u16>, Mutex<Vec<String>>);

    impl Transport for Says {
        fn request(
            &self,
            method: &str,
            path: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<Response, String> {
            self.1.lock().unwrap().push(format!("{method} {path}"));
            match *self.0.lock().unwrap() {
                0 => Err("offline".into()),
                status => Ok(Response { status, body: vec![] }),
            }
        }
    }

    impl Says {
        fn now(&self, status: u16) {
            *self.0.lock().unwrap() = status;
        }
        fn asked(&self) -> Vec<String> {
            std::mem::take(&mut self.1.lock().unwrap())
        }
    }

    fn client(status: u16) -> (Client<Demo>, Arc<Says>) {
        let hub = Arc::new(Says(Mutex::new(status), Mutex::default()));
        let mut client = Client::registering(hub.clone(), "SHARED", None, None, None, Push::none(), None).unwrap();
        for n in 1..=4 {
            client.state.contacts.insert(user(n), Contact::default());
        }
        (client, hub)
    }

    fn media(id: u8) -> Media {
        Media { id: [id; 16], key: [1; 32], sha256: [2; 32], size: 16, width: 1, height: 1 }
    }

    fn user(n: u8) -> String {
        crate::hex(&[n; 16])
    }

    fn send(c: &mut Client<Demo>, to: u8, media: &Media) -> Result<()> {
        c.queue(&[user(to)], None, Demo::Media(media.clone()))
    }

    fn first(c: &mut Client<Demo>) {
        assert!(matches!(c.share_media("pick", "one", &media(1)).unwrap(), Share::Open(_)));
        c.shared("pick", "one", &media(1)).unwrap();
        send(c, 1, &media(1)).unwrap();
    }

    fn closing(n: u32) -> Vec<String> {
        vec![format!("POST {}", api::blob_close_path(&[1; 16], n))]
    }

    #[test]
    fn further_chats_share_it_until_the_number_is_named_once() {
        let (mut c, hub) = client(404);
        first(&mut c);
        assert_eq!(hub.asked().len(), 1, "whether it knows open blobs, once");
        for (n, chat) in [(2, "two"), (3, "three")] {
            let Share::Uploaded(shared) = c.share_media("pick", chat, &media(n)).unwrap() else { panic!("{chat}") };
            assert_eq!(shared, media(1));
            send(&mut c, n, &shared).unwrap();
        }
        assert!(matches!(c.share_media("pick", "two", &media(4)).unwrap(), Share::Alone), "twice in one chat");
        assert!(matches!(c.share_media("other", "two", &media(5)).unwrap(), Share::Open(_)), "another pick");
        // Not while one was just added, nor while one waits here.
        c.close_shared_media();
        c.age_shared_media_for_tests();
        c.close_shared_media();
        assert!(hub.asked().is_empty());
        c.state.outbox.clear();
        // The number is decided and saved, whether the hub hears it or not: nobody joins any more.
        hub.now(0);
        c.close_shared_media();
        assert_eq!(hub.asked(), closing(3));
        assert_eq!(send(&mut c, 4, &media(1)), Err(Error::MediaClosed));
        assert!(c.state.outbox.is_empty(), "nothing queued");
        assert!(matches!(c.share_media("pick", "four", &media(4)).unwrap(), Share::Open(_)), "a new upload");
        // Again after its wait, with the same number; then never again.
        c.close_shared_media();
        assert!(hub.asked().is_empty());
        c.age_shared_media_for_tests();
        hub.now(204);
        c.close_shared_media();
        assert_eq!(hub.asked(), closing(3));
        c.age_shared_media_for_tests();
        c.close_shared_media();
        assert!(hub.asked().is_empty());
    }

    #[test]
    fn an_upload_nobody_heard_the_end_of_is_shared_with_none_and_its_number_is_named() {
        let (mut c, hub) = client(404);
        assert!(matches!(c.share_media("pick", "one", &media(1)).unwrap(), Share::Open(_)));
        hub.asked();
        // Not until a message names it: it may be on its way, or tried again. Nor does another chat get it.
        c.age_shared_media_for_tests();
        c.close_shared_media();
        assert!(hub.asked().is_empty());
        assert!(matches!(c.share_media("pick", "two", &media(2)).unwrap(), Share::Open(_)));
        c.shared("pick", "two", &media(2)).unwrap();
        send(&mut c, 2, &media(2)).unwrap();
        // An upload beside it was there: its message goes, and heard of late, it still counts who has it.
        send(&mut c, 1, &media(1)).unwrap();
        c.shared("pick", "one", &media(1)).unwrap();
        send(&mut c, 3, &media(1)).unwrap();
        c.state.outbox.clear();
        c.age_shared_media_for_tests();
        hub.now(409);
        c.close_shared_media();
        let mut asked = hub.asked();
        asked.sort();
        assert_eq!(asked, [closing(2), vec![format!("POST {}", api::blob_close_path(&[2; 16], 1))]].concat());
        c.age_shared_media_for_tests();
        c.close_shared_media();
        assert!(hub.asked().is_empty(), "never open: nothing more to name");
    }

    /// The answer of an upload comes after its number was named, for a message an upload beside it let go: no further chat
    /// is given it, as the hub deletes it with the last fetch named.
    #[test]
    fn an_answer_after_the_number_was_named_opens_it_to_nobody() {
        let (mut c, hub) = client(404);
        assert!(matches!(c.share_media("pick", "one", &media(1)).unwrap(), Share::Open(_)));
        send(&mut c, 1, &media(1)).unwrap();
        c.state.outbox.clear();
        hub.asked();
        hub.now(204);
        c.age_shared_media_for_tests();
        c.close_shared_media();
        assert_eq!(hub.asked(), closing(1));
        c.shared("pick", "one", &media(1)).unwrap();
        assert!(matches!(c.share_media("pick", "two", &media(2)).unwrap(), Share::Open(_)), "an upload of its own");
        assert!(matches!(send(&mut c, 2, &media(1)), Err(Error::MediaClosed)));
        c.age_shared_media_for_tests();
        c.close_shared_media();
        assert!(hub.asked().is_empty(), "named once");
    }

    #[test]
    fn each_conversation_counts_and_what_was_not_sent_can_go_again() {
        let (mut c, hub) = client(404);
        first(&mut c);
        send(&mut c, 2, &media(1)).unwrap();
        let tag = GroupTag { key: [1; 32], revision: 1 };
        let group = [user(1), user(3)];
        c.queue(&group, Some(tag), Demo::Media(media(1))).unwrap();
        // The second's is not sent, nor one member's of the group.
        let seqs: Vec<u64> =
            (c.state.outbox.iter()).filter(|i| i.user == user(2) || i.user == user(3)).map(|i| i.seq).collect();
        for seq in seqs {
            c.end_waiting(seq, "test");
        }
        c.state.outbox.clear();
        hub.asked();
        c.age_shared_media_for_tests();
        c.close_shared_media();
        assert_eq!(hub.asked(), closing(4), "the first twice, in two conversations");
        // Those two can be sent it again, nobody else.
        c.queue(&group, Some(tag), Demo::Media(media(1))).unwrap();
        send(&mut c, 2, &media(1)).unwrap();
        assert_eq!(c.state.outbox.iter().map(|i| i.user.clone()).collect::<Vec<_>>(), [user(3), user(2)]);
        assert_eq!(send(&mut c, 3, &media(1)), Err(Error::MediaClosed), "a member, but not in a chat of their own");
        assert_eq!(send(&mut c, 4, &media(1)), Err(Error::MediaClosed));
    }

    #[test]
    fn what_a_step_took_back_is_not_counted() {
        let (mut c, _) = client(404);
        first(&mut c);
        let before = c.state.shared_media.clone();
        let failed = c.atomic(|c| {
            send(c, 2, &media(1))?;
            Err::<(), _>(Error::Save("full".into()))
        });
        assert!(failed.is_err());
        assert_eq!(c.state.shared_media[0].to, before[0].to);
    }

    #[test]
    fn a_hub_from_before_gets_an_upload_per_chat() {
        let (mut c, hub) = client(405);
        for chat in ["one", "two"] {
            assert!(matches!(c.share_media("pick", chat, &media(1)).unwrap(), Share::Alone));
        }
        assert_eq!(hub.asked().len(), 1, "asked once");
        assert!(c.state.shared_media.is_empty());
        // Not reached, or busy: no answer to go by.
        let (mut c, hub) = client(0);
        assert!(c.share_media("pick", "one", &media(1)).is_err());
        hub.now(503);
        assert!(matches!(c.share_media("pick", "one", &media(1)), Err(Error::Refused(503))));
        assert_eq!(c.state.hub_shares, None);
    }

    #[test]
    fn a_state_from_before_opens_and_one_with_uploads_keeps_them() {
        let (mut c, _) = client(404);
        first(&mut c);
        let json = serde_json::to_value(&c.state.shared_media).unwrap();
        assert_eq!(serde_json::from_value::<Vec<SharedMedia>>(json).unwrap(), c.state.shared_media);
        let mut state = serde_json::to_value(&c.state).unwrap();
        state.as_object_mut().unwrap().remove("shared_media").unwrap();
        state.as_object_mut().unwrap().remove("hub_shares").unwrap();
        let before: crate::state::State<Demo> = serde_json::from_value(state).unwrap();
        assert!(before.shared_media.is_empty() && before.hub_shares.is_none());
    }
}
