#[cfg(test)]
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
#[cfg(test)]
use chacha20poly1305::ChaCha20Poly1305;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// HKDF-SHA256 without salt (RFC 5869), up to 32 bytes: the derivation spec 2.4 and 4.3 name.
pub fn hkdf(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    hkdf::Hkdf::<sha2::Sha256>::new(None, ikm).expand(info, out).expect("valid HKDF output length");
}

/// The key the storage is sealed under: HKDF(the account key's secret, "yo storage v1").
pub fn key(account_secret: &[u8; 32]) -> [u8; 32] {
    let mut key = [0; 32];
    hkdf(account_secret, b"yo storage v1", &mut key);
    key
}

/// A value and when it was set (ms, the setting device's clock); in JSON `[value, at]`. Never set: `at` 0, left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "(T, u64)", into = "(T, u64)")]
#[serde(bound(serialize = "T: Clone + Serialize", deserialize = "T: Deserialize<'de>"))]
pub struct Field<T> {
    pub value: T,
    pub at: u64,
}

impl<T> From<(T, u64)> for Field<T> {
    fn from((value, at): (T, u64)) -> Self {
        Field { value, at }
    }
}

impl<T> From<Field<T>> for (T, u64) {
    fn from(field: Field<T>) -> Self {
        (field.value, field.at)
    }
}

impl<T> Field<T> {
    pub fn unset(&self) -> bool {
        self.at == 0
    }
}

impl<T: Clone + Serialize> Field<T> {
    pub fn set(&mut self, value: T, at: u64) {
        self.value = value;
        self.at = at;
    }

    /// The later of two; equal times decided by the value, so both sides pick the same.
    pub fn merge(&mut self, other: &Field<T>) {
        let key = |f: &Field<T>| (f.at, serde_json::to_vec(&f.value).unwrap_or_default());
        if key(other) > key(self) {
            *self = other.clone();
        }
    }
}

/// A friend as the user keeps it. Short keys: a few hundred friends fit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Friend {
    /// The name the user gave the friend, if any.
    #[serde(default, rename = "n", skip_serializing_if = "Field::unset")]
    pub name: Field<Option<String>>,
    /// The colour the app shows the friend in (an index into its palette).
    #[serde(default, rename = "c", skip_serializing_if = "Field::unset")]
    pub color: Field<Option<u8>>,
    #[serde(default, rename = "b", skip_serializing_if = "Field::unset")]
    pub blocked: Field<bool>,
    /// Taken off the list (kept, so the removal reaches the other side of a merge).
    #[serde(default, rename = "r", skip_serializing_if = "Field::unset")]
    pub removed: Field<bool>,
    /// The latest blocks of the friend, each from when to when (ms, by the hub's time; to 0: not taken back yet): what
    /// they wrote then is never shown (spec 3.3).
    #[serde(default, rename = "bs", skip_serializing_if = "Field::unset")]
    pub blocks: Field<Vec<(u64, u64)>>,
    /// The account key the person checked for the friend, and how (spec 2.3).
    #[serde(default, rename = "v", skip_serializing_if = "Field::unset")]
    pub binding: Field<Option<Binding>>,
    /// What a later version keeps here, carried along unread.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// A checked binding: this account key is the friend's. Its fields in the order of their JSON names, as a client of
/// before them writes and compares it (`merge_extra`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    /// How: `BOUND_*`.
    #[serde(rename = "h")]
    pub how: u8,
    /// The account key (base64url).
    #[serde(rename = "k")]
    pub key: String,
}

/// Not checked, or not any more: the key is only the one the person goes on with.
pub const BOUND_NOT: u8 = 0;
/// It matches the friend's code.
pub const BOUND_CODE: u8 = 1;
/// Verified with the person: the safety number compared or scanned.
pub const BOUND_PERSON: u8 = 2;

impl Friend {
    /// Field by field, the later winning (`Field::merge`).
    pub fn merge(&mut self, other: &Friend) {
        self.name.merge(&other.name);
        self.color.merge(&other.color);
        self.blocked.merge(&other.blocked);
        self.removed.merge(&other.removed);
        self.blocks.merge(&other.blocks);
        self.binding.merge(&other.binding);
        merge_extra(&mut self.extra, &other.extra);
    }
}

/// Fields of a later version, merged without knowing them (spec 4.3): a `[value, at]` field by its time, then its
/// value; an object field by field; anything else by the larger value.
fn merge_extra(mine: &mut BTreeMap<String, serde_json::Value>, theirs: &BTreeMap<String, serde_json::Value>) {
    for (key, value) in theirs {
        mine.entry(key.clone()).and_modify(|entry| merge_value(entry, value)).or_insert_with(|| value.clone());
    }
}

fn merge_value(mine: &mut serde_json::Value, theirs: &serde_json::Value) {
    use serde_json::Value;
    // A field: (true, its time, its value); anything else: (false, 0, itself). So a field wins over what is none.
    let key = |v: &Value| {
        let bytes = |v: &Value| serde_json::to_vec(v).unwrap_or_default();
        match v {
            Value::Array(pair) if pair.len() == 2 && pair[1].is_u64() => {
                (true, pair[1].as_u64().unwrap_or(0), bytes(&pair[0]))
            }
            other => (false, 0, bytes(other)),
        }
    };
    if let (Value::Object(ours), Value::Object(other)) = (&mut *mine, theirs) {
        for (key, value) in other {
            ours.entry(key.clone()).and_modify(|entry| merge_value(entry, value)).or_insert_with(|| value.clone());
        }
    } else if key(theirs) > key(mine) {
        *mine = theirs.clone();
    }
}

/// A group this account is in, as Signal's GroupV2Record: its master key, so a new phone fetches it at once. Kept
/// after leaving (`removed`), so the leaving survives a merge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEntry {
    /// The master key (base64url): the same for the group's every version, never changed.
    #[serde(default, rename = "k", skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// Joined (Signal's whitelisted): else a request (spec 3.4).
    #[serde(default, rename = "a", skip_serializing_if = "Field::unset")]
    pub accepted: Field<bool>,
    /// This account is in it no more.
    #[serde(default, rename = "r", skip_serializing_if = "Field::unset")]
    pub removed: Field<bool>,
    /// What a later version keeps here, carried along unread.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl GroupEntry {
    fn merge(&mut self, other: &GroupEntry) {
        if self.key.is_empty() {
            self.key.clone_from(&other.key);
        }
        self.accepted.merge(&other.accepted);
        self.removed.merge(&other.removed);
        merge_extra(&mut self.extra, &other.extra);
    }
}

/// The longest name kept for a friend, in bytes.
pub const MAX_FRIEND_NAME: usize = 64;

/// A profile key's short name in `Storage::profile_key_delivered`: the first 6 bytes of its SHA-256, base64url.
pub fn key_tag(key: &[u8; 32]) -> String {
    crate::b64(&crate::sha256(key)[..6])
}

/// What is sealed: JSON, so a later version adds fields that an older one keeps (`extra`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Storage {
    /// The hub's version this was written as: an older one handed out later is noticed and ignored.
    #[serde(default)]
    pub version: u64,
    /// By user id (hex).
    #[serde(default)]
    pub friends: BTreeMap<String, Friend>,
    /// The app's icon: none (the default) or its name ("Negative", "Original").
    #[serde(default)]
    pub icon: Field<Option<String>>,
    /// Left-handed mode: none until a device chooses it.
    #[serde(default)]
    pub left_handed: Field<Option<bool>>,
    /// "Requests from Strangers" (spec 3.3): one choice for the account, none until a device sets it.
    #[serde(default, rename = "ro", skip_serializing_if = "Field::unset")]
    pub requests_open: Field<Option<bool>>,
    /// This account's profile key (base64url), so a restored phone keeps its contacts' deliveries good (spec 3.3).
    #[serde(default, rename = "pk", skip_serializing_if = "Field::unset")]
    pub profile_key: Field<Option<String>>,
    /// Its generation (spec 3.3), set with it.
    #[serde(default, rename = "pg", skip_serializing_if = "Field::unset")]
    pub profile_key_gen: Field<u32>,
    /// The profile key that reached every contact (spec 3.3): its generation and `key_tag`. Not the current key's, a
    /// rotation is under way, and a device of the account delivers it if the one that made it does not (it may be
    /// gone). Bound to the key, not only its generation: two devices rotating at once make two keys of one generation,
    /// and the one delivered must not stand for the one kept.
    #[serde(default, rename = "pd", skip_serializing_if = "Field::unset")]
    pub profile_key_delivered: Field<(u32, String)>,
    /// Contacts' profile keys (base64url) by user id (hex), none once forgotten. The first to go when it would not fit.
    #[serde(default, rename = "k", skip_serializing_if = "BTreeMap::is_empty")]
    pub keys: BTreeMap<String, Field<Option<String>>>,
    /// The groups this account is or was in, by group id (hex), as Signal's storage keeps them.
    #[serde(default, rename = "g", skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, GroupEntry>,
    /// The app's own fields (Yo's `s`, its service connections) and what a later version keeps: carried along unread,
    /// merged as every field is (`merge_extra`).
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Storage {
    /// Both versions in one: the union of friends, each field the later of the two.
    pub fn merge(&mut self, other: &Storage) {
        for (user, friend) in &other.friends {
            self.friends.entry(user.clone()).or_default().merge(friend);
        }
        self.icon.merge(&other.icon);
        self.left_handed.merge(&other.left_handed);
        self.requests_open.merge(&other.requests_open);
        self.profile_key.merge(&other.profile_key);
        self.profile_key_gen.merge(&other.profile_key_gen);
        self.profile_key_delivered.merge(&other.profile_key_delivered);
        for (user, key) in &other.keys {
            self.keys.entry(user.clone()).or_default().merge(key);
        }
        for (id, group) in &other.groups {
            self.groups.entry(id.clone()).or_default().merge(group);
        }
        merge_extra(&mut self.extra, &other.extra);
        self.version = self.version.max(other.version);
    }
}

/// A nonce and a tag: what sealing adds.
const SEAL_OVERHEAD: usize = 12 + 16;

/// Pads `plain` like an envelope (spec 4.1) and seals it (nonce || ChaCha20-Poly1305 || tag) to a size class of
/// `SEALED_SIZES`: the storage and a backup's sealed part (spec 4.3, 2.4). `Error::Size` past the largest.
pub fn seal_padded(
    key: &[u8; 32],
    aad: &[u8],
    plain: &[u8],
    nonce: impl FnOnce() -> [u8; 12],
) -> Result<Vec<u8>, crate::Error> {
    let sizes = crate::net::limits::SEALED_SIZES.map(|size| size - SEAL_OVERHEAD);
    let padded = crate::seal::envelope::pad(plain, &sizes)?;
    Ok(crate::seal::aead::seal(key, aad, &padded, nonce()))
}

/// Opens what `seal_padded` sealed, and unpadded JSON sealed before the padding (it starts with `{`, not 1).
pub fn open_padded(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let plain = crate::seal::aead::open(key, aad, sealed)?;
    if plain.first() != Some(&crate::VERSION) {
        return Some(plain);
    }
    crate::seal::envelope::unpad(&plain, &[plain.len()]).ok().map(<[u8]>::to_vec)
}

/// Seals the storage for a user (associated data: "yo storage v1" || user id), padded (`seal_padded`).
pub fn seal(
    account_secret: &[u8; 32],
    user_id: &[u8],
    storage: &Storage,
    nonce: impl FnOnce() -> [u8; 12],
) -> Result<Vec<u8>, crate::Error> {
    seal_under(&key(account_secret), user_id, storage, nonce)
}

/// `seal` under `key`: an account with a vault seals under `seal::vault::storage_key` (spec 2.6), the same aad.
pub fn seal_under(
    key: &[u8; 32],
    user_id: &[u8],
    storage: &Storage,
    nonce: impl FnOnce() -> [u8; 12],
) -> Result<Vec<u8>, crate::Error> {
    let plain = serde_json::to_vec(storage).expect("storage encodes");
    seal_padded(key, &[&b"yo storage v1"[..], user_id].concat(), &plain, nonce)
}

pub fn open(account_secret: &[u8; 32], user_id: &[u8], sealed: &[u8]) -> Result<Storage, crate::Error> {
    open_under(&key(account_secret), user_id, sealed)
}

/// Opens the storage sealed under `key` (`open` derives it from the account's secret).
pub fn open_under(key: &[u8; 32], user_id: &[u8], sealed: &[u8]) -> Result<Storage, crate::Error> {
    let plain = open_padded(key, &[&b"yo storage v1"[..], user_id].concat(), sealed).ok_or(crate::Error::Format)?;
    serde_json::from_slice(&plain).map_err(|_| crate::Error::Format)
}

/// What a user's page is drawn from (spec 4.3): HKDF(the account key's secret, "oy storage pages v1"), the same on
/// every device of the account (also when the storage key changes) and none the hub can compute.
pub fn page_key(account_secret: &[u8; 32]) -> [u8; 32] {
    let mut key = [0; 32];
    hkdf(account_secret, b"oy storage pages v1", &mut key);
    key
}

/// The page a user (hex id) is kept on: the first two bytes of HKDF(`page_key`, the id), modulo `STORAGE_PAGES`.
pub fn page_of(page_key: &[u8; 32], user: &str) -> u16 {
    let mut out = [0; 2];
    hkdf(page_key, user.as_bytes(), &mut out);
    u16::from_be_bytes(out) % crate::net::limits::STORAGE_PAGES
}

/// A page's associated data: "oy storage page v1" || user id || the page (big-endian), so no page opens as another
/// or as the storage itself.
fn page_aad(user_id: &[u8], page: u16) -> Vec<u8> {
    [&b"oy storage page v1"[..], user_id, &page.to_be_bytes()].concat()
}

/// The first byte of a page's plaintext: what follows is its JSON, raw deflate (JSON never starts with it).
const PAGE_DEFLATED: u8 = b'z';
/// The most a page opens to.
const MAX_PAGE_OPENED: usize = 4 * 1024 * 1024;

/// The sizes a sealed page has (spec 4.3): each 1 KiB up to the storage's largest. Finer than the record's: an
/// account's pages are many, and the hub sees their number anyway.
pub fn page_sizes() -> impl Iterator<Item = usize> {
    (1..=60).map(|n| n * 1024)
}

/// A page sealed under the storage's key (`key` or the vault's), padded to a size of `page_sizes`: a `Storage` of
/// its users' friends and profile keys only, with the page's version.
pub fn seal_page_under(
    key: &[u8; 32],
    user_id: &[u8],
    page: u16,
    storage: &Storage,
    nonce: impl FnOnce() -> [u8; 12],
) -> Result<Vec<u8>, crate::Error> {
    let json = serde_json::to_vec(storage).expect("storage encodes");
    // Compressed: a page is mostly user ids, field names and times, a third of it or less after deflate.
    let mut plain = Vec::with_capacity(json.len() / 3 + 1);
    plain.push(PAGE_DEFLATED);
    plain.extend(miniz_oxide::deflate::compress_to_vec(&json, 9));
    let sizes: Vec<usize> = page_sizes().map(|size| size - SEAL_OVERHEAD).collect();
    let padded = crate::seal::envelope::pad(&plain, &sizes)?;
    Ok(crate::seal::aead::seal(key, &page_aad(user_id, page), &padded, nonce()))
}

/// Opens a page `seal_page_under` sealed: only its friends and profile keys are taken (and its version).
pub fn open_page_under(key: &[u8; 32], user_id: &[u8], page: u16, sealed: &[u8]) -> Result<Storage, crate::Error> {
    let plain = open_padded(key, &page_aad(user_id, page), sealed).ok_or(crate::Error::Format)?;
    let json = match plain.split_first() {
        Some((&PAGE_DEFLATED, packed)) => miniz_oxide::inflate::decompress_to_vec_with_limit(packed, MAX_PAGE_OPENED)
            .map_err(|_| crate::Error::Format)?,
        _ => plain,
    };
    let opened: Storage = serde_json::from_slice(&json).map_err(|_| crate::Error::Format)?;
    Ok(Storage { version: opened.version, friends: opened.friends, keys: opened.keys, ..Storage::default() })
}

pub fn decode_key(text: &str) -> Option<[u8; 32]> {
    crate::unb64(text).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn friend(name: &str, at: u64) -> Friend {
        Friend { name: Field { value: Some(name.into()), at }, ..Friend::default() }
    }

    #[test]
    fn merging_takes_the_union_and_the_later_field() {
        let mut a = Storage::default();
        a.friends.insert("aa".into(), friend("Leo", 5));
        a.left_handed = Field { value: Some(true), at: 4 };
        a.requests_open = Field { value: Some(false), at: 12 };
        a.icon = Field { value: Some("Negative".into()), at: 9 };
        let mut b = Storage::default();
        b.friends.insert("aa".into(), Friend { blocked: Field { value: true, at: 7 }, ..friend("Leonard", 3) });
        b.friends.insert("bb".into(), friend("Mia", 1));
        b.left_handed = Field { value: Some(false), at: 9 };
        b.requests_open = Field { value: Some(true), at: 3 };
        b.icon = Field { value: Some("Original".into()), at: 4 };
        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba, "the same either way");
        assert_eq!(ab.friends.len(), 2);
        assert_eq!(ab.friends["aa"].name.value.as_deref(), Some("Leo"), "the later name");
        assert!(ab.friends["aa"].blocked.value, "the block from the other side");
        assert_eq!(ab.left_handed.value, Some(false));
        // "Requests from Strangers": the later choice of any device of the account.
        assert_eq!(ab.requests_open.value, Some(false));
        assert_eq!(ab.icon.value.as_deref(), Some("Negative"));
    }

    #[test]
    fn left_handed_round_trips_and_old_storage_opens() {
        let key = [1; 32];
        let old = seal_padded(
            &self::key(&key),
            b"yo storage v1user",
            br#"{"version":3,"icon":["Negative",9]}"#,
            rand::random,
        )
        .unwrap();
        let old = open(&key, b"user", &old).unwrap();
        assert_eq!(old.left_handed.value, None);
        assert_eq!(old.icon.value.as_deref(), Some("Negative"));
        for value in [None, Some(false), Some(true)] {
            let storage = Storage { left_handed: Field { value, at: 10 }, ..Storage::default() };
            let sealed = seal(&key, b"user", &storage, rand::random).unwrap();
            assert_eq!(open(&key, b"user", &sealed).unwrap(), storage);
        }
    }

    /// A client of before the bindings (Oy 0.4.0, 0.8.0) has them among the unknown fields: carried along as they are,
    /// and merged to the same, also at equal times.
    #[test]
    fn a_binding_goes_through_a_client_that_does_not_know_it() {
        /// `Friend` as in 0.4.0 and 0.8.0.
        #[derive(Clone, Default, Serialize, Deserialize)]
        struct Before {
            #[serde(default, rename = "n", skip_serializing_if = "Field::unset")]
            name: Field<Option<String>>,
            #[serde(default, rename = "c", skip_serializing_if = "Field::unset")]
            color: Field<Option<u8>>,
            #[serde(default, rename = "b", skip_serializing_if = "Field::unset")]
            blocked: Field<bool>,
            #[serde(default, rename = "r", skip_serializing_if = "Field::unset")]
            removed: Field<bool>,
            #[serde(flatten)]
            extra: BTreeMap<String, serde_json::Value>,
        }
        let bound = |how, key: &str, at| Friend {
            binding: Field { value: Some(Binding { how, key: key.into() }), at },
            ..friend("Leo", 5)
        };
        let before = |f: &Friend| -> Before { serde_json::from_str(&serde_json::to_string(f).unwrap()).unwrap() };
        let again = |f: &Before| -> Friend { serde_json::from_str(&serde_json::to_string(f).unwrap()).unwrap() };
        for (a, b) in [
            (bound(BOUND_CODE, "a", 7), bound(BOUND_PERSON, "a", 9)),
            (bound(BOUND_PERSON, "a", 9), bound(BOUND_NOT, "b", 12)),
            (bound(BOUND_CODE, "z", 9), bound(BOUND_PERSON, "a", 9)),
            (friend("Leo", 5), bound(BOUND_PERSON, "a", 9)),
        ] {
            assert_eq!(again(&before(&a)), a, "carried as it is");
            let mut new = a.clone();
            new.merge(&b);
            let (mut old, theirs) = (before(&a), before(&b));
            merge_extra(&mut old.extra, &theirs.extra);
            assert_eq!(again(&old), new, "merged to the same");
        }
        assert!(!serde_json::to_string(&friend("Leo", 5)).unwrap().contains("\"v\""), "none: nothing written");
    }

    /// Unknown fields merge as the known ones do, by time, on every level.
    #[test]
    fn unknown_fields_merge_by_time_on_every_level() {
        let parse = |json: &str| -> Storage { serde_json::from_str(json).unwrap() };
        let a = parse(r#"{"later":["z",1],"deep":{"p":["old",1],"q":["mine",4]},"friends":{"aa":{"x":["a",9]}}}"#);
        let b = parse(r#"{"later":["a",2],"deep":{"p":["new",3],"r":["theirs",2]},"friends":{"aa":{"x":["b",8]}}}"#);
        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba, "the same either way");
        let json = serde_json::to_value(&ab).unwrap();
        assert_eq!(json["later"], serde_json::json!(["a", 2]), "the later");
        assert_eq!(json["deep"], serde_json::json!({"p": ["new", 3], "q": ["mine", 4], "r": ["theirs", 2]}));
        assert_eq!(json["friends"]["aa"]["x"], serde_json::json!(["a", 9]));
        // Equal times: by the value, the same on both sides.
        let (mut c, d) = (parse(r#"{"t":["a",5]}"#), parse(r#"{"t":["b",5]}"#));
        c.merge(&d);
        assert_eq!(serde_json::to_value(&c).unwrap()["t"], serde_json::json!(["b", 5]));
    }

    #[test]
    fn a_sealed_storage_opens_only_with_its_key_and_user() {
        let mut s = Storage::default();
        s.friends.insert("aa".into(), friend("Secret Friend", 1));
        s.extra.insert("later".into(), serde_json::json!({"kept": true}));
        let sealed = seal(&[1; 32], b"user", &s, rand::random).unwrap();
        assert_eq!(sealed.len(), 1024, "padded");
        assert!(!sealed.windows(6).any(|w| w == b"Secret"));
        assert_eq!(open(&[1; 32], b"user", &sealed).unwrap(), s, "unknown fields carried along");
        assert!(open(&[2; 32], b"user", &sealed).is_err());
        assert!(open(&[1; 32], b"other", &sealed).is_err());
    }

    #[test]
    fn sealed_sizes_are_buckets_and_old_blobs_still_open() {
        let key = [3; 32];
        for (len, size) in [(1, 1024), (991, 1024), (992, 4096), (4063, 4096), (16000, 16384), (61407, 61440)] {
            let sealed = seal_padded(&key, b"ad", &vec![b'x'; len], rand::random).unwrap();
            assert_eq!(sealed.len(), size, "{len} bytes");
            assert_eq!(open_padded(&key, b"ad", &sealed).unwrap(), vec![b'x'; len]);
        }
        assert!(seal_padded(&key, b"ad", &[b'x'; 61408], rand::random).is_err(), "past the largest");
        assert!(open_padded(&key, b"other", &seal_padded(&key, b"ad", b"x", rand::random).unwrap()).is_none());
        // Sealed before the padding: JSON with spaces after it.
        let nonce = [7; 12];
        let old = ChaCha20Poly1305::new(&key.into())
            .encrypt(&nonce.into(), Payload { msg: b"{\"version\":3}   ", aad: b"ad" })
            .unwrap();
        let old = [nonce.to_vec(), old].concat();
        assert_eq!(open_padded(&key, b"ad", &old).unwrap(), b"{\"version\":3}   ");
    }

    /// A page opens only as its page of its user, under its key; it carries friends and keys only; users spread over
    /// the pages by a key the hub has not.
    #[test]
    fn a_page_opens_only_as_itself_and_users_spread_over_the_pages() {
        let mut s = Storage { version: 3, ..Storage::default() };
        s.friends.insert("aa".into(), friend("Leo", 1));
        s.keys.insert("aa".into(), Field { value: Some("k".into()), at: 2 });
        s.icon = Field { value: Some("Negative".into()), at: 9 };
        let sealed = seal_page_under(&[1; 32], b"user", 7, &s, rand::random).unwrap();
        assert_eq!(sealed.len(), 1024, "padded");
        let mut big = Storage::default();
        for i in 0..80 {
            big.friends.insert(format!("{i:032x}"), friend("A friend's name", 1_765_000_000_000));
        }
        let large = seal_page_under(&[1; 32], b"user", 7, &big, rand::random).unwrap();
        assert!(large.len() % 1024 == 0 && large.len() <= 4096, "compressed, in steps of 1 KiB: {}", large.len());
        assert_eq!(open_page_under(&[1; 32], b"user", 7, &large).unwrap().friends.len(), 80);
        let page = open_page_under(&[1; 32], b"user", 7, &sealed).unwrap();
        assert_eq!((page.version, page.friends.len(), page.keys.len()), (3, 1, 1));
        assert_eq!(page.icon, Field::default(), "only the lists");
        assert!(open_page_under(&[1; 32], b"user", 8, &sealed).is_err(), "another page");
        assert!(open_page_under(&[1; 32], b"other", 7, &sealed).is_err(), "another user");
        assert!(open_page_under(&[2; 32], b"user", 7, &sealed).is_err(), "another key");
        assert!(open_under(&[1; 32], b"user", &sealed).is_err(), "not the storage");
        let (a, b) = (page_key(&[1; 32]), page_key(&[2; 32]));
        let pages = crate::net::limits::STORAGE_PAGES as usize;
        let mut used = vec![0u32; pages];
        for i in 0..20_000u32 {
            let user = format!("{i:032x}");
            used[page_of(&a, &user) as usize] += 1;
        }
        assert!(used.iter().all(|n| (10..=80).contains(n)), "spread: {:?}", (used.iter().min(), used.iter().max()));
        let differs = (0..100u32).filter(|i| page_of(&a, &format!("{i:032x}")) != page_of(&b, &format!("{i:032x}")));
        assert!(differs.count() > 90, "another account's pages are others");
    }

    /// An app's field Oy does not know (Yo's service connections, `s`) as a storage written before the field moved out
    /// of Oy had it: read and written again unchanged, merged per user, the later `[value, at]` winning.
    #[test]
    fn an_app_field_written_before_reads_and_merges_the_same() {
        let before = r#"{"version":4,"s":{"ab":[{"n":"IFTTT","c":true,"x":false,"s":1765000000000},1765000000123]}}"#;
        let storage: Storage = serde_json::from_str(before).unwrap();
        let again: serde_json::Value = serde_json::to_value(&storage).unwrap();
        assert_eq!(again["s"], serde_json::from_str::<serde_json::Value>(before).unwrap()["s"], "carried as it was");
        let mut mine = storage.clone();
        let theirs: Storage = serde_json::from_str(
            r#"{"s":{"ab":[{"n":"IFTTT","c":false,"x":false},1765000000999],"cd":[{"n":"PING","c":true,"x":false},5]}}"#,
        )
        .unwrap();
        mine.merge(&theirs);
        assert_eq!(mine.extra["s"]["ab"][0]["c"], false, "the later one");
        assert_eq!(mine.extra["s"]["cd"][1], 5, "another user's kept beside it");
        let mut older = theirs;
        older.merge(&storage);
        assert_eq!(older.extra["s"], mine.extra["s"], "the same on both sides");
    }
}
