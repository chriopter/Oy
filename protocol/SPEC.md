# OyIP v1
Status: draft. Code beside this file: `net/` holds what client and hub exchange (§4), `seal/` what only devices read, end to end (§2–3). The client core and `server/` build on it.
## Contents

| | |
|---|---|
| **[1. Overview](#1-overview)** | [1.1 Goals](#11-goals) · [1.2 Threat model](#12-threat-model) · [1.3 Definitions](#13-definitions) |
| **[2. Identity](#2-identity)** | [2.1 Account and devices](#21-account-and-devices) · [2.2 Username](#22-username) · [2.3 Verification](#23-verification) · [2.4 Recovery](#24-recovery) · [2.5 Linking](#25-linking-a-device) · [2.6 Vault and doors](#26-vault-and-doors) |
| **[3. Session](#3-session)** | [3.1 Sessions](#31-sessions) · [3.2 Messages](#32-messages) · [3.3 Contacts](#33-contacts) · [3.4 Groups](#34-groups) · [3.5 Services](#35-services) |
| **[4. Net](#4-net)** | [4.1 Transport](#41-transport) · [4.2 Accounts](#42-accounts) · [4.3 Storage](#43-storage) · [4.4 Apps](#44-apps) · [4.5 Services](#45-services) |
| **[5. Considerations](#5-considerations)** | [5.1 Known limits](#51-known-limits) · [5.2 Planned](#52-planned) · [5.3 References](#53-references) |
## 1. Overview
### 1.1 Goals
Apps and bots use libsignal for all cryptography. The hub registers devices, distributes keys and hosts inboxes, groups, blobs and storage.
- **Content.** Only recipient devices can read it. Receipts prompt answers. Each answer heals the ratchet (§3.2).
- **Sender.** Contact envelopes name only the inbox and hide the sender (§4.1). Requests are signed (§3.3).
- **Groups.** zkgroup encrypts member identities and authenticates requests anonymously (§3.4).

Lookups expose the one social-graph edge (§5). The hub sees time, size and IP per inbox. Sealed sends have no per-sender count.

| Data | Linked to | Stored |
|---|---|---|
| user id, `🔐 account key`, devices, username | account | until deleted |
| last `Yo-App`, last seen (hour), last via OHTTP (hour, written ≤ once a day) | device | until replaced |
| attestation: verdict, platform, date, reason, Android level | account | until deleted |
| envelope, receive time | inbox | until acked, ≤ 30 days |
| blob: uploader, size, time, fetches left | account | until fetched, ≤ 30 days |
| storage and its pages: size (KiB), change time, page numbers | account | until deleted |
| group: id, encrypted state, revision, change time | nothing | id forever |
| lookups, requests, IPs, certificate and credential fetches | account or IP | seen, not stored; rate buckets in memory |
| round-trip bucket (`Yo-Rtt`), proxy continent | nothing | hourly counts per continent and bucket |
| that a shown message came on a group send token (§3.4) | nothing | hourly totals, with no group, account or device |

Security comes first, but not at any price: where the risk is small, OyIP chooses comfort and says so in §5.1; an app's own such choices are in its spec. Example: the `🔐 account key` syncs via the platform keychain, so a new phone needs no `🔑 recovery key`.

Clients MUST use separate connections for anonymous traffic (sealed deliveries, blobs, groups) and signed traffic (everything else).
### 1.2 Threat model
OyIP protects message content and who talks to whom against everyone but the endpoints. The hub is trusted for availability and the account-to-device binding, not for confidentiality.

| Adversary | Can | Cannot | Because |
|---|---|---|---|
| Network observer | see the hub's address, timing, padded sizes, IPs | read content, see recipients or senders | TLS, padding (§4.1) |
| Curious hub | see the data in §1.1: accounts, devices, lookups, requests, inbox time, size and IP | read content, groups, storage or backups; link a sealed sender | sealed sender, zkgroup, client-side encryption |
| TLS proxy (Cloudflare) | over OHTTP: IP, time and size only (an app that still names `Yo-App` outside also shows that, §4.1); direct and ticket requests: what the hub sees, and redeem a ticket it observes | read content; over OHTTP, see what a request is | OHTTP (§4.1), sealed sender, client-side encryption |
| Push service (Apple, Google, a UnifiedPush distributor) | see that a device is woken, when, from which hub, and how urgent | read content, see the sender | the push carries no content; UnifiedPush wake-ups are encrypted (§4.1 Outside OHTTP, §4.2) |
| Malicious hub | drop, delay or withhold; hide devices; serve an older backup (§5.1); refuse service | decrypt; forge a pinned `🔐 account key` or a device; impersonate a sender | device certificates need the `🔐 account key`; pinning raises `IdentityChanged` (not on a stateless account, which trusts the hub, §3.3) |
| Stranger | send requests and look up usernames, within limits | reach a contact's sealed inbox; get past a block | `🔑 access key` (§3.3), request limits (§4.1) |
| Contact | send until blocked | read other devices' copies; resend another sender's content | per-device sessions; decryption errors only repeat own content (§3.2) |
| Device thief | use the unlocked device and its keys | open the backup without the `🔑 recovery key` or `🔐 passkey` | OS keystore; recovery on a new phone replaces the device (§4.2) |
| Backup guesser | fetch records by locator or user id | open them | ≈ 330-bit `🔑 recovery key`; a failed fetch counts as 30 requests of its IP (§4.1) |
### 1.3 Definitions
BCP 14 keywords (RFC 2119, 8174) apply in capitals. Intros, diagrams and data tables are informative; bullets and lines with a keyword are normative. A plain statement of what a party does there means MUST; SHOULD marks a recommendation, MAY an option, "default" a hub setting. Decoders MUST reject nonminimal lengths and trailing bytes. Kinds: 🪪 identifier · 🔐 key pair · 🔑 secret key · 🎟️ hub credential.
```
notation     RFC 8446 §3 presentation language as encoded by tls_codec 0.5; fields in wire order
integers     big-endian; lengths in bytes; || concatenation; [n] fixed length
<V>          shortest QUIC varint length prefix (RFC 9000 §16), also for vectors of structures
optional<T>  0, or 1 followed by T
base64url    unpadded, in paths and headers
```

libsignal is pinned in `Cargo.toml`. Sessions use PQXDH with Kyber-1024 and Double Ratchet with SPQR. Envelopes use sealed sender v1 with a Curve25519 certificate root.
- Identity, device and backup authentication and hub signatures use Curve25519 XEdDSA (`calculate_signature`, `verify_signature`). The account holds an `IdentityKeyPair`.
- Digests use SHA-256. libsignal fingerprints use SHA-512. Recovery derives a `BackupKey` from libsignal's `AccountEntropyPool` (§2.4).

| Identifier or key | Form | Lifetime | Known to | Used for |
|---|---|---|---|---|
| 🪪 User id | 16 random hub bytes | permanent | contacts | the user |
| 🔐 Account key | 32-byte public identity | permanent | anyone, by lookup | device certification, sessions, sealed sender |
| 🪪 Device key | 32 random bytes, distinct from the device auth key | per device | contacts | the device |
| 🪪 Device number | 1–127, assigned by the hub (§3) | per device | contacts | the session address |
| 🪪 Device id | private hub identifier, distinct from the public device number | per device | the hub | the inbox |
| 🪪 Username | handle | permanent | anyone | resolving to a user id |
| 🔐 Auth key | Curve25519 key pair per device | per device | the hub | signed requests (§4.1) |
| 🔐 State key | 32 random bytes per device, the only device secret at rest: one copy in the platform's keychain (iOS: the App Group's keychain group alone, which the app and its extensions read; Android: behind the hardware key); never synced, never backed up | per device | this device | encrypts the device's local state (its hub password, prekeys, sessions, the vault it holds) |
| 🔑 Profile key | 32-byte zkgroup `ProfileKey` | until rotated | accepted contacts | access key, group membership (§3.3) |
| 🔑 Group master key | 32 random bytes | per group | members | group state (§3.4) |
| 🔑 Access key | 16 bytes, zkgroup's `derive_access_key` of the profile key | as the profile key | who holds the profile key; the hub a hash | sealed deliveries (§3.3) |
| 🔐 Prekeys | libsignal signed, one-time and last-resort Kyber keys | weekly; one-time: once | the hub, public halves | starting sessions (§3.1) |
| 🔑 Media key | 32 random bytes per photo or video | one blob | who the message goes to | the blob (§4.3) |
| 🔑 Storage key | 32 bytes, derived from the account key, or from the vault key | as its source | own devices | storage and its pages (§4.3) |
| 🔐 Identity, 🔑 vault key, doors, 🔐 mailboxes, 🔑 hub password | §2.6 | §2.6 | §2.6 | the vault (§2.6) |
| 🔑 Recovery key | 64 characters, libsignal `AccountEntropyPool` | until replaced | the person | opening the backup (§2.4) |
| 🔐 Passkey | WebAuthn PRF | until removed | the password manager | opening the backup (§2.4) or vault (§2.6) |
| 🎟️ Sender certificate | hub-signed | 24 h | recipients | sealed sender (§4.1) |
| 🎟️ Group credentials | auth credential, endorsements | days | the hub | group requests and sends (§3.4) |

**Where a client's keys lie.** The keys of the client library, each in the places named here; the hub's own are in §4.1 (Hub keys), a UnifiedPush subscription's are the app's (§4.2). HKDF is HKDF-SHA256 without salt, the label as info.

| Place | What lies there | Protected by |
|---|---|---|
| The platform's keychain, this device only | `🔐 state key` | the platform (above) |
| The device's state (`client/src/state.rs`, one SQLite file) | the private parts of `🔐 account key`, `🔐 auth key`, `🔐 prekeys` and sessions; `🔑 profile keys` (own and contacts'), `🔑 group master keys`, `🎟️` certificate, credentials and endorsements; `🔑 media keys` of messages not yet handed over or sent; with a vault the `🔑 vault key`, the identity's seed, the device's mailbox seed and `🔑 hub password` | each value under the `🔐 state key` (below) |
| The synced keychain (iCloud Keychain, Google Block Store) | without a vault: the `🔐 account key`, and the `🔑 recovery key` where the app keeps it; with one: the keychain door's secret, and until the vault is enforced those beside it (§2.6) | the person's cloud account (§5.1) |
| The hub, sealed | backup record (§2.4), vault and mailboxes (§2.6), storage and pages (§4.3) | `K`, `🔑 vault key` and doors, `🔑 storage key` |
| The person, or their password manager | `🔑 recovery key`, `🔐 passkey` | the person |
| Memory only | `K`, door secrets and what is derived from them, a link's one-time key (§2.5), each request's OHTTP keys (§4.1) | – |

- **State at rest.** Each value of the state's database is `nonce[12] || ChaCha20-Poly1305(🔐 state key, nonce, value, aad)`, the nonce random, `aad = "yo client sqlite column v1"` and then four texts (for a row its kind, owner, entry and `row`), each as its length (8 bytes, little endian) and its bytes: no value opens in another's place. `key_check` holds `"yo state v3"` sealed so: a wrong `🔐 state key` is told before anything is read. Names that would say something in clear (a contact's handle or key in the index) are the first 16 bytes of SHA-256(`🔐 state key` || `"oy contact index v1"` || name). The state from before the database is one blob under the same key, aad `"yo state v2"`, read once and migrated (§4.4).
## 2. Identity
### 2.1 Account and devices
The hub binds the user id to the `🔐 account key` and its certified `🪪 device keys`. Each key has one canonical encoding.
```
DeviceCertificate { opaque account_key[32]; opaque signature[64]; }   // account signs "yo device v1" || device key
```
The hub checks the certificate at registration and keeps the `🔐 account key` until deletion. Senders pin the `🔐 account key` on first contact and send only to devices listed by the hub (§3.2, §5). A key change drops old sessions (`IdentityChanged`, §2.3). In v1 the key never changes.

**Dormant devices.** A device left behind beside one in use stops getting copies, and in the end goes; nobody who just does not open the app loses anything.
- A device is *idle* once it has not fetched for 7 days (up to two days more; any fetch: the app, its notification extension on a push, a background fetch, a watch), once it is 48 h old without push and has never fetched (a registration left behind), or at once when its push service says the app was deleted (APNs `410` Unregistered, FCM `UNREGISTERED`, UnifiedPush `404`/`410`) and it has not fetched since.
- An idle device is *dormant* only while its account has another device that is not idle. An account whose devices are all idle has none dormant: all keep getting copies (30 days, the cap), whichever is picked up later has everything. A bot's devices are never dormant.
- Dormant, a device is left out of the devices a contact's lookup lists (no bundle of it is handed out; only a lookup that asks after this very device, `LOOKUP_LATE` without bundles (§3.2), names it: it wrote just now, and this node may not have heard of its waking), the hub stores no copy for it and sends it no push (a push announces a stored copy). The account's own devices still see it. A delivery that still names it (a roster read before) MUST NOT be refused for that: its copy is dropped, and a delivery for dormant devices alone is done (`202`). In a mesh the hub stores that copy first and answers, then asks the mesh and takes it back after a few seconds, the device noted as left out; a device that woke meanwhile keeps it, also one whose fetch was under way as the message was taken. The hub decides it the same at every node of a mesh, from synced tables only, and only once every node does (an earlier release in the mesh: none is dormant).
- In a mesh a fetch MUST be noted in the synced tables before it is answered when the last one noted there is 48 hours old, or there is none and the device is an hour old; the hub that cannot (cut off from the others) answers `503`, "later". So no device that fetched within 7 days is dormant, whichever hub it fetched through.
- Its first fetch wakes it: listed again, new copies again. What was sent while it slept is not there for it; the account's other devices have it, and the account's state is in its storage (§4.3).
- Dormant 90 days without a break (7 days once its app was deleted) and some hours more, its account with a device in use then, the hub removes it as its account would (`410` from then on, with the body `inactive`: apps say it was removed and is to be linked again). The account's last device in use is never removed.

**Bots.** An account MAY declare itself a bot with `PUT /bot` (1), right after registration. The mark belongs to the account like its `🔐 account key`: the hub MUST refuse to clear it (`409`) and serves it in signed lookups (`LookupBot`, §4.1). Apps SHOULD ask with lookup flag 4 and show a bot symbol. The mark is the account's own claim; the hub vouches only that it never changed.
### 2.2 Username
The account's only public name is set for life at sign-up (§5.2). Names with the same skeleton collide.
```
Length:     1–16 grapheme clusters, ≤ 64 bytes, NFC (`net/handle.rs`)
Permitted:  Latin letters (Basic Latin, Latin-1, Extended-A/-B, Extended Additional) with combining U+0300–036F,
            ASCII digits, underscore, whole RGI emoji sequences (UTS #51, any qualification, ZWJ included)
Not:        an unlisted ZWJ chain or a tag flag
Start:      a letter, emoji or digit; at least one letter or emoji (1abc valid, 1234 not)
Skeleton:   uppercase, NFKD, drop nonspacing marks, U+FE0E/F, skin tones, U+200D, U+E0020–E007F; 0→O 1→I VV→W
```
New names below the minimum get `400`: 8 clusters, or 4 with a valid attestation in `Register` (§4.2); the hub may set both (`YO_NAME_MIN_UNATTESTED`, `YO_NAME_MIN_ATTESTED`). A device takes at most 3 new names shorter than 12 per UTC day; after that its minimum is 12 until the day ends. The hub knows the device by the push token in `Register`, by the App Attest key of a valid attestation (Play Integrity names no device) and, where attestation decides the minimum, by the client's address (its bucket of the day, as for new accounts per address); any one of them past 3 is enough. It keeps only a hash of each, salted with the app and the day, for today and yesterday. Name checks from an address past its short names answer `Yo-Name-Min` 12. The operator may ban push tokens by their SHA-256: a new account carrying a banned token gets `403`. Until the hub turns this on, the minimum is `YO_NAME_MIN` (default 3) for everyone. Name checks answer with `Yo-Name-Min`, the minimum for this caller. Existing shorter names still work. Reserved skeletons count as taken (`409`), and so does a new name a name rule of its app refuses (a word no name may hold, in any spelling: `p0rn`, `PornAnime`); the answer is the same, never naming the rule. Names held from before a rule stay their holders'.
### 2.3 Verification
Users compare the safety number as 60 digits (`display_string`) or QR (`compare`). libsignal Fingerprint v2 covers both user ids and `🔐 account keys`, 5200 iterations. Where both accounts have an identity (§2.6): version 3, each stable id being the user id followed by SHA-256 of its identity key, so a match also says both see the same identities; a v2 code does not match a v3 one. Verification survives a new device. A contact known only from the storage or a group has no key here yet: it is looked up and pinned as the number is opened, as by a first message, and until then there is no number, no code and nothing to mark. A changed checked key warns; clients block sends until `confirm_identity`. Not on a stateless account (§3.3), which takes identity keys from the hub.

**An account's own code** (a QR code with its name) carries a mark of its key: base64url of the first 16 bytes of SHA-256("oy code v1" || user id || `🔐 account key`). Who scans it compares the mark with the key the hub names: another one MUST NOT be added by that code; the same one is pinned. A code may be a picture passed on, so this is the lesser of two states: *matches the code*, and *verified with the person* (the safety number compared or scanned). A code never lowers the second to the first.

The checked binding, the key itself and how it was checked, is kept in the storage (`v`, §4.3), so every device of the account holds the hub to it: a device new to the contact pins that key before the hub names one, and one that has another key pinned holds its sends and warns. Confirming a new key stores it as not checked (`h` 0), which ends the hold on the other devices for that key only.
### 2.4 Recovery
A recovered phone keeps the account and its verification. It gets a new device identity and starts fresh sessions. Without recovery it starts a new account. The `🔑 recovery key` and optional `🔐 passkey` each open `K`. It opens the sealed `🔐 account key`.
```mermaid
sequenceDiagram
  participant D as Device
  participant H as Hub
  participant N as New phone
  Note over D: make 🔑 recovery key (+ 🔐 passkey), new 🔑 K
  Note over D: seal 🔐 account key under 🔑 K, wrap 🔑 K per door
  D->>H: PUT /backup
  Note over N: 🔑 recovery key or 🔐 passkey → 🔐 auth key
  N->>H: GET /backup/{locator | user id}
  H-->>N: BackupRecord
  Note over N: open 🔑 K, open sealed
  N->>H: POST /register (new device, §4.2)
```

| Key | What | Kept |
|---|---|---|
| 🔑 `K` | 32 random bytes, new on every door change | memory only |
| 🔑 recovery key | libsignal `AccountEntropyPool`, 64 chars a–z 0–9 in blocks of 4; `BackupKey` = HKDF(pool, "20240801_SIGNAL_BACKUP_KEY") | the person, device keychain, inside `sealed` |
| 🔐 passkey | WebAuthn PRF, salt `SHA-256("yo backup v1")`; user handle = user id | password manager |
| 🔐 auth keys | Curve25519 (XEdDSA) from HKDF(PRF, "yo backup v3 auth passkey") or HKDF(BackupKey, "yo backup v3 auth code") | derived when needed |
```
struct { uint8 version = 3;
         opaque by_passkey<V>;     // 🔑 K under HKDF(PRF, "yo backup v3 passkey"); empty without
         opaque by_code<V>;        // 🔑 K under HKDF(BackupKey, "yo backup v3 code")
         opaque sealed<V>;         // under K: pad(account key, username, user id, recovery key) to 1/4/16/60 KiB
         opaque locator<V>;        // HKDF(BackupKey, "yo backup v3 locator"), 16 bytes; empty: by user id only
         opaque auth_passkey<V>;   // 32 bytes or empty
         opaque auth_code<V>; } BackupRecord;   // 32 bytes
```
- Wraps use HKDF-SHA256 (no salt, label as info) and ChaCha20-Poly1305 (nonce[12] ‖ ciphertext ‖ tag). Wrapped `K` is 60 bytes. `🔑 Recovery key` input ignores case, spaces and dashes.
- Each door binds to its original `🔑 recovery key` and `K`. Replacing the `🔑 recovery key` requires the `🔐 passkey` again for that door.
- The passkey's RP ID is fixed; a new RP ID loses the passkey door. Either door opens `sealed`, which holds the `🔑 recovery key`.
- Upload: the hub replaces the record and retires the old locator. The hub MUST reject (`400`) unless v3, wraps ≤ 256 B, `sealed` ≤ 60 KiB, canonical `🔐 auth keys` and nonempty `by_code`, `sealed`, `auth_code`. A locator equal to a user id or another account's locator → `409`.
- Fetch: the hub requires the door's signature; bad signature or no record → `404`. Only clients check wraps.
- First backup: `POST /backup` stores the record only if the account has no backup and no vault, and MUST NOT change a record that exists: one with the same locator → `204` as it is (the request sent again), any other → `409`, checked in the write itself. A hub that does not know it answers `405`: the client MUST NOT send `PUT` in its place unasked. The answer to a device's own signed `GET /devices` carries `Yo-Backup: 1` (the account has a backup or a vault) or `0`; the hub MUST send it to nobody else and, in a rolling update, MUST NOT send it until every node of the mesh knows it (`node_feature` level 4). Without it a client MUST take the answer as unknown.
### 2.5 Linking a device
A signed-in device adds a new one by camera; no secret is ever shown, and nothing needs comparing because both devices are in front of the user.
1. The new device makes a one-time X25519 key `E` and calls `POST /v1/link` (anonymous). The hub answers a link id: ≥ 128 random bits, one use, 10 minutes. The device shows `yo-link:<link id>.<E public>` as a QR code.
2. The old device scans it. It MUST ask once ("This device gets access to your account") before it seals `LinkBundle { username, 🔐 account key, 🔑 storage key }` with HPKE to `E` (aad = link id) and stores it with `PUT /v1/link/{id}`. A scanned code MUST NOT link without that tap.
3. The new device waits with `GET /v1/link/{id}` (≤ 60 s), opens the bundle, registers with the current `🔐 account key` as an added device (§4.2) and loads the storage (§4.3).
   `LinkBundle { username; opaque account_secret[32]; opaque storage_key[32]; }`, HPKE as OHTTP's X25519 suite (§4.1) with info "yo link bundle", sealed = enc ‖ ciphertext, ≤ 1 KiB. `PUT` is signed by the old device; `GET` answers `200` once, `204` when the wait ends, `404` expired or taken.
4. The hub sees only link id, time and ciphertext. A link is the network's, not one node's: opened at any node of a mesh, it is answered and taken at any other (≤ 10 000 open, else `503`). The hub MUST delete the bundle on fetch or expiry, MUST NOT store or log link ids and limits `/v1/link` per IP.

Without an old device, recovery (§2.4) remains. A device without a camera path (CLI) shows the `yo-link:` text to paste.

**Link v2** (an app with the vault, §2.6): no X25519. The new device derives an ML-KEM-1024 key from 32 random bytes (HKDF "yo link v2 key", 64-byte seed) and posts its public key as the body of `POST /v1/link`; a hub that keeps it with the link (`GET /v1/link/{id}/key`, anonymous) answers `<link id>.pq`, any other ignores the body and answers the id, and the device shows a v1 code with the X25519 key from the same 32 bytes. The code shows `yo-link2:<link id>.<SHA-256 of the key>`, as small as before. The old device fetches the key, MUST check its hash against the code, and seals `LinkBundle2 { username; UserId user_id; opaque account_secret[32]; opaque storage_key[32]; optional<opaque vault_key[32]>; optional<opaque admit[32]> }` with ML-KEM-1024 (`sealed = ciphertext[1568] ‖ nonce ‖ ChaCha20-Poly1305` under HKDF(shared secret, "yo link v2" ‖ SHA-256(key)), aad = link id, ≤ 4 KiB). For an account with a vault it opens an admit token for the bundle. The new device registers with it (`Yo-Admit`, `Yo-Password`), keeps the link key as its mailbox, opens the vault with the bundle's vault key and writes it under a new vault key with itself in the roster. A v1 link is refused for an account with a vault (it carries no admit token).

### 2.6 Vault and doors
Status: behind the app's `vault` setting (`[apps.NAME] vault`, default off). A hub serves the routes below, and changes registration for an account with a vault, only for an app with it on; elsewhere they are `404` and nothing of this section applies. Apps migrate only once `/.well-known/yo-hub` names `"vault": true`.

Rollout (issue #20): `vault_min_build` (`PLATFORM/BUILD` each) names the first build per platform the vault is shown to. An older build, or a request without `Yo-App` where a first build is set, sees none of it: no `vault` in `/.well-known/yo-hub`, `404` on its routes (`GET /v1/vault` counted as `vault-not-offered`), and no identity in lookups. `vault_offer = false` pauses new migrations (no `vault` in the well-known, `404` on `GET /v1/vault` and a first `PUT` for an account without one); vaults made stay served. Until `vault_enforce` the vault runs as a **dry run**: the account key alone still registers a device and a device goes with `DELETE /v1/devices/{n}` as before, `DELETE /v1/backup` is `409` and the app keeps and writes its backup v3 and its keychain item of before (the keychain door goes into an item of its own), links stay v1 (a device that holds the vault approves them), the storage stays sealed under the account key, lookups carry no identity (contacts pin none), and a device that holds the vault lets in every device of the account that offers a mailbox and keeps the roster to the account's devices (a new vault key when one went). With `vault_enforce` (day X) the rules of this section hold in full: `/.well-known/yo-hub` adds `"vault_enforce": true` (also while paused), `GET /v1/vault` answers with `Yo-Vault-Enforce: 1`, the storage goes under the vault's key, all of it (§4.3, New key), and every build is shown the vault. Day X is not the well-known's alone, which no signature covers: a device with the old path off that saw all of the storage under the vault's key notes `"enforced": true` and `"storage_moved": true` in the vault, and every device that opens the vault takes both over for good, whatever a well-known says later; once a device read or wrote the storage's record under the vault's key with the old path off, or opened a vault that says `enforced`, it takes no record under the account key (or any key but the vault's) again, and no page once it saw all of them under the vault's key or opened a vault that says `storage_moved` (`enforced` alone says nothing of the pages: a build before 1.1's RC3 noted it with the first record). A hub refuses `vault_enforce` unless the app's `min_build` is at least `vault_min_build` for each platform listed. Devices report how their migration went (`POST /v1/vault/report`: `vault-migrated`, `vault-failed` with a reason in the diagnostics); measured only, nothing depends on it.

The account has one root that never changes, its **identity**: an ML-DSA-87 key pair (FIPS 204), bound to the libsignal `🔐 account key`, which stays as libsignal designs it. A random **🔑 vault key** seals the identity's private keys and the account's own data at the hub. **Doors** open the vault: the `🔑 recovery key` (one), `🔐 passkeys` and synced keychains (several of each, each its own door); each door's secret derives an ML-KEM-1024 key pair (FIPS 203), whose public half is a **mailbox** at the hub holding the vault key sealed to it. Each signed-in device has a mailbox too. The identity signs the **roster**, the one truth of the account: which devices and doors it has, which vault key and which vault are its now (committed to, never in clear), with a serial and the roster before it.

| Key | What | Kept |
|---|---|---|
| 🔐 identity | ML-DSA-87, seed ξ (32 random bytes) | inside the vault; the public key in the binding |
| 🔑 vault key | 32 random bytes; new on suspicion, on every recovery key change, on every passkey or keychain door removed, on every device taken out, and when a device comes in through a door | devices (state), sealed to every mailbox |
| 🔑 storage key | HKDF(vault key, "yo storage v2"), §4.3 | derived |
| 🔐 door mailbox | ML-KEM-1024 from HKDF(door secret, "yo door v1 mailbox KIND"), 64-byte seed (d ‖ z) | derived when needed |
| 🔑 door token | HKDF(door secret, "yo door v1 token KIND"); the hub keeps SHA-256 of it (the verifier) | derived |
| 🪪 door id | HKDF(door secret, "yo door v1 id KIND"), 16 bytes | derived; the hub's |
| 🔏 door binding | HKDF(HKDF(door secret, "yo door v1 binding KIND"), "yo door binding v1" ‖ user id ‖ SHA-256(identity public key)), 32 bytes | in the signed roster, beside the door |
| 🔏 vault commitment | HKDF(vault key, "yo vault commit v1"), 32 bytes | in the signed roster |
| 🔑 recovery key | libsignal `AccountEntropyPool` (§2.4) | the person only: shown once when made, never kept by a device or in the vault |
| 🔐 device mailbox | ML-KEM-1024, 64 random bytes | device state |
| 🔑 hub password | 32 random bytes per device; the hub keeps its SHA-256 | device state |

KIND is `recovery key` (secret: libsignal `BackupKey` of the `AccountEntropyPool`), `passkey` (the WebAuthn PRF output, salt as §2.4; several, each its own door) or `keychain` (32 random bytes of its own in the synced keychain item, never the identity; several, each its own door). Mailbox kinds: 0 device (id: its device key), 1 recovery key, 2 passkey, 3 keychain (id: the door id).
```
sealed_key = ML-KEM-1024 ciphertext[1568] || nonce[12] || ChaCha20-Poly1305(k, vault key) [48]
             k   = HKDF(shared secret, "yo mailbox v1" || SHA-256(mailbox public key))
             aad = "yo mailbox v1" || user id || mailbox id
Vault    { uint64 serial; opaque data<V>; }      // data: pad(JSON) under the vault key, aad "yo vault v1" || user id || serial
JSON     = { "format": 1, "account_secret", "identity_seed", "username", "doors": [{ kind, id, created_ms, confirmed }],
             "enforced" }                       // enforced: day X, once true for good (rollout above)
           // "recovery_key": kept by older builds; a device that reads it writes the vault again without it
           // other fields are kept as unknown fields (§4.1): new per-account data is a new field, never a new key
Binding  { uint8 format = 2; opaque network<V>; opaque app<V>;                            // format 1 (neither): read no more
           UserId user_id; opaque account_key[32]; opaque identity_key<V>; uint64 created_ms; }
           // network: the name the network's apps pin for it; app: the app's (`[apps.NAME]`); each 1-63 of a-z 0-9 . -
BoundIdentity { opaque binding<V>; opaque by_account_key<V>; opaque by_identity<V>; }   // both over "yo identity v1" || binding
Roster   { uint8 format = 3; UserId user_id; uint64 serial;                               // formats 1 and 2: read no more
           opaque identity[32];      // SHA-256 of the identity's public key (the one that signs)
           opaque previous[32];      // SHA-256 of the roster it replaces (its bytes as signed); zeros: a first one
           opaque vault_commit[32];  // 🔏 vault commitment of the vault key of now
           opaque vault_hash[32];    // SHA-256 of Vault.data
           RosterDevice { opaque device_key[32]; uint8 slot; opaque mailbox[32]; } devices<V>;  // slot: its number; mailbox: SHA-256 of its key, zeros: none yet
           RosterDoor { uint8 kind; opaque id[16]; opaque mailbox[32]; opaque binding[32]; } doors<V>; }   // binding: 🔏 door binding
SignedRoster { opaque roster<V>; opaque signature<V>; }                                     // ML-DSA-87 over "yo roster v1" || roster
Mailbox  { uint8 kind; opaque id<V>; opaque public_key<V>; opaque sealed_key<V>; opaque verifier<V>; }   // verifier: doors only
VaultWrite { uint64 replaces; Vault vault; SignedRoster roster; optional<BoundIdentity> identity; Mailbox mailboxes<V>; optional<uint8> remove; }
VaultState { UserId user_id; Vault vault; SignedRoster roster; BoundIdentity identity; Mailbox mailboxes<V>; PendingMailbox pending<V>; }
PendingMailbox { opaque device_key[32]; opaque public_key<V>; }   // public_key: an OfferedMailbox as the device sent it
OfferedMailbox { opaque public_key<V>; uint64 serial; opaque admit[32]; opaque by_account_key<V>; }
                 // XEdDSA over "yo vault mailbox offer v1" ‖ user_id ‖ device_key ‖ serial (8 bytes, big endian) ‖ admit ‖
                 // public_key; serial: the vault's when offered; admit: SHA-256 of the admit token it came in with, or zeros
DoorOpen { opaque username<V>; VaultState state; }
```
- ML-DSA-87 is pure (empty context) and hedged; ML-KEM-1024 encapsulation keys MUST pass FIPS 203's modulus check. Nothing here is hybrid: Oy owns both ends.
- **Writes.** A write replaces the vault and its whole mailbox set when the stored serial is `replaces` (0: none), else `409` with the current `VaultState`; two devices migrating at once make one vault. The hub MUST check: the first write's `BoundIdentity` (both signatures, this user, this account's `🔐 account key`), kept for good and never replaced; the binding's `app` this account's app (the network's name is the clients' to check); every roster's signature by
it, its user, its `vault_hash` against the vault and its `previous` (Chain, below), `serial = replaces + 1 = vault.serial` (a first write: `serial = vault.serial`, any from 1: a vault made
again begins above the one before); that the roster lists the account's devices as they are (without `remove`), else `409 devices`; that the mailboxes are exactly the roster's doors and the devices with a mailbox; door ids unique within the app (`409`). `remove` takes that device out in the same write and the hub removes it (§4.2); clients SHOULD name the device's key beside it (`?key=`), and the hub MUST answer `404` and write nothing if the number is another device's; `DELETE /devices/{n}` is `409 vault` for an account with a vault.
- **Scope.** The app pins the network's name and its own, as it pins the hub's keys; a binding names both, and a device
  takes an identity (its own, a door's, a contact's) only bound for its network and app: an identity bound on a test
  network or for another app is none here. Without them pinned a device has no vault.
- **Devices check** every `VaultState` before using it: the binding (its scope) against the pinned `🔐 account key`, the roster's signature and its `identity`, its serial equal to the vault's and not below the highest they saw (an older hub copy cannot bring back a removed device or door), the mailboxes against the roster, and `vault_hash` against the vault. A vault key opened from a mailbox (a device's, or a door's) counts only if its commitment is the roster's `vault_commit`, else `vault key`: a mailbox's public half is the hub's, so a hub could seal a key of its own to it, never sign for one. The vault opened counts only with the bound identity's seed and the account's secret in it, and its `"enforced"` is taken before a write chooses the members. Every write carries the commitments of its new vault key and vault (a device taken out: a new key, a new commitment).
- **Door binding.** Every door in the roster carries its `🔏 door binding` to the account's user id and identity, made with the door's secret when the door is added and carried over by every write (the identity never changes). A device opening the vault through a door takes it only if the roster names that door with the binding it derives itself for the binding's user id and identity key, else `door binding`. A door's public half is the hub's, so a hub could sign a roster and seal a vault of its own (its own identity and account, consistent in itself) to the door's mailbox; it cannot make the binding, which needs the door's secret.
- **Chain.** Every roster names the one it replaces (`previous`); the hub refuses a write whose roster names another than the one it holds, or a first one (or one made again) that names any. A roster is self-contained (user, identity, serial, chain, commitments, devices, doors): what a transparency log takes as it is (§5.2).
- **Recovery key.** Made on the device and shown once to be written down; the device keeps only its door's public half (in the mailboxes), which is all a new vault key needs: after a device is taken out, the vault key is sealed again to the recovery key's mailbox. A lost recovery key is never shown again: a new one replaces it (a new vault key, the door before gone). The synced keychain item holds the keychain door's secret, never the recovery key.
- **Keychain doors.** One per cloud account or phone that backs the account up: a device adds its own beside the others (no new vault key: nothing loses access) and MUST NOT take another's out for it. It keeps the new secret in its state before it writes the vault and hands the same one out until its app saved it, so an answer lost leaves no door nobody knows; one whose door was there and is gone was taken out, and is never made again. A device whose keychain item no longer opens the vault makes a new door; one whose item was deleted does not. The vault notes which devices have a door's secret, `"keychain_devices"`: device keys by door id (all hex, a list each; a device has one door): the one that made it, came in through it, or found it in its keychain; a device no longer the account's goes from the lists, its door stays with an empty one. What a device changes about doors (which one is its, one made, one closed) it decides on the vault it just read, in the write that replaces it; read again on `409`, decided again. A device in through a door writes itself into the vault of now: under the door's key, or opened through the door again, never the copy it came with. A device that goes over to another door, or that the person takes out, takes along the door no other device has, in the same write (it keeps the secret), under a new vault key; one that goes any other way closes none. A device taken out that is noted at no door (a client of before) takes along every keychain door that no device is noted for: one may be its. One door alone goes by its id, under a new vault key. At most 8 keychain doors and 7 passkeys, with the recovery key the 16 a hub takes: full, a new keychain door takes the place of the oldest one noted for no device (under a new vault key); with none such it is refused, never another door dropped. Where a door of another kind would be one too many (a build of before makes more passkeys), room is made the same way. A client of Oy up to 0.8.0 takes out all other keychain doors when it makes its own and notes no devices (it keeps the field as it is): the others make theirs anew at their next start, so nothing goes back and forth, but until then only its door opens the vault; and a device it takes out keeps its door.
- **Membership.** In the dry run a write lists the account's devices as the hub lists them (they come and go by the old path). Once enforced the signed roster says who they are: a write lists the roster's devices the hub still has, the writing device, and a device it lets in now by a signed offer; a device the hub lists beyond those is not taken in (a registered device not let in yet blocks no write: the hub checks only that each device the roster names is the account's, with its number, `409 devices`). A device the hub no longer lists drops out and the write is under a new vault key: a hub that drops one wrongly locks it out (it comes back by linking again), it never gets a key to anyone. A device is taken out by the number the roster gives it (`remove`), never by one the hub's lookup maps; a number the roster does not list (a device not let in, one linked in the dry run since the last write, a removal left half done) is the hub's device of that number: it goes at the hub, and the write MUST NOT list it. Where the hub gives a number the roster does not have to a device it lists by another, nothing is written; a device chosen by its key goes by the roster's number. `404` to the write: the hub no longer has that device, the roster may; the vault is read again and the device looked for by its key, never by its number again. A removal MUST write the vault under a new vault key each time, also where neither the signed roster nor the hub has the device (any more) or another device was first. Only after that write is it said to be gone. A device without a mailbox in a newer vault is out and writes nothing over it. Device names and the device a removal picks go by the roster's numbers; a device encrypts to and takes from its own account's devices only as the roster lists them once enforced (a hub could name one of its own). The vault's first roster takes the devices and numbers the hub lists then (each let in by the account key).
- **Registration.** For an account with a vault the hub takes a device (§4.2) only with `Yo-Door: ID.TOKEN` of one of its doors or `Yo-Admit: TOKEN` (an admit token a signed-in device opened, one use, 10 minutes); the account key alone is `403`. `Yo-Password` sets the new device's hub password. A device in through a door then writes the vault under a new vault key with itself in the roster.
- **Hub password.** Inside OHTTP a device MAY send `Yo-Device` and `Yo-Password` instead of `Yo-Time` and `Yo-Signature` (§4.1); the hub compares SHA-256 in constant time. Never outside OHTTP (`426`). The device auth key stays until the cutoff (§5.2).
- **Siblings and linking.** A device without the vault key offers its mailbox key (`PUT /vault/mailbox`, an `OfferedMailbox` the account key signed for this user and device; the hub refuses another). A device holding the vault seals the key to it only if the offer's signature holds, its serial is the vault's of now (an offer the hub kept, a removed device's, is for a vault gone by; a waiting device offers again at each vault step), the account lists the device, and the signed roster lists that device without a mailbox (a sibling from before the vault), or the device is not listed and the offer names the hash of an admit token this device opened within 10 minutes (linking, §2.5; it keeps each one it opened), or the vault is in its dry run (rollout above). A device that held the vault as the old path went off takes the account's devices into the roster once more as in the dry run, with its first write or look at the vault after that: one linked by the old path until then, and not listed yet, comes in, a later one does not. A device that comes in itself, by a door or a link, held none: it takes in nobody so, and reads no storage before it has opened the vault. A waiting device offers again also within its syncs while the storage does not open to it. A device the roster lists and the account no longer has takes the vault key with it: the next write is under a new one.
- **Contacts.** A lookup with flag 8 (`LOOKUP_IDENTITY`, with 2+4) answers `LookupIdentity { LookupBot; optional<IdentityProof { BoundIdentity identity; SignedRoster roster; }> }` (a hub before it: `LookupBot`). Clients pin another account's identity on first sight, as its account key, and from then on refuse a lookup without it, with another identity, with a binding to another account or user, or with a roster older than seen. Clients MUST NOT encrypt to, and MUST NOT take content from, a contact's device its latest roster does not list, also when the hub's lookup lists it (a device registered and never let into the vault, or one of the hub's); a `409 Devices` naming one makes them look the contact up again.
- **Profile key, device names and passkey notes** are fields of the vault, as `"keychain_devices"` is (above): `"profile_key"` (base64url) with `"profile_key_gen"`, the newer generation winning (a block rotates it, §3.3), `"device_names"` by device key (hex), and `"passkeys"` by door id (hex), holding each passkey's name and WebAuthn credential id (base64url). Only devices read them; the hub sees ciphertext.
- **Backup v3.** Once the vault holds, the device deletes the backup record (`DELETE /backup`, an account with a vault only) and writes none again; the doors replace it.
- **Door fetch.** `GET /door/{id}` with `Yo-Door-Token`: anonymous, a failure `404` whatever failed, and it counts as 30 requests of its address (§4.1).
- **Backup status.** The vault notes its doors. A recovery key counts as safe once confirmed (typed back or its code saved), a passkey once made; the keychain door only "probably" (a cloud account signed in), confirmed once it opened the vault on another device.

**Migration** (one time, at app start, only where the hub names `vault`): the device makes the identity, the vault key, the keychain door's secret and, if it holds it, the recovery key's door; writes the vault with the binding; checks at the hub that it is there and opens through the keychain door; sets its hub password; only then the app replaces the synced keychain item's identity with the keychain door's secret. A failure changes nothing and the next start tries again.

**Made again** (a test network's reset: its operator deletes an app's vaults, `[apps.NAME] vault_reset`, for a new
binding or roster format; never an app of real people): only a test network's build, which says so itself (the hub
cannot: on any other build a hub that answers `204` for a vault the device holds is withholding it, and nothing
changes). There a device that holds the vault and finds none at the hub reads the storage under the vault key of now
and makes the vault again with its next migration, with the same identity, account secret and contents,
so contacts keep their pin; a new vault key and keychain door (handed out as at the migration); a passkey's door goes
(added again), and the recovery key's too unless a vault of an older build still kept the key (a new one is made); the devices of the last roster it checked that the hub still lists (never one only the hub names); the
first serial above the highest it saw. Until then it keeps the vault before (its storage key, its devices by the
roster). A sibling second, or one that finds a newer vault listing it without a mailbox, keeps the vault before,
offers its mailbox and writes nothing over the new one until it is let in. The storage (§4.3) is sealed under the storage key from the next write; readers take the account-key one until then (§4.3, New key). The account key, as before, stays the libsignal identity.

## 3. Session
### 3.1 Sessions
libsignal handles setup, ratchets, healing and reordering (PQXDH, Double Ratchet, Sesame, §5). OyIP defines `🔐 prekeys`, addresses and session start. Each device pair has one session at `ProtocolAddress(ACI(user id), device number)`. Its identity must match the pinned `🔐 account key`. After first contact, use the pinned id and session.
```mermaid
sequenceDiagram
  participant S as Sender
  participant H as Hub
  participant R as Recipient
  S->>H: lookup (flag 1)
  H-->>S: 🔐 account key, bundles
  Note over S: pin key, process bundle
  S->>H: PreKeySignalMessage
  H->>R: PreKeySignalMessage
  R-->>S: first answer
  Note over S,R: SignalMessage from now on
```
```
SignedPrekey { uint32 id; opaque key<V>; opaque signature<V>; }
Prekey { uint32 id; opaque key<V>; }
Prekeys { optional<SignedPrekey> signed, last_resort; Prekey one_time<V>; SignedPrekey kyber<V>; }
Bundle { opaque device_key[32]; uint32 registration_id; SignedPrekey signed, kyber; optional<Prekey> one_time; }
```
```mermaid
sequenceDiagram
  participant D as Device
  participant H as Hub
  D->>H: register: signed EC, last-resort Kyber, 32 one-time keys per kind
  H-->>D: inbox: prekeys_left < 16
  D->>H: PUT /prekeys (400 → regenerate)
  D->>H: weekly: new signed + last-resort
  Note over D: old ones kept 31 days
```
- The hub assigns the lowest free device number (1–127) that was not in use in the last 25 h, else the one out of use longest. A user has at most 16 devices with distinct keys and numbers. Both ends MUST bind both addresses into the MAC.
- Clients MUST choose a random nonzero 14-bit registration id and MUST increase `🔐 prekey` ids monotonically. They SHOULD rotate signed and last-resort keys weekly, refill below 16 one-time keys, keep replaced keys 31 days and keep the newest 128 private `🔐 one-time keys` per kind. Clients MUST reject a repeated base key on a last-resort Kyber prekey (≤ 20,000 markers).
- Without a bundle, senders SHOULD queue, report `Outdated` and retry at most hourly until the device opens a session. Clients MUST look up a typed username that is not a pinned contact; a typed name of a pinned contact resolves locally to its account, like picking it from the list. Clients SHOULD refresh pinned contacts on failure.
- Receivers MUST match content by the pinned `🔐 account key`, else look it up, and MUST drop unknown keys. First content raises `NewChat`.
### 3.2 Messages
The sender posts all device copies together. The hub accepts only a current roster. Acceptance is final. Clients keep a persistent outbox and an ordered inbox, so crashes lose nothing.
```mermaid
sequenceDiagram
  participant S as Sender
  participant H as Hub
  participant R as Recipient devices
  Note over S: encrypt once per device
  S->>H: POST /inbox/{user}, Yo-Devices
  H-->>S: 409 Devices (stale list)
  Note over S: new sessions, encrypt again
  S->>H: POST /inbox/{user}
  H-->>S: 202
  H->>R: push
  R->>H: GET /inbox
  H-->>R: envelopes
  Note over R: own copy, decrypt, persist
  R->>H: POST /inbox/ack
```
```
Plain { optional<UserId> to; opaque content<V>; }          // to: the recipient, on a sent transcript to own devices
ForDevice { opaque device_key[32]; uint8 kind; opaque message<V>; }   // kind 0 Signal, 1 PreKey, 2 Plaintext
Payload { opaque account_key[32], device_key[32]; uint8 device_id; uint64 sent_at; ForDevice copies<V>; }
Device { opaque key[32]; uint8 id; }
Devices { opaque account_key[32]; Device devices<V>; }
CopyFor { uint8 device; opaque envelope<V>; }
Copies { CopyFor copies<V>; }
devices_hash = SHA-256("yo devices v1" || account_key || sorted device keys)
```
- `sent_at` is in milliseconds and MUST increase strictly per sending device.
- `Yo-Copies: 1`, required (else `400`): `Copies`, one bucket-sized envelope per device, ≤ 256 KiB total. Missing copies skipped.
- The hub MUST validate device numbers, MUST store all supplied envelopes (subsets too) and MUST NOT reuse inbox ids. Inbox ids are opaque: clients MUST NOT assume they are dense or increase across fetches; a fetch returns every envelope not yet acked.
- Receivers SHOULD drop duplicates: the last 2000 plaintexts per sender device and the last 2000 opened hashes.
- Self-delivery MUST be identified and signed; the hub MUST reject sealed self-delivery. It excludes the sender and is never a request.

**Own devices.** Clients track their own list like a contact's and trust the first one. Siblings learn chats and groups from storage (§4.3). A device that changed a group MUST send the group message (type 8) it sends the members to its siblings too; a sibling in that group asks the hub for it and tells nobody.
```mermaid
sequenceDiagram
  participant N as New phone
  participant H as Hub
  participant B as Sibling
  participant C as Contact
  N->>H: POST /register
  N->>B: Sync StorageChanged
  B->>H: fetch device list
  Note over B: DeviceAdded
  C->>H: POST /inbox
  H-->>C: 409 Devices
  Note over C: new session
```
Clients SHOULD fetch the list after registration (a new account after one day) and daily, and MUST fetch it on `409` and on content from an unknown sibling. Only own devices raise `DeviceAdded`.

**Sent transcripts.** A 1:1 message also goes, with `to` set to the recipient, to every own device on the current signed list, except one the list dropped before (removed or replaced) that the hub lists again (a copy still waiting for it goes too); a device listed after this one joined raises `DeviceAdded`. The receiving device shows it as sent and marks a known contact accepted; it MUST NOT create a contact for an unknown `to`. For a contact it accepted (never a stranger's request it has not said yes to), the sender SHOULD add the recipient's username as it knows it (`With` 8, inside the session like the rest), so an own device that does not know the contact yet (one added since its last storage read) needs no lookup by user id: it MUST take the name only from an own device's transcript and only if it is a username (§2.2), takes it for a contact it knows without one, else keeps it (≤ 64) until the storage brings the contact; a name it knows stays. Receivers skip `With` 8 elsewhere; older ones skip it as an unknown kind. Groups have no transcripts. Clients SHOULD fetch bundles only for pending deliveries and MUST put self and usable sessions in `except`.

- **Outbox.** Clients MUST persist the advanced ratchet before posting. They SHOULD queue offline and encrypt at dispatch, SHOULD retry on network errors, `429`, `426`, `5xx` and `507`, and MUST drop on `400`, request `403`, `404` or `413`. A `404` marks the contact gone (`NotOnYo`).
- **Inbox.** Clients MUST persist before acknowledging; delivery is at least once. They SHOULD ack full batches of 100 before the next fetch, SHOULD show each batch before the next while the user looks on, and run acks, receipts, errors, `🔐 prekeys`, outbox and storage after the inbox read (`after_sync`). Parked envelopes MUST be retried in order; above 256 the oldest MAY be dropped.
- **Left out.** A device that was off for long may miss messages its account's others have: it was dormant (§2.1), it had no room, or it did not fetch while they were kept (§4.1). No other device or sender sends them later. The hub notes that alone, once per device, with the time: no sender, no number, no content. It notes only what is certain: a message that a contact or a group member marked as shown (`Yo-Urgent: true`), never a receipt, a request or the account's own; and a device that fetches while its messages are kept misses none, the note gone. A fetch with `missed=1` is then answered `209` in place of `200`, the same body, until the device says `DELETE /inbox/missed`; a long poll at once. A client that knows MUST NOT ask again before it said so, and one that cannot tell the user (a notification extension) MUST NOT ask. The app SHOULD tell the user once that messages are missing on this device. A client that does not ask, and a hub from before, change nothing.
- **Media.** A blob ack means stored, not viewed. Clients SHOULD NOT resend a `Media` among the last 100 per recipient; new members still get theirs. What becomes of media once shown (kept, or deleted with its key) is the app's.

```
Frame { uint16 version = 1; uint64 sent_at; uint16 type; opaque body<V>; }
With { uint16 kind; opaque data<V>; }
Media { opaque id[16], key[32], sha256[32]; uint32 size; uint16 width, height; }
GroupTag { opaque key[32]; uint32 revision; }
Read { optional<UserId> user; optional<GroupIdentifier> group; uint64 through_sent_at; }
```
A message is a `Frame`. OyIP defines the control types below, which every client handles alike, and five attachment kinds every client reads on an app message. Every other type, and the attachment kinds 1–5 and 9–255, are the app's (§4.4); 256 and up are OyIP's: Yo's are YoIP's, in the Yo repository (type 1 a Yo, with a photo or a video; type 14 a service's connection). A type the app takes itself (one-to-one, once; Yo's 14) never shows as a message: the client hands it to the app with the app's storage fields (§4.3), and keeps nothing of it.

| Type / kind | Body | Shown | Rule |
|---|---|---|---|
| app types (1, 3–5, 7, 9, 14 and up) | empty or `With with<V>` | the app's | sorted, unique by kind |
| ↳ `With` 6 group | `GroupTag` | | §3.4 |
| ↳ `With` 7 `🔑 profile key` | `opaque key[32]; uint32 generation` | | §3.3 |
| ↳ `With` 8 name | `opaque name<1..64>` (UTF-8) | | sent transcripts only (above) |
| ↳ `With` 256 sender key | libsignal `SenderKeyDistributionMessage` | | a group's messages only |
| ↳ `With` 257 reads | `opaque epoch[8]` | | a group's messages and receipts only (Capability, below) |
| 0 MessageKey | `uint64 sent_at; opaque seed[32], signing_key[32]` | no | 1.1's answer to an ask (§3.4); no longer sent, opens nothing |
| 2 Profile | `opaque name<1..32>` | no | the sender's display name |
| 6 Receipt | empty or `With with<V>` | no | answers a session (Receipts, below) |
| 8 Group | `GroupTag` | no | change notice (§3.4) |
| 10 ProfileKey | `opaque key[32]` | no | §3.3 |
| 11 Probe, 12 ProbeReply | `opaque token[32]` | no | round trip; no events or state |
| 13 Sync | `uint8 kind`, body | no | own account only |

- Sync kinds: 0 Read (`Read reads<V>`, 1–100; clears sibling notifications and lowers the sibling's unread count through `sent_at`) · 1 StorageChanged (§4.3) · unknown: skipped, kept.
- A message counts as seen for the account once one of its devices shows it; senders learn nothing of it (a receipt, type 6, says only that a session moved on).
- Receivers MUST reject an unknown version; unknown types and kinds follow §4.1.
- A **shown** message is an app message a person sent (the app says which of its types, `AppContent::shown`); control messages are never shown. Shown messages are what carries the profile key (§3.3), is urgent (§4.2; not their own-account copies) and counts as unread. An app MAY reserve app types it does not use.
- Media a message names uses a fresh ChaCha20-Poly1305 key, zero nonce and empty AAD (§4.3); the blob holds only ciphertext. Receivers MUST check sizes against the decoded bytes.

**Capability.** A device that reads a group's messages encrypted once for the whole group says so with `With` 257, on every message it sends to a group. Its epoch is random and MUST be a new one once the device lost the sender keys it held. A device that only reads says it with its receipts, but only to a device that said it too: others refuse a receipt that is not empty. A message to a group without it, newer than the last one with it, takes it back. A message between two people never carries it. A device that neither writes to the group nor sends receipts never says it: its account gets deliveries of its own for good, which costs its senders one request each and nobody else anything.

**Receipts.** A receipt lets a session move on when its device has nothing else to say: it ends the sender's prekey messages (each about 1.7 KB larger, and a session never answered ends after 30 days) and carries this side's part of the healing. Everything but a receipt is answered, within §3.3; a group's Yo only when it is shown, so one held (§3.4) not before, and one dropped never. When is the app's fixed choice, for messages between two people and for groups apart (`Client::set_receipts`), never the hub's:
- `Every`: one per contact per sync that brought something. The client library's default.
- `Rare { after }`: on a new session or one started again always, else only if this device sent nothing on that session for `after` (1 hour to 7 days, less a random part of its last third). Counted per session, so per device of the other side; anything sent on it is the answer. It goes with the first work after a sync from a random moment within 10 minutes on, without a wake-up of its own, so that a group's devices do not answer one message in the same second. There is no "never".
- Clients with different choices, and older ones (always `Every`), share chats and groups: a sender MUST NOT wait for a receipt, and an app that shows "delivered" MUST take a missing one as unknown, not as failed.
- What it costs: a receipt is an envelope like any other to the hub (a send, a row and an acknowledgement for each device it goes to), and to whoever watches the hub it is a device that answers just after it fetched. With `Every` one message to a group of n brings n − 1 of them for each device its members read with; with `Rare` a busy group brings next to none. In return a device that only reads heals more slowly: its sessions' keys turn about once per `after`, and a post-quantum step (SPQR sends its keys in pieces) takes 35 to 45 of its messages on the session: with `after` six hours about eight days, with a day four to five weeks, against about two days with `Every` where 20 messages come a day. Where one comes a day it is about six weeks with any of them. An app that shows "delivered" needs `Every`.

**Decryption errors.** The receiver asks the sender to start over. Senders resend only their own, still-held content (§5).
```mermaid
sequenceDiagram
  participant R as Receiver
  participant S as Sender device
  Note over R: decrypt fails
  R->>S: DecryptionErrorMessage::for_original
  Note over S: own number? contact or sibling?<br/>ratchet key matches: archive
  alt still held (last 100)
    S->>R: resend sent_at, fresh session
  else
    S->>R: Receipt (if the session was archived)
  end
```
- Error: out-of-session `PlaintextContent` with ratchet key, `sent_at`, sender number. Clients SHOULD keep ≤ 100 pending per contact and for siblings, and the last 100 shown messages to each contact, whatever chat they were in, to send again; no time ends that.
- Before a sender's first decryption, receivers MAY look up its `🔐 account key` and check its roster, within the limits on lookups (§4.1); a second new device of the same user SHOULD be looked up at once, too. A client SHOULD try an envelope parked for this again when the next lookup may be made, without waiting for another push. They MUST discard unverified claims and MUST pin only after opening, or after an error if the roster confirms key and number.
- If another device holds the number, receivers MUST decrypt in a transaction and commit only after roster confirmation; they SHOULD park the envelope while the check is unavailable.
- Parked envelopes keep per-sender order: a parked sender's later envelopes wait behind it. A lookup refused by its limit parks and acks the envelope, and no other is made for its time. Without room to park it, the envelope SHOULD stay unacked while the rest of the page is read, until lookups are refused for 10 minutes without one answered; whatever is dropped after that, the user MUST be told that messages are missing. A device not known yet SHOULD be asked for at once, also right after another of the same account, so that no later envelope waits for it. Of a parked envelope only the device's own copy is kept; when there is no more room, a contact's envelope MUST NOT go for a stranger's. An error from an unknown sibling is dropped.
- **Removed devices.** What the hub took from a contact's device before its account removed it is still shown when it is read after the receiver learned of the removal. The receiver keeps the session of a device that leaves the list, if a roster it checked listed it, for 1 hour from then, ≤ 2 a contact, only to open what comes: nothing is encrypted to it. One the hub leaves out without telling a removal may be dormant (§2.1): its session is kept up to 100 days, ≤ 4 a contact beside those removed, and for 1 hour once the removal is told. A message of its that begins a session (a prekey message, its first Yo to this device) is opened too, but only one in time as below, before any prekey is used; that session is kept aside like the other. It MUST show only what came sealed with an inbox `received_ms` more than 5 s before the removal by the hub (`LOOKUP_REMOVED`), and MUST drop the rest, counted for diagnostics; the sender's `sent_at` decides nothing. A parked envelope keeps its `received_ms`. From a hub that does not tell the removal nothing is taken. A device the list names again was only left out (dormant): it goes on in the session kept, and what it sent meanwhile is shown. A receiver that gets something from a device it knows as left out MUST ask after that device (`LOOKUP_LATE`), so a hub that has not heard of its waking names it.
- A lookup with flag 16 (`LOOKUP_REMOVED`, with 2+4+8) answers `LookupRemoved { LookupIdentity; RemovedDevice { opaque key[32]; uint64 at_ms; } removed<V>; }`: of the device keys in `except`, those the account removed in the last 30 days, never others (a hub before it: `LookupIdentity`). The time is that of the roster that left the device out, or of its removal, whichever is first.
- **Removed devices never seen.** A device linked and removed while the receiver was away was in no list it checked. What such a device sent is shown too, on the account's own word only. The receiver asks with flag 32 (`LOOKUP_LATE`, with 2+4+8+16; the device's key first in `except`): the answer is `LookupLate { LookupRemoved; optional<LateProof> }`, `LateProof { BoundIdentity; LateRoster { opaque key[32]; uint64 until_ms; SignedRoster } rosters<V>; }`, for ≤ 2 of the removed ones: the last roster the account signed with the device in it, and until when it was the account's. The hub keeps it from the vault write that leaves the device out (≤ 16 an account, 30 days); for one gone from the hub alone it is the present one. The receiver MUST check that the identity is bound to the account key it knows (and is the one pinned, the roster no newer than the one seen, where it has pinned one), that the roster is signed by it and lists key **and** number as the sender certificate names it, and that `received_ms` is more than 5 s before both `until_ms` and the removal. Then the device counts as removed, as above. With anything missing (a hub before it) or not agreeing it MUST drop the message. A receiver that does not know the account yet (a device just linked) does the same with the account key the hub named for the sender, but only for a sealed message that opens in a session with that key; with the day's recovery lookups used up it drops it. So what the hub took in the last 5 s before the removal is lost to a device that never saw the other listed: the time of the message and that of the removal can be of two nodes, each clock up to 2 s off (§4.5), and a removed device MUST NOT be heard for what it sent after. In one inbox answer the hub is asked after further such devices at most once a minute a number, within the day's recovery lookups.
- **Removed devices never seen, no vault.** An account without a vault signs no roster: the hub's list says which devices are its, as for every listed device. So here: the receiver MUST show the message if the answer names a removal time for the device and neither an identity nor a `LateProof`, the receiver has pinned no identity of the account, the message came sealed and opens in a session with the account key, and `received_ms` is more than 5 s before the removal. Else it MUST drop it.
- **Sent, by a device still listed.** The hub takes a sealed message whoever sends it, so its `202` does not say that the sender is still one of its account; the answer to a signed request does. A client MUST NOT report a message as sent once a signed request of the same send, as the copy for its own devices, was answered `410`. A client that knows of other devices of its account SHOULD ask once with a signed request (`GET /devices`): before a message goes again that a `409` held up, and it goes only on a `200` (no answer: it waits, everyone else's go on); and after the `202` of one whose copy for the own devices had no answer (none, or a `5xx` but `507`), or that goes again after no answer, a `5xx` or a `429`. No answer to the latter holds nothing back. A message taken at once asks nothing. A client that knows of no other device SHOULD NOT ask: the question would tell the hub who wrote just now.
- Senders MUST resend group content only while both are members (for one message's key, type 0, see §3.4) and MUST NOT resend sync. Receivers MUST NOT treat an identified envelope alone as proof of its sender.
### 3.3 Contacts
Clients show, hold or block incoming content by contact state. The hub checks a profile-derived `🔑 access key` to filter strangers without learning contacts.
```mermaid
sequenceDiagram
  participant S as Stranger
  participant H as Hub
  participant Y as You
  S->>H: signed request
  H->>Y: held as request
  Y->>S: accept: receipt, 🔑 profile key
  S->>H: sealed, Yo-Access
  H->>Y: 🔑 access key ok, shown
  Note over Y: block: new 🔑 profile key
  Y->>H: new check
  S->>H: sealed, old key
  H-->>S: 403
```

| State | When |
|---|---|
| contact | you sent, chatted via lookup, added, accepted or replied |
| removed | removal (`r`, §4.3), also after restore; adding or a shown message restores it |
| request | any other inbound shown message; nothing goes back until accepted (see Requests below) |

**Hub admission.** The hub MUST accept contact deliveries with a matching `🔑 access key` or endorsement, signed requests under §4.1, and deliveries to legacy recipients without a check. An unsigned one that shows an earlier `🔑 access key` and carries `Yo-Retired: word` it takes only as below (Earlier keys). It MUST reject other unsigned deliveries with `403`.

- **`🔑 Profile key`.** One zkgroup `ProfileKey` per account. Clients MUST attach it to every shown app message (§3.2) to contacts and joined members (`With` 7) and MUST send type 10 before first content, on acceptance, rotation and unblock. Generations start at 1. An older key MUST NOT replace a newer one: the later generation wins; where one is not told (type 10, storage), the message made later, none later than the hub took it; a key left for a newer one or refused by the hub MUST NOT come back beside one held, unless a later message names it with a generation not below the latest seen: a node may refuse a new key it has not heard of yet. Receivers SHOULD keep such keys: when the hub refuses the one held, the next best goes at once, sealed. Receivers MUST accept type 10 even from blocked senders.
- **`🔑 Access key`.** Senders MUST put the 16 bytes from `derive_access_key` as base64url in `Yo-Access` (their own for siblings). Each client MUST publish `AccessKey { check[32], uint8 requests_open, commitment<V> }` signed. The hub MUST store only `SHA-256("yo access key" || access key)` and compare in constant time.
- **Earlier keys.** Two friends whose keys both changed can each hold only an earlier key of the other. One word gets through with it: a sender whose friend's key was refused MUST send its own type 10 with `Yo-Retired: word`, sealed, showing the latest of the friend's keys it has, on `403` the next; a `202` does not confirm that key. After a `202` it MUST NOT send another within a minute, nor more than 2 a day, until a key of the friend's comes that it has not seen. While that word waits, also for a `429`, nothing else to the friend waits for it: the latest key it has SHOULD be tried again after a minute, as the hub may not have known it yet. A key the hub was not told of when the next one was made SHOULD be told to it after the present one, as an earlier key only (`PUT /access-key/earlier`, signed, its check): the hub MUST keep the present key, and count it among the 8, good for 30 days from then, one it has already for no longer than before. A device MUST NOT tell the hub of an earlier key in any other way. Nothing else goes so. The hub MUST keep the checks, never the keys, of a user's latest 8 earlier access keys, the same on every node, each good for 30 days after it was replaced, and delete them with the account; the present key is none of them. A device that knows this path says `Yo-Takes: earlier` with every `GET /inbox`; the hub notes it for the mesh and MUST give what came so to such devices only. With none among the copies, over 4 KiB, or without the mark the answer is `403`, as ever; a hub that does not know the mark ignores it. The hub MUST read behind a barrier first, put the byte `0x5e` before each envelope (a sender's own is `400`), take at most 32 a day for one account at a node with each earlier key and 128 with all of them (`429` naming the recipient, the same for both), so that one key used up takes no room from another (a node MAY count them in memory only, anew after a restart). Neither depends on what waits for a device: the answer would tell when it fetched. One it answers with `404`, `409` or `429` for the recipient's bytes (§4.1) it does not count, for the first 32 a day with each key; it MUST count those after. It MUST NOT push for what comes so, nor note it as left out (§3.2). From an envelope so marked the device MUST take nothing but type 10 of a friend the account accepts, from a device it knows, or of a friend it knows no device of yet (another device of the account added them), whose account key it then pins as with a first message; it then sends its own key back sealed. All else it MUST drop: no receipt, no decryption error, no lookup, nothing shown.
- **Rotation.** In this order: the new key into the storage (§4.3), type 10 to every contact and member, then the check to the hub, at most a minute later though some could not be told. So whoever is refused with the old key has the new one in the inbox, also two who rotate at the same time; the blocked one gains nothing, as the device drops theirs from the block on. A type 10 of the key before that still waits MUST NOT go. A device MUST answer type 10 from a contact with a receipt at once, however rare its other receipts are (stateless ones send none). Until a contact's device showed that it has the key (something sealed the hub took after the type 10 and over a minute after it had the new check; with a group in common, whose endorsement may stand for the key, a receipt), type 10 SHOULD go again after 5 min, 1 h, 1, 7 and then every 14 days. Repeated by itself it MUST only go sealed, never as a request, and at most one MUST wait in the outbox per contact. One for a member of a group left since, no contact, MUST NOT go signed. Nor MUST one to a contact the user did not write to, add, accept or unblock on this device, whatever else it knows of them: the device where the user did gave them the key, and gives them a newer one it takes from the storage or the vault while they have not answered; from here it waits until it can go sealed. Of two keys of the account the later generation wins on its devices. A device that finds another key of its own one's generation in the storage, or an earlier one written there after its own, MUST make a new one: who made that did not know of this one's block, or the other way round. Adding a device changes no key: a device without one MUST take the storage's, MUST NOT make one while it cannot open the storage, and MUST have the first key in the storage before it tells the hub or any contact. Two devices can still each have made a first one (generation 1). With nobody blocked on the device, the one the storage says was given out (`"pd"`) stays, else the storage's, and it goes to every contact. One from the vault MUST NOT be written into the storage. One taken from either while a block here is not yet told to the hub MUST be replaced by a new one. One that learns from the storage of a block of someone it gave the current key to MUST make a new one too. While the account has other devices, whom the user accepts MUST be in the storage before they are given the key for the first time (a `429` for the storage holds it back no longer). A device that has not read the storage yet does not know whom the others blocked: until then it MUST NOT give the key to anyone, in type 10 or with a message. Another device of the account that has the new key tells the hub of it 2 min on, should the one that made it not have. One that finds the rotation unfinished 10 min on, or the device that made it removed, finishes it; before that it MUST NOT tell the hub. The device that made the key goes on with it at once, also after an update from an app that did not note how far it was. Until then some contacts can hold only the old key: about 10 min if the first device is gone, and with no other device until it runs again. Two friends whose keys both changed find each other by type 10 (Earlier keys).
- **Contacts.** What goes to one whose `🔑 profile key` is here MUST go sealed or wait (§4.1), never identified.
- **Identified contacts** (their key is not here). Clients SHOULD send them the current key first, at most once a minute. On request `429` the sender MUST hold that recipient's envelopes until expiry or key arrival; the priority key MAY still go.
- **Blocking.** Blocks are local. Clients MUST rotate the key at once, MUST discard blocked messages unseen and MUST pause sends until unblock. What was written during a block and comes after it (the sender's client held it for the key) MUST be discarded the same: the storage has each block's times (`bs`, §4.3; to 0 while it lasts), the message its own; in doubt (written within a minute before the end, the end not noted or still to come, the device's clock and the hub's time not the same) it is shown. The times are forgotten 30 days after. With `ro` off (default on, §4.3) they MUST drop strangers and unjoined groups silently; the hub is unchanged.
- **Requests.** Clients MUST NOT send receipts, profile keys or decryption errors to a sender whose shown message waits as a request, until it is accepted (accepting, adding or replying); what they say in a group both are in and this account joined is answered all the same. A sender with no such message (none opened, only control messages, or a declined request) still gets decryption errors (§3.2), so its session heals. A receipt to a friend MUST NOT go signed, nor a decryption error to one the user did not write to from this device: it waits for their key.
- **Rejection.** On keyed `403` the sender MUST use that key no more and keep the envelope, and SHOULD read the inbox and retry with a fresh key; it MAY try the latest key again, sealed, after 3 s, 9 s and 27 s, then once a minute, after 10 min once an hour, as the hub may not have been told of it yet; of several of one generation, each in turn. Where the hub refused it and took an earlier key of theirs, it MAY go first again at those times, the earlier one right after it. A sibling's later key in the storage MUST NOT be forgotten with it. To a friend without one it MUST wait, never go as a request by itself, nor SHOULD the sender look the friend, or a member of a group in common, up: both name the two to the hub. It goes with the key (sent on rotation, on unblock and with every shown message) or a group's endorsement (§3.4). Blocking stays local: the client MUST NOT show, nor tell a caller, that it waits: once the hub was asked for it (each new one SHOULD try the latest key once, sealed) it looks like one the hub took, as with a phone that is off. After 24 h, the inbox read, it ends, untold too; so do the oldest past the outbox's limit. Only the user MAY choose to send it as a request, for what waits then; the friend answers with their key. A friend the user took off the list and then adds again or writes to is written to as a new contact should no key of theirs work, until one comes: type 10 once as a request, then the first message the user writes; what follows waits for the key, sealed, and nothing else goes signed by itself. A `429` or `403` for these the client MUST NOT show either. To anyone else it goes as a request. A request on `403` MUST be dropped, the user told.
- **Stateless accounts.** A device can run its account stateless (a service's: set once where it links or signs in, kept, never turned off). It keeps no friend list: writing to someone (answering) befriends nobody, and neither a friend nor a profile key of theirs goes into the storage (the key stays with the contact on the device); it still accepts them (§3.3: they get the profile key). A block it makes is kept in the storage, as a stranger's. Turning stateless (at each start of a service) drops the friends and contacts' profile keys from the storage in one write; blocks and unblocks stay, as strangers'. A device of the account not stateless keeps its own list and may write it back; the stateless one drops what the first version it takes in after a start holds, takes later ones in without writing (no loop) and makes no contact of their friends or keys. Stateless accounts take identity keys from the hub; no key-change warning (server trust, a decision for the services an operator runs, which trust their hub; §2.3 is for people): a contact's new account key is taken as the hub hands it out, with no hold, and a hold from before goes when it turns stateless; the session with the key of before goes as for anyone. A stateless device sends no sent-transcripts to its other devices and no delivery receipts on received messages (each instance answers on its own; a decryption error whose message is no longer held still sends a receipt to heal the session). Stateless drops lists, never sessions: the Signal session with each contact device stays, so no message starts a new one or spends a prekey of the recipient's (§3.2). A person's account is never stateless unless set so.
- **Restore.** Friends and keys come from storage; requests MUST NOT survive. Without an own key, clients MUST generate and send one as on block. A device that takes the account's key from storage or the vault (a restored phone, a linked device) sends it to no friend from the storage: they have it, and they learn the new device from the hub when they next write (§3.2). A key the device made itself (the storage not readable yet) goes to every friend as any new key does.
### 3.4 Groups
Groups are Signal's Groups v2: the hub stores only encrypted state, and members prove membership anonymously. Any member can add, remove or rename at the current revision. App messages go pairwise.
```mermaid
sequenceDiagram
  participant M as Member
  participant H as Hub
  participant O as Other members
  M->>H: PUT /groups/{id} (revision 1)
  M->>H: POST /groups/{id} (revision + 1, actions)
  H-->>M: GroupAnswer (409 if stale, retry ≤ 4)
  M->>O: Group (8) GroupTag
  Note over O: fetch after inbox read
  M->>O: app message (With 6), Yo-Group-Send, pairwise
```

| Item | Contents |
|---|---|
| 🔑 `GroupMasterKey` | creator's 32 random bytes, shared by members; derives `GroupSecretParams` and the 32-byte `GroupIdentifier` |
| Hub parameters | the hub's `ServerPublicParams`, pinned by apps; no pins, no groups |
| Stored | `GroupPublicParams`, creation and change times, `GroupState { uint32 revision, title, GroupMember { user, profile_key, added_by } members<V> }` |
| Member | ACI `UuidCiphertext`, `ProfileKeyCiphertext` (empty for an invitee), encrypted inviter |

| Call | Request | Answer | Errors |
|---|---|---|---|
| `GET /group-auth` (signed, daily) | – | `GroupAuthCredential { redemption_s, credential }`, `AuthCredentialWithPniZkc`, user id as ACI and PNI | – |
| `POST /group-credential` | `ProfileCredentialRequest { user_id, request }` against the registered commitment (§3.3) | `ExpiringProfileKeyCredentialResponse`, 6–7 days | `404` no commitment, `403` wrong key |
| `PUT /groups/{id}` | `NewGroup { public_params, auth, title, NewMember { user, presentation } members<V> }` | `GroupAnswer` | `400` id or parameters, `409` id taken or ended |
| `POST /groups/{id}` | `GroupRequest { auth, revision, GroupAction { kind, data } actions<V> }`; no actions = fetch | `GroupAnswer` | `403` no member in the presentation, with body `proof` a presentation that does not hold; `409` stale; `404` ended, with body `app` no such app |

- Actions: 1 add `NewMember` · 2 remove a ciphertext (self = leave) · 3 replace title · 4 present own `🔑 profile key`.
- The hub MUST require a zkgroup proof on every call except `group-auth` (signed calls are also accepted). The creator is a member. The last member out ends the group; ended ids MUST stay taken.
- **Size.** The hub names its most accounts in a group as `group_size` in `/.well-known/yo-hub` (2 to 100; none named, or less than 2: 20). In a rolling update it MUST name and take 20 at most until every node of the mesh takes changes of larger groups (`node_feature` level 3, §4.3 Pages), and 50 at most until every node takes groups up to 100 (`node_feature` level 6). Clients MUST NOT make or grow a group past it. A group larger already (the limit lowered, or one node of a mesh configured before another) stays usable: the hub MUST take any change that leaves it no larger.
- Title: 1–32 bytes, padded to 32, sealed. Receivers MUST treat an invalid title as absent.
- Inviters SHOULD send an `ExpiringProfileKeyCredentialPresentation`, else the ciphertext. Invitees MUST join at once only if their entry has a key or the inviter is self or a contact; otherwise they see a request, accepted with action 4 or declined by leaving.
- Senders MUST seal with `Yo-Group-Send` (endorsed `GroupSendFullToken`, base64url); invitees and members without a `🔑 profile key` get a request (§3.3), counted as any (§4.1): being named in a group by someone vouches for nobody, else a group of strangers would be a way past the limit. Group sends create no direct chat. One blob serves all current members (§4.3).
- **One message for several accounts.** `POST /group-send` (anonymous, inside OHTTP) takes one message for several accounts of one app: libsignal's `SentMessage` (version `0x23`) as the body, `Yo-Group-Send` with one token for exactly the accounts it names, `Yo-Urgent` as for any delivery (§4.1). Clients MUST use it only while `/.well-known/yo-hub` says `group_send: true`; the hub says so only while it is switched on and every node of the mesh hands such messages out (`node_feature` level 6), and answers `404` otherwise, which means only that: each account then gets its own delivery.
  - The hub MUST check the token over all accounts before it reads or stores anything of them (`403`). It MUST refuse a message that names an account twice, a device twice, an account without a device or with more than 16 (`400`), more accounts than `group_size` (`413`), or whose envelope is no bucket's size (`400`; larger than the largest `413`).
  - Each device receives `0x22`, its account's 48 bytes, then the bytes all share: libsignal's sealed sender v2, as one envelope of one bucket. The hub MUST NOT hand one to a build older than the one configured for its platform: it waits, and counts as waiting.
  - The hub MUST store none more than 30 s after it looked whether they are taken (`503`, or reason 5 for that account), so that a mesh that ends the taking knows when the last one is stored. Then it MAY make each that waits an ordinary envelope of the same bytes, id and time; it MUST NOT delete an ordinary envelope for that, and the row of a group message only once the ordinary one is stored as safely as any. A device MAY be handed one again after its acknowledgement; clients MUST take it once, as any envelope (§4.1).
  - `202` with `GroupSent { GivenBack { user, uint8 reason, Devices devices<V> } back<V> }`, by user id: the accounts that did **not** get it; every other one did. Reasons: 1 its devices are others (`devices` as a delivery's `409`) · 2 a device of it runs a build that does not read the form · 3 no room, or too much for it lately · 4 no such account · 5 not stored this time, or any number not known here: send again. The sender gives those accounts a delivery of their own. `429 recipient` or `503` only when no account got it for that reason.
  - An answer that did not arrive: the client MAY send the same bytes again; a receiver MUST take the same envelope twice as one.
  - The hub MUST NOT store or log which accounts were in one request; it counts sums only.
- **What it holds.** libsignal's content of type `SenderKey`, its `group_id` the `GroupIdentifier`, its bytes padded as any payload: `GroupPayload { uint8 version = 1; opaque device_key[32]; uint64 sent_at; opaque key_commit[32]; opaque message<V>; }`. `message` is libsignal's `SenderKeyMessage` over the frame a device would get alone, encrypted with the sending device's key for this group, whose distribution id is the first 16 bytes of SHA-256(`"oy sender key v1"` ‖ the `GroupIdentifier` in hex ‖ `device_key`). `key_commit` is SHA-256(`"oy sender message key v1"` ‖ `seed` ‖ `signing_key`) over that step's 32-byte message-key seed (HMAC-SHA256 of the chain key with `0x01`) and 32-byte public signing key: senders MUST write it while a supported release (1.1) refuses a message without it; receivers since do not read it, the chain's signature says whose a message is. The key comes in `With` 256 (§3.2).
- **Sending one.** A sender MAY choose the form by the number of accounts; receivers MUST take it at any. (The client library sends it to 19 other accounts and more whose every device reads it, so from 20 members on: for few the hubs would write more. Below that no message carries a key either.) A device has one sender key per group. It gives it, in `With` 256, with a message each member gets alone, as today: the first, and any while a device that reads them (`With` 257) lacks it. A device counts as having it once the hub answered `202` to that delivery. From then on the next messages go to all accounts whose every device has it in one request, to the others alone. The key's step and the message MUST be saved before the first byte leaves; until the hub took it the same `SenderKeyMessage` goes again, sealed anew, and no step ever carries two messages. `503`, `429` or no answer mean later, as for any delivery. An account the hub gives back, and each of them after `404`, `403`, `400` or `413`, gets the same message alone at once. One the hub names as too old for them, or a device that takes `With` 257 back, also gets what was written to its groups since it first said so (of the last 100 kept), as the hub may keep that from it. The device MUST take a new key after 100 messages or 7 days, once a device that has it or may have it is none of the group's any more (its account left, was removed or blocked, the device was removed), and in a copied state (§5.1). A blocked or unconfirmed account gets neither.
- **Receiving one.** A device MUST take only one whose certificate names a member who is not blocked, whose device is on that account's list (or was until the hub took it), whose frame names the group and the time the seal does, and which is no control message; it owes no receipt for it. An iteration of a held chain at or past the place it was taken at that is no longer available MUST be treated as read already, not as missing its key. The key's step, the message and the mark that it was read MUST be saved together before the hub is told.
- **No key yet.** One that does not open MUST NOT hold up the inbox: the device keeps it, saved before the hub is told, and tries it once a key of its sender came. Did none by the next read of the inbox or within a minute, the device asks for it with a `DecryptionErrorMessage` (type `SenderKey`, no ratchet key), always sealed. The sender answers over the session with the message itself, the same bytes as the first time, if it is still among the last 100 kept and went to that device, also after either left the group since; not to a blocked or unconfirmed account while it is one. The receiver takes one from who is no member any more only in the place of the message that waits from that device, with that `sent_at`, from while they were a member, once, and owes no receipt for it. Known limits: (1) nothing ties the answer to the encrypted message that waits, so the device that wrote it can give it other words then, as it could have when it first sent it; nobody else can, nor anything of another time. (2) A device whose own account is out of the group drops what waits and shows nothing of the group any more: a message whose key it lacked until then is not seen there, and its sender is not told. An ask 1.1 marked (`PlaintextContent`'s `Content`, field `99 = 1`) is answered the same. 1.1 answers a marked ask with type `0`, one step's key alone: such an answer opens nothing, and the device asks anew, unmarked, at once. The receiver MUST take the message once, whichever of the two comes first and however long after the other: the bytes are the same but for a sender key beside them, and of one it opened by its key after it may have asked it keeps the device and `sent_at` for 30 days (at most 1,024). That device counts as one without the key, so the next message to the group brings it. One that waited from a member's valid device (known when it arrived, or confirmed when the group or roster was fetched) still opens after that member or device leaves, as long as this account is still in the group and the sender is neither blocked nor on another account key; any sender key taken in for it from a departed member or device is forgotten again at once. A key in a message older than the one with the newest key held MUST NOT set a chain back, nor push out any other than the one that would go next: a clock set back makes a new key look old, so it is taken all the same. Such an error is the same bytes from everyone who asks, and each time: the sender MUST know a repeat of one by the device and the `sent_at` of its payload (when it asked), too. While the message waits the device SHOULD ask once more a day after it last did, as the answer may be lost. It asks another at most 10 times an hour in all. It keeps at most 100 of one device in one group (a key encrypts no more), 1,024 and 4 MiB in all, 30 days; past that the device with the most of them loses its newest.
- **Back to a release that does not read them, and here again.** This device's own keys MUST begin anew. The keys others gave MAY stay if that release left them, only to read, and only those of listed devices of members who are not blocked. **What can be lost:** a message that waited at the hub and whose key that release took over the session (or removed, as one does that writes its whole state anew), once its sender wrote 100 more messages to this account or this device holds 100 of that sender's in the group already. Also one whose reader and writer both went back to such a release while it waited at the hub, if the writer is taken out of the group before the reader, on a release that reads it again, has read it: it is then from no member.
- `GroupAnswer` returns endorsements for keyed entries in order, valid 25–49 h (zkgroup `default_expiration`). Clients SHOULD refresh with < 1 h left and MUST refresh after `403`. While they are expired and cannot be fetched for now (`429`, no network), the hub gives none, or it refuses a fresh one too (`403`), what goes to members without a `🔑 profile key` MUST wait, never go as a signed request instead: that names its sender and is refused where requests are off. It goes with their key or the next endorsement the hub takes, tried ≤ 1/h. The change notice of leaving, or to someone taken out, goes under the endorsement from before the change (fetched first if out of date); without one, nor their key, it MUST NOT be sent: the others learn it from the next `GroupTag` or fetch. So a list here may be out of date: before a change counts as done already (someone added is in it), the client MUST fetch the group. After 3 days it ends with the hub's next refusal, never without asking, and the client MUST tell the user it was not sent.
- **No answer.** The hub may have made a change, or a group, though its answer was a `5xx` or did not arrive. Clients SHOULD save what they ask for before they send it, and then ask for the group instead of sending the change again. A fetch may be answered from a copy up to 2 s old, a change never: asked as a change to revision 0 (any one action), the hub MUST answer `409` with the newest `GroupAnswer` and change nothing. At the revision asked for or past it, not in it, or ended, they tell everyone who was in it before or is now, whosever change it was (a `Group` only makes its receiver ask the hub); before it, it was not made so far, and they look again later. Asked by the person to try again, they MUST NOT make a change again that may have been made and undone by another member since without saying so first, and MUST make a group again under the same key.
- Receivers SHOULD hold ≤ 64 messages (of all groups together) for an unknown group or newer revision and fetch after the inbox read. A fetch answered with a lower revision than a member named (a node behind the others) SHOULD be asked once more as a change to revision 0, which every hub answers from the newest with `409` and the group. Before a 65th they MUST fetch the groups the held ones wait for; while the hub has no answer for them, that message and the inbox after it MUST stay at the hub, neither acknowledged nor answered with a receipt. They MUST accept a nonmember tag at most one revision ahead, MUST drop nonmembers' messages and MUST skip undecryptable entries. A device that finds a newer revision nobody named to it (its maker could not tell) SHOULD name it to the account's other devices, once. Only the hub's word marks a group left: a fetch answered `403` (with a credential at most a minute old) or `404`, with no body. Any other refusal, one with a body, a `403` or `404` to a change, or no answer MUST leave it as it is, asked again after a pause kept over restarts. The hub's answer that the account is in a group clears a leave in the storage (§4.3) only if the hub was asked at least 10 s after the device learned of that leave (a node's copy may be 2 s behind); until then the leave stands and the hub is asked again, at most once a minute. A yes the person says on a device clears it at once. A group the storage has as joined is joined on every device. Clients SHOULD track ≤ 256 groups per device.
### 3.5 Services
Helpers an app runs on servers (bots) are clients with accounts of their own in that app (§4.4): the hub treats them as any client. What they keep and how they answer is the app's (Yo's services: YoIP). Whoever writes to a bot is end to end with the bot's account, not with a person. A mesh runs one instance of each on every node (§4.5).
## 4. Net
### 4.1 Transport
The hub is reached only over HTTPS (plain HTTP redirects, HSTS 6 months).

**Oblivious HTTP.** Clients MUST wrap every request to the hub's `🔐 OHTTP key` (RFC 9458 with Binary HTTP, RFC 9292) and `POST` it to `/v1/ohttp`. Only the paths listed under "Outside OHTTP" below stay outside it; the hub MUST answer any other direct `/v1/` request `426`, as an app below the minimum build, so an app without OHTTP shows its update notice. A failing OHTTP path or pin MUST NOT fall back to direct requests. OyIP uses OHTTP in a simplified form, without a separate relay: it hides from the TLS proxy what a request is (which inbox, which name, which account), not the IP from the hub. The proxy then sees only IP, time and size, unless a client names `Yo-App` outside too (App below). The hub still sees the IP and uses it for rate limits (§1.1, §4.1 limits). A registration refused by a limit (new accounts or short names per address) is kept with its IP, app and reason at the node that refused it for 7 days (and in that node's local backups while they are kept), for the operator; no other request's IP is stored.
- **Suites.** ML-KEM-1024 (FIPS 203, HPKE KEM `0x0042`), HKDF-SHA256, AES-256-GCM: pure post-quantum, as both ends are ours; RFC 9458 framing unchanged (`net/ohttp.rs`; the answer's nonce is 32 bytes, max(Nn, Nk)). Until its cutoff (Migration below) also DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, for apps that pin only it. Both share `/v1/ohttp`; the key id (the request's first byte) selects the key, and key ids are unique across both kinds (X25519 1 and 2, ML-KEM-1024 3 and 4 by default). The key configs are served at `/.well-known/yo-ohttp` (`application/ohttp-keys`, ML-KEM first); apps pin the current and spare ML-KEM-1024 configs by app update, discovery never adds a pin. The X25519 key serves only apps from before.
- **Choosing a key.** Clients MUST wrap only to ML-KEM-1024 keys and MUST NOT use an X25519 key, whatever they are given. On an outer `422` (a hub that does not hold the key: nothing was processed) the client tries its next pin, the spare, and MAY skip the refused one for an hour; with none left the request fails, never falling back to a weaker key or to a direct request.
- **Dispatch.** The hub serves the OyIP routes of the endpoint table and the support and crash report routes (`/v1/help/messages`, `/v1/help/read`, `/v1/help/report`, `/v1/help/crash`, `/v1/help/error`) inside OHTTP (no admin, discovery, ticket or nested OHTTP), with their usual signatures and limits. An answer the client unwraps is authentic and fresh: only the holder of the pinned key can wrap it to that request, so nobody between can hand out other keys or play back an old answer. Once unwrapped, every answer, errors included, goes back padded and wrapped in an outer `200`; only failures before unwrapping use outer errors; an unknown key id is an outer `422`, after which the client MAY retry with its next pin. The outer response is not authenticated: the TLS proxy or anyone on the way can forge its status. A client MUST take only the status of an answer it unwrapped from an outer `200`, and MUST treat any other outer status (`422` aside) as a transport failure, retried later like no answer: never as the hub's `410`, `409`, `404`, `403`, `202` or `429`.
- **Replay.** Each request carries an inner `Date`; the hub MUST refuse dates off by more than 5 minutes, with an inner `503 clock <hub ms>` (retryable: one of the clocks is off, nothing was processed; never `400`, which clients take as final; the client SHOULD date by the hub's time from then on and send once more, a second such answer being "check the phone's clock"), and any `enc` it accepted within that window (remembered by its SHA-256). Clients MUST NOT retry a wrapped request automatically unless they know it was not processed.
- **Padding.** Both directions MUST be padded with Binary HTTP zero padding to fixed buckets of the whole wrapped body: 1, 4, 8, 16, 64, 256 KiB, 1, 4, 16 MiB (`net/limits.rs`). A request to an ML-KEM-1024 key carries 1,591 B of key id, suite, `enc` and tag, so its smallest bucket is 3 KiB (then 4 KiB and up as above); answers keep the 1 KiB smallest bucket for both kinds. A one-device Yo in a 736 B envelope fits the smallest request bucket of either. Blobs never take these buckets: they go by ticket outside OHTTP, as uploaded; the large buckets are for answers such as an inbox fetch.
- **Tickets.** Media does not go through OHTTP. Inside OHTTP the client asks for a ticket for one blob and one direction by sending the blob `PUT` (with `Yo-Blob-Length`, length and digest bound by the signed request) or `GET` (with the blob capability) with `Yo-Ticket: 1`; the answer body is the ticket, base64url, opaque to the client. Every hub of the mesh MUST take it, whichever one the TLS proxy sends the transfer to: the hub seals the inner request (its method, path, `Yo-` headers, length and expiry) into the ticket itself (`1 ‖ key id ‖ ChaCha20-Poly1305 nonce ‖ sealed`, the first two bytes and `oy/ticket/v1` as associated data, the plaintext padded to 480, 992 or 2016 bytes so that tickets of one class are alike) under a key each hub derives from its OHTTP key material, HKDF-SHA256 with info `oy/ticket/v1` (the key id is the OHTTP key's; the current one seals, every held one opens). No hub has to know a ticket before its transfer; each remembers only the tickets taken there, until they expire. It expires after 5 minutes and works once on each hub; taken again at another hub within that time it is the inner request again, with that request's own checks: a `PUT` is refused by them or finds the blob there (`409`), a `GET` serves the bytes again under the anonymous limits and acknowledges no fetch. A ticket that does not open is `404`, answered after its body. The transfer is `PUT` or `GET /v1/blobs/t/{ticket}`, direct, `Cache-Control: no-store`; the hub checks length and digest before keeping an upload. Logs MUST NOT keep tickets. A blob that cannot be fetched now (none, expired, or fetched by all) is answered `404` to the `GET` ticket's ask, inside, and no ticket issued. The transfer's answer is not authenticated either: the client takes only `200` to a `GET` (its bytes checked against the message's hash; a mismatch is final, as a sender can name a hash its blob does not have) and `201` or `409` to a `PUT`, after which it asks inside whether the hub holds the blob (a `GET` ticket's ask: `200`, held); any other status is a transport failure, never `410` or "gone".
- **Connections.** The separate connections of §1.1 hold for OHTTP too: anonymous and signed requests use separate connection pools to the proxy that never coalesce, so connection reuse links nothing. IP, size and timing can still be correlated (§5.1).
- **App.** The outer `Yo-App` applies inside unless the inner request carries its own. The outer one is the TLS proxy's to change and shows it the app and version, so clients SHOULD name `Yo-App` inside every wrapped request (`Ohttp::with_app`) and SHOULD NOT send it on the outer request; the outer one is for apps from before.
- **Round trip.** Clients MAY report how long the hub takes to answer them, so the operator sees the delay per region. They time requests they send anyway (sent to answer, no long polls or large bodies) and keep only the last bucket: `0` < 50 ms, `1` 50–100, `2` 100–200, `3` 200–400, `4` > 400. At most every 10 minutes, the next anonymous request carries it inside OHTTP as `Yo-Rtt: 0`–`4`; never a request of its own, never on signed requests, never an exact value or an id, and nothing about it is kept on the device. It is one of 5 values on a request that already shows its IP, so it links nothing. Only behind Cloudflare, the hub takes the continent of the proxy's data centre from `CF-Ray` (its suffix, the outer request's for OHTTP): `eu`, `am`, `as`, else `other`; requests without it are not counted. It adds 1 to an hourly count per continent and bucket (`rtt-eu-0` … `rtt-other-4`) and keeps nothing else.
- **Ping (operator, optional).** Behind Cloudflare the operator MAY have a Transform Rule set `Oy-Client-Tcp-Rtt`, `Oy-Client-Quic-Rtt` (the client's round trip to the edge, Cloudflare's measurement) and `Oy-Edge-Ts-Sec`/`-Msec` (when the edge received the request) on every request through the tunnel. A hub that trusts Cloudflare then keeps, per node and hour, a histogram of each Yo send, fetch and lookup's ping: that round trip plus twice the edge → node time, all of them and by the continent of the data centre (`CF-Ray`, as Round trip: `ping-eu` … `ping-other`, their edge part `ping-edge-eu` …). Counts only; without the headers nothing.
- **Relay (optional).** Behind its proxy each node of a mesh MAY have a host name of its own that reaches it alone (`[relay]` in its configuration), beside the shared host that reaches any node. Once that host answers as the node itself (`Oy-Node` on `/.well-known/yo-hub`, asked through the proxy every minute), the node notes it in the mesh (its own synced row, again every hour; taken out once it stops answering so). Every answer to a request that came through the proxy then carries `Oy-Relay: HOST`: the live node with such a row nearest the proxy's data centre the request came in through (`CF-Ray`'s suffix; great-circle distance between data centres, from Cloudflare's public list of them; a node is where its data centre is, `[relay] colo` or its Murmur zone). Among nodes within 100 km of the nearest, the client's address picks one, the same one each time. A node without `[relay]` sends none, nor an answer that did not come through the proxy; a data centre missing or not in the list gets none and is counted (`relay-colo-unknown`). Every request through the proxy also adds its distance from that data centre to the node that took it to the node's hourly histogram (`colo-km10`, tens of km): counts only, nothing of who.
  - The relay is **transport only**. A client MAY send its OHTTP posts and ticket transfers to the relay named last, and MUST NOT send anything else there: discovery, direct support and everything that binds the hub's identity (its pinned OHTTP keys and trust roots, the vault's scope, §2.6) stay with the shared host, which remains the hub the client talks to. It adds no path to "Outside OHTTP": the same two, at another host name of the same operator.
  - The relay changes only which node a request reaches, never what a node does with it (a hub does not look at the host a request came to): a device's home is the node it signed up at (through a relay, the node nearest it then), its fetch node the one it last fetched at (noted once an hour, twice at most), and its envelopes follow it (§4.2, Messages follow the reader) whichever relay it uses, when the relay changes or falls back to the shared host too; its push goes from the node that took it, never from a second node for the same envelope (pushes close together may be folded into one), and an acknowledgement at any node removes every copy. Apps never set a home. Tested on a mesh of three with the relay on, one node with it off as well.
  - A client takes only a relay one label under the shared host's parent domain (`hub.example.org` → `hub-2.example.org`; that parent the operator's own, never a public suffix), keeps it with the shared host it belongs to (across launches too), and takes a new one from any later answer. A relay that fails is left for 10 seconds, after a second failure in a row for a minute, then for 5 minutes each time; the row is over once it still answers 90 seconds after such a rest, or 10 minutes after its last failure, and only failures while the shared host answers make the rest longer. A request the client cut off itself is no failure, nor is a hub's own refusal of a ticket transfer (`403`, `404` with `Oy-Relay`). The client sends the same request once more to the shared host, whose answer names the next relay, only when the proxy says itself that no hub got it (`421`: it does not answer for that name; `530`: no connector to hand it to), or when a hub taking it twice changes nothing: inside OHTTP only listed requests (the inbox fetch and its acknowledgement, a certificate, a credential, the devices, storage and vault reads, a username check, a blob's ticket ask, a link's key; never a delivery, nor `GET /v1/link/ID`, which hands its bundle out once), and a ticket's download (it spends no fetch). After no answer, a timeout, any other `5xx` (a `522` too: the node may have had the request) or a `403`, `404` or `503` (a hub's own look alike) every other request is not sent again: the failure is the request's, as without a relay (Replay above), and the app's own retry goes to the shared host. Nothing is lost or taken twice by the relay.
- **Limits.** Before unwrapping, the hub MUST limit `/v1/ohttp` per IP (§4.1 limits) and by body size, taking the IP only from the proxy.
- **Rotation.** The hub holds the key in use; the spare stays offline until a rotation. A new key gets a new key id; the old one stays accepted for the config's cache lifetime. A compromised key is dropped at once. Retired private keys MUST be erased everywhere, backups included. The ML-KEM-1024 keys come from the service seed (hub keys below): a rotation is a new version of its label, the spare is the spare seed's.
- **Migration (to ML-KEM-1024).** First every hub gets the ML-KEM-1024 key (`YO_OHTTP_PQ_KEY_FILE`) beside the X25519 one; then apps ship pinning it and the spare seed's, and no X25519 key. Once `YO_MIN_APP` leaves no app that pins only X25519, the X25519 keys are removed from every hub and erased everywhere, backups included.

**Outside OHTTP.** These are all the paths a client or hub uses outside `/v1/ohttp`, a closed list. A new path outside OHTTP MUST be added here, with who sees what, before it ships; an app lists its own additions in its spec (Yo: YoIP §4.1).

| Path | From → to | Who sees what |
|---|---|---|
| Discovery: `GET /.well-known/…` | client → hub, direct; the passkey association files also Apple and Google → hub | the TLS proxy and the hub: IP, time, the path and `Yo-App`; no account |
| Ticket transfers: `PUT`/`GET /v1/blobs/t/{ticket}` | client → hub, direct | the TLS proxy and the hub: IP, time, the ticket, the blob's ciphertext and its exact size; the proxy can redeem a ticket it observes (§1.2) |
| Push by APNs or FCM (§4.2) | hub → Apple or Google | the hub's IP, time, the device's push token, urgency, a random id per push (APNs) and the app's fixed push text; for FCM also the hub's OAuth token request. No content |
| Push by UnifiedPush (§4.2) | hub → the distributor the person chose (such as ntfy) | the hub's IP, time, size, the endpoint URL and `Urgency`; the wake-up itself encrypted (RFC 8291). The distributor also holds the phone's own connection to it, so it can tie each wake-up to that phone. No content |
| Attestation (§4.2) | device → Apple (App Attest) or Google (Play Integrity) | what the platform's attestation sends them; only while the app has attestation on. The payload reaches the hub inside OHTTP; the hub checks it without asking Apple or Google |
| Keychain and passkeys | device → the platform (iCloud Keychain, Google Block Store, the password manager) | the platform's own sync of the `🔐 account key`, doors and passkeys (§5.1) |
| Support and crash reports: `/v1/help/*` (not part of OyIP; all of them are also served inside OHTTP, where clients that support it send them; the direct routes stay for apps from before) | client → hub, direct | on direct calls, the TLS proxy and the hub see IP, time, the random install id and the message or report as written (a report of a user names that user's id; inside OHTTP the proxy sees only IP, time and padded size); no account of the sender's attached |
| Web calls to services: `/v1/svc/NAME/hook/…` (§4.5) | another server → hub, direct | the TLS proxy and the hub: the call |
| Between nodes (Murmur) | hub ↔ hub | only the operator's servers; mutual TLS 1.3, ML-KEM-1024 key exchange (hub keys below) |
| Admin and node stats (not part of OyIP) | the operator → a node | the operator's own access (hub keys below) |

The OHTTP request itself shows the TLS proxy its IP, time and padded size; a client that also names `Yo-App` on the outer request (apps from before) shows it the app, platform, build and version too (App above).

Contact deliveries use unsigned, padded, sealed envelopes. The hub sees inbox and size. Without a valid 24 h `🎟️ sender certificate` they MUST wait in the outbox, never go identified instead: that names the sender. The sender SHOULD fetch one first and send in the same go. What still waits after 30 days ends; the client MUST tell the user it was not sent.
```
Padded { uint8 version = 1; uint32 length; opaque payload[length]; opaque zeros[...]; }
envelope = SealedSenderV1(UnidentifiedSenderMessageContent {
    type plaintext, SenderCertificate, contents = Padded(Payload) })
```
- Envelope: padded to 736 B, 1, 4, 16 or 64 KiB (736 B only once receivers accept it; senders keep 1 KiB until then); first byte sealed `0x11`, identified `1`; the hub MUST reject others with `400`. Identified: signed `Padded`, only for requests (§3.3) and the account's own devices; clients of before also sent it to contacts for want of a certificate, with `Yo-Access`: hubs and receivers MUST still take it.
- Certificates bind ACI, device number and `🔐 account key` under an offline Curve25519 root; apps pin current and spare roots. Clients SHOULD fetch one at registration and, once < 20 h of 23 h remain, beside whatever else asks the hub (app start, a push's wake, an inbox fetch), never waking up for it; ≤ 1/min, an ask without an answer not counted for what waits. They SHOULD count its age from when it came by their own clock, so a clock set wrong asks no more often. Receivers MUST verify root, key, number and user at inbox `received_ms` and MUST drop on failure.

**Hub keys.** The hub holds these secrets, each for live and dev; apps pin the public halves marked as pinned. Losing a pinned key without its spare strands every app, so each lives offline in the operator's vault as well.

**Service seed.** The service's keys come from one 32-byte `🔐 service seed`, and a `🔐 spare seed`, both only in the operator's password manager, never on a hub. On the operator's machine `oy service-keys` derives each key as HKDF-SHA256(seed, salt `"oy service seed v1"`, info `"oy service key LABEL vVERSION"`): `ohttp mlkem1024` (the OHTTP key's material), `trust root` (signs the server certificate there, then forgotten), `server key APP KEY_ID`, `zkgroup APP`. oy-node-stats' read key, an operator's key and not part of OyIP, is HKDF-SHA256(seed, the same salt, info `"oy/stats-read/vVERSION"`) (until Oy v0.6.2 the label `stats read` above; that one is accepted beside it during the change only). Only the derived keys go to a hub, so a hub that leaks cannot derive another version. A new version of one label rotates that key alone. Apps pin the spare seed's OHTTP key and trust root too, so a leaked seed is replaced without stranding them; the spare does not cover zkgroup (apps pin one parameter set), and an old trust root stays trusted until an app update removes it (server certificates never expire). Keys made before the seed (random trust root, server certificate, zkgroup params, X25519 OHTTP key) stay valid as they are: `oy service-keys hub SEED OUT --keep DIR` copies them into a hub's set instead of deriving their kind, so nothing rotates until the operator chooses.

| Key | Kind | Pinned by apps | Used for |
|---|---|---|---|
| 🔐 Service seed (+ spare seed) | 32 random bytes, operator's password manager only | the derived public keys | derives the keys marked "seed" below |
| 🔐 Trust root (+ spare) | Curve25519, kept offline; from the seed for new deployments | yes, current and spare | signs the server certificate |
| 🎟️ Server signing key and its certificate | Curve25519, certificate signed by the trust root | no | signs 🎟️ sender certificates (§4.1) |
| 🔐 Node key (one per server) | ML-DSA-87 (FIPS 204), made on its server, never copied | no | mutual TLS 1.3 between the operator's servers, ML-KEM-1024 key exchange only; Murmur names a member by the SHA-256 of its public key |
| 🔐 Operator key (+ a second during a rotation) | ML-DSA-87, in the operator's password manager, never on a server | no; servers pin its SHA-256 | signs a join authorization: this node key may join this mesh under this name until then (Murmur) |
| 🔐 zkgroup `ServerSecretParams` | zkgroup | public params | group credentials and endorsements (§3.4) |
| 🔑 APNs key, FCM service account | provider credentials | no | push (§4.2) |
| 🔑 Play Integrity keys | Google-issued | no | attestation (§4.2) |
| 🔐 OHTTP key (+ spare) | ML-KEM-1024 HPKE, from the seed (spare from the spare seed) | yes, current and spare | Oblivious HTTP (§4.1) |
| 🔐 X25519 OHTTP key (+ spare) | X25519 HPKE; until its cutoff | yes, current and spare | Oblivious HTTP for apps before ML-KEM (§4.1) |
| 🔑 Stats read key | 32 bytes from the seed (`oy/stats-read/v1`), hex; not a secret of its own (derived again from the seed whenever needed, never in the password manager); root-only on each server, a systemd credential of oy-node-stats and the admin page | no | the admin's bearer token to every node's oy-node-stats (not part of OyIP) |
| Admin: the local admin socket on the node | no token, no key: the node is the admin, an authority local to it, no request signed. Admin routes go through its admin socket (`YO_ADMIN_SOCKET`, `oy admin`), reached only on the server itself by whoever controls it, as its node key is (its user, root; the admin page's group on the page's node, to which it is delegated); the operator from elsewhere over SSH | no | admin routes (not part of OyIP) |
| 🔑 Admin token (going) | random; still accepted over TCP while it is set, during the change to the admin socket; then removed from each node's configuration, and later from the code | no | admin routes before the socket (not part of OyIP) |
| 🔑 Cloudflare tunnel token | provider credential | no | the tunnel in front of the hub |

**Signed requests.**
```
Yo-Device: base64url(device id)
Yo-Time: milliseconds since 1970
Yo-Signature: base64url(XEdDSA(🔐 auth key, SignedRequest))
SignedRequest { opaque label<V> = "yo request v1"; opaque method<V>, path<V>;
                uint64 time; opaque body_hash[32]; }
```
Clients MUST send each header once and MUST persist strictly increasing request times (reset if ≥ 1 min ahead). The hub MUST accept each signature once and only within 5 min, else `401 clock <hub ms>`; the client SHOULD correct its offset and re-sign once. Backup fetches use the `🔐 door key` and omit `Yo-Device` (§2.4).

**Endpoints.** Bodies are TLS-encoded `application/octet-stream` (§1.3). Endpoints stay stable; additions are optional; new app data is a new `With` kind.
- Apps MUST send `Yo-App: APP/PLATFORM/BUILD[ VERSION]` (app §4.4, platform 1–16 of a–z, build digits, version ≤ 32 of 0-9A-Za-z.+-); the form of before apps, `PLATFORM/BUILD[ VERSION]`, names `yo` and stays accepted until the minimum builds exclude it (§4.4, Kept). The hub keeps `PLATFORM/BUILD` and the version per device and answers `426` below the app's minimum build. The version MAY carry build metadata after `+` (such as an app's install source), kept as sent.
- Receivers MUST drop unknown types: acknowledge the envelope, show nothing, answer nothing (no receipt, no error) and count it among the dropped messages with the reason `Unsupported` (diagnostics). They MUST skip unknown `With` kinds, keep unknown storage fields, treat unknown inbox status as "later".

**Calls inside OHTTP** (prefix `/v1`; asked directly each is `426`):

| Endpoint | Auth | Body | Answer | § |
|---|---|---|---|---|
| `PUT /access-key` | signed | `AccessKey` | `204` | §3.3 |
| `PUT /access-key/earlier` | signed | the check (32 bytes) of an earlier key | `204`; not 32 bytes `400` | §3.3 |
| `DELETE /account` | signed | – | `204` | §4.2 |
| `POST /attest` | signed | `Attest { platform, payload }` | `AttestResult { verdict }` | §4.2 |
| `GET /attest/challenge` | – or signed | – | `AttestChallenge { challenge }`, or empty `204` when off | §4.2 |
| `PUT /backup` | signed | `Backup` | `204` | §2.4 |
| `POST /backup` | signed | `Backup` | `204` stored, or the same one again; `409` another backup or a vault is there; `405` a hub from before | §2.4 |
| `DELETE /backup` | signed | – | `204`; `409` no vault; `404` off | §2.6 |
| `GET /backup/{user id or locator}` | `🔐 door key` | – | record, else `404` | §2.4 |
| `PUT /blobs/{id}?fetches=n` (`&open=1`) | signed by body hash | ciphertext | `201` | §4.3 |
| `POST /blobs/{id}?fetches=n` | signed, the uploader | – | `204`; `404` none of theirs; `409` not open | §4.3 |
| `GET /blobs/{id}` | none | – | ciphertext, consumes no fetch | §4.3 |
| `DELETE /blobs/{id}` | none | – | `204`, consumes one fetch | §4.3 |
| `GET /devices` | signed | – | `OwnDevices { OwnDevice { number, created_at, last_seen_at, app } devices<V> }` | §4.2 |
| `DELETE /devices/{n}` | signed | – | `204`; own device `400`; unknown `404`; the removed device gets `410`. `?key=` (its device key, base64url): only the device with that key (a number is given again), else `404` | §4.2 |
| `DELETE /devices/self` | signed | – | `204`: the signing device left its account (a sign-out); `409 last`: the account's only device, it stays; `409 vault` (§2.6) | §4.2 |
| `POST /link` | – | – | link id (text), 10 min | §2.5 |
| `PUT /link/{id}` | signed | sealed `LinkBundle` | `204`; `404`; `409` already there | §2.5 |
| `GET /link/{id}?wait=s` | – | – | `200` bundle once; `204`; `404` | §2.5 |
| `PUT /bot` | signed | 1 (one byte, shown in lookups) | `204`; 0 on a bot `409`; other body `400` | §2.1 |
| `GET /certificate` | signed | – | libsignal `SenderCertificate` | §4.1 |
| `GET /group-auth` | signed | – | `GroupAuthCredential` | §3.4 |
| `POST /group-credential` | none (signed accepted) | `ProfileCredentialRequest` | `ExpiringProfileKeyCredentialResponse`; `404`, `403` | §3.4 |
| `PUT /groups/{id}` | zkgroup proof (signed accepted) | `NewGroup` | `GroupAnswer`; `409`, `403`, `404` | §3.4 |
| `POST /groups/{id}` | zkgroup proof (signed accepted) | `GroupRequest` | `GroupAnswer`; `409` (+ `GroupAnswer`), `403`, `404` | §3.4 |
| `GET /inbox?wait=s` | signed | – | `Inbox { prekeys_left, items { id, received_ms, envelope } }`, oldest first | §4.1 |
| `DELETE /inbox/missed` | signed | – | `204`: the device was told that messages are missing | §3.2 |
| `POST /inbox/ack` | signed | `Ack { ids }` | `204` | §3.2 |
| `POST /inbox/{user_id}` | none, or signed | `Copies` | `202`; `409` + `Devices`; `403` | §3.2 |
| `POST /lookup` | signed | `Lookup { handle, flags, except }` | `LookupNamed`, `LookupResult` or `LookupBot` | §3.1 |
| `PUT /prekeys` | signed | `Prekeys` | `204` | §3.1 |
| `PUT /push` | signed | `Push` | `204` | §4.2 |
| `POST /register` | proof | `Register` | `Registered { user_id, optional<username>, uint8 device_id }` | §4.2 |
| `GET /storage` | signed | – | `Storage { version, data }`; `404` before the first write | §4.3 |
| `PUT /storage` | signed | `Storage` | `204`; `409` + current `Storage` | §4.3 |
| `GET /storage/pages/{since}` | signed | – | `StoragePages`: the pages written after change number `since`; `404` a hub without pages | §4.3 |
| `PUT /storage/pages` | signed | `StoragePages` | `StoragePages`: the pages not written; `404` as above; `507` | §4.3 |
| `GET /username/{name}` | – | – | `204` free, `409` taken, reserved or refused by a name rule, `400` no username | §2.2 |
| `GET /vault` | signed | – | `VaultState`; `204` none yet; `404` off | §2.6 |
| `PUT /vault` | signed (≤ 256 KiB) | `VaultWrite` | `204`; `409` + `VaultState`, `409 devices`, `400`; `remove` of a number nobody has `404`. `?key=` (the device key `remove` means, base64url): only that device, else `404` and nothing is written | §2.6 |
| `PUT /vault/mailbox` | signed | `OfferedMailbox` | `204` | §2.6 |
| `POST /vault/report` | signed | outcome byte, reason | `204` | §2.6 |
| `POST /vault/admit` | signed | SHA-256 of an admit token | `204`; `409` no vault | §2.6 |
| `PUT /vault/password` | signed | 32 bytes | `204` | §2.6 |
| `GET /door/{id}` | `Yo-Door-Token` | – | `DoorOpen`, else `404` | §2.6 |
| `GET /link/{id}/key` | – | – | the v2 link's ML-KEM-1024 key, else `404` | §2.5 |
| `GET /services` | – | – | the services' catalog, JSON | §4.5 |
| `GET /services/{name}.png` | – | – | a logo of it (≤ 60 KiB), else `404` | §4.5 |

**Direct calls** (the paths a hub answers of "Outside OHTTP" above):

| Endpoint | Auth | Body | Answer | § |
|---|---|---|---|---|
| `POST /v1/ohttp` | the inner call's | one wrapped call | `200`, the wrapped answer; `422` unknown key id | §4.1 |
| `PUT /v1/blobs/t/{ticket}` | the ticket | ciphertext | `201`; `409` there already; `404` | §4.1 |
| `GET /v1/blobs/t/{ticket}` | the ticket | – | ciphertext; `404` | §4.1 |
| `GET /.well-known/yo-hub` | – | – | the app's features | §4.4 |
| `GET /.well-known/yo-ohttp` | – | – | the OHTTP key configs | §4.1 |
| `GET /.well-known/yo-trust-root` | – | – | `🔐 trust root` public key, 32 bytes | §4.1 |
| `GET /.well-known/yo-zk-params` | – | – | hub `ServerPublicParams` | §3.4 |
| `GET /.well-known/yo-hub-key` | – | – | an empty `200`, for apps from before | §4.4 (Kept) |
| `GET /.well-known/apple-app-site-association` | – | – | the iOS apps that may make passkeys for this domain | §2.4 |
| `GET /.well-known/assetlinks.json` | – | – | the same for Android; `404` where the hub was given none | §2.4 |
| any method `/v1/svc/{name}/hook/…` | the service's | the service's | the service's | §4.5 |

```
LookupResult  { user_id, account_key, Device devices<V>, bundles }
LookupNamed   { LookupResult, optional<opaque> username<V> }
LookupBot     { LookupNamed, uint8 bot }
opaque UserId[16]; opaque DeviceId[16];                  // hub ids, random
struct { uint8 kind; opaque value<V>; } Handle;          // 0 user id, 2 username (UTF-8), 3 account key
struct { uint8 platform; opaque token<V>; } Push;        // 0 none, 1 APNs, 2 APNs sandbox, 3 FCM, 4 UnifiedPush
```
- Other bodies: `net/api.rs`. The `/v1/help/*` support and crash endpoints are not part of OyIP; they are answered both ways, inside OHTTP and, for apps from before, directly. Lookup flags: 1 bundles, 2 `LookupNamed`, 2+4 `LookupBot`, 2+4+8 `LookupIdentity` (§2.6).
- `POST /group-send` (§3.4): unsigned, `Yo-Group-Send`; counts at its address as one request per account, and each account's bytes in that account's own bucket.
- Inbox delivery: unsigned, or signed (request, identified, own user); headers `Yo-Copies`, `Yo-Devices`, `Yo-Access` or `Yo-Group-Send`; `Yo-Retired` (§3.3).

Status: `404` unknown · `409` devices changed or name/locator/blob id taken · `410` device replaced or account gone · `429` limit named in the body · `507` no room.

**Limits.** The hub keeps rates that refill evenly; fetching is never capped. IPv6 counts per /64; behind Cloudflare the IP is `CF-Connecting-IP`. The hub MUST be reachable only through the proxy (an outbound tunnel, nothing inbound), else that header is forgeable. Loopback, operator bots and own services are exempt. There are three: sign-ups, requests, messages to strangers. An operator sets those with a name below, for the server (`[limits]`) or an app (`[apps.NAME.limits]`); the others are fixed. The rates are each node's, in memory, but for new accounts per IP, which count mesh-wide.

| Limit | Default | Over it |
|---|---|---|
| new accounts, per IP | 10/day (`accounts_per_ip_per_day`), mesh-wide | `429` |
| requests, per IP | 3000/min (`requests_per_ip_minute`), each once where it arrives: `/v1/ohttp` before unwrapping, direct help, web calls to services (§4.5). One count for all apps, by the largest any names. Body 1 MiB | `429 ip`, `413` |
| requests, per device | 1200/min, every signed one (`requests_per_device_minute`) | `429 device` |
| what counts as more | of the IP's: a message to *n* accounts *n*; a registration, a link opened, a failed backup or door fetch 30; a web call to a service 25. The wrapper pays one; if the rest does not fit, the hub refuses the request without borrowing. A failed recovery is charged when the failure is known | `429 ip` |
| hourly safeguards | registrations, new links and failed recoveries together 1200/h per IP per app; signed attestation challenges and vault reports each 20/h per device | `429` |
| `🔐 prekeys`, per device | 5000/day, lookups handing out `🔐 prekeys` | `429` |
| inbox, per recipient | 15000 waiting per device (`max_pending_per_device`), in all hubs of a mesh together (a hub may take a fiftieth more before it asks the one the device fetches at): a device without room gets no copy, its account's others theirs; `507` only when no addressed device has room. 50 MiB, +50 MiB/h from contacts | `507`; `429 recipient` |
| messages to strangers (requests, §3.3) | one number N = 20 (`new_contacts_per_day`), each part back evenly over a day: N new recipients per sender; floor(N/2) clamped to 1–10 from a sender to one recipient; min(50 N, 1000) to one recipient from everyone | `429 new`, `429 pair`, `429 recipient`, each with the seconds |
| type 10 with an earlier access key, to one recipient | 32, +32/day at a node for each such key (at most 8 keys), from all who show it together; 128, +128/day for all keys of an account; not taken (`404`, `409`, the recipient's bytes): 32 a day for each key not counted; envelope 4 KiB (§3.3) | `429 recipient` |
| body | 65 KiB, group 160 KiB, delivery 257 KiB (+1 KiB → `413` at once); blob 10 MiB; within 20 s, request 60 s, upload 300 s | `413`, `408` |
| bodies in flight | 512, 64 per IP (`reading_per_ip`; blobs excluded) | `503` |
| `🔐 prekeys` | 2 KiB each, 32 one-time per kind per upload, 64 kept | `400`; `413` over 32 |
| inbox | 100 per fetch, wait ≤ 60 s, 1000 ids per ack, 4 fetches per device at once; kept 30 days (`envelope_ttl_days`) | `413` over 1000 ids; `429` |
| push token / storage | 512 B / 60 KiB (each page too; 512 pages, 16 MiB) | `400` / `413` (`507` pages) |
| blob | 1–128 fetches (1600 with added devices; an open one named 0–1600 later, `fetches=800` beside `open=1` for older hubs), GETs fetches + 3, kept ≤ 30 days (`blob_ttl_days`) | `400` bad count; `404` used up |
| blobs per user | 1 GiB waiting (`storage_per_user`); independently, 2 GiB and 2000 uploads per UTC day; 4 uploads at once (256 per node) | `429` |
| group | 20 accounts (`group_size`, 2 to 100; only growing past it is refused); a change: ≤ members + `group_size` + 2 actions, one title, one key; title ≤ 256 B sealed | `400` |
| open attestation challenges / device links | 8192 / 10 000 per app | `429` / `503` |
| disk | < 1 GiB free (`db_min_free_bytes`): deliveries and new groups | `507` |

With N = 100 the three request buckets hold 100, 10 and 1000 respectively. With 100 MiB waiting capacity the daily ceilings remain 2 GiB and 2000 files. Stricter legacy upload limits still apply. Lowering storage MUST leave existing media fetchable. A GET alone frees no space. The last acknowledgement or expiry frees waiting bytes without refunding either daily quota. Uploads exceeding any quota get `429`.

New accounts per IP count mesh-wide: each registration adds one to a synced count per UTC day of a 16-bit bucket of its address (a hash with the app and day; never the address, each bucket some 65 000 IPv4 addresses), checked against this node's copy, so a few registrations at once can pass before the others' arrive. Every other rate is a node's own: Cloudflare sends an address to the nodes near it, so one address mostly meets one node; at worst it gets the limit at each node it reaches, and a restart resets a node's counts. Sharing them would cost a write through the leader per request (or a periodic exchange of counts); for requests, at 3000/min, that is not worth it.

Request refusals carry `Retry-After` and hold only that recipient. On `429` clients SHOULD pause work sharing the limit for the stated seconds (default 5 s, lookup 60 s) and retry envelopes in 1–30 s. After a limit by address they SHOULD add up to a quarter at random (at least up to 1 s), so that the devices behind one address do not return together. A `429` outside OHTTP (refused before unwrapping, by the hub or whatever stands in front of it) is not authenticated: clients SHOULD send nothing for its `Retry-After` (seconds; 5 s without one, 300 s at most), MUST ignore its body, and MUST settle nothing by it. What a user sends meanwhile is queued, also to a group with members never looked up: their lookup and the group's endorsements follow once requests may go; so is a first message to a user known by id. Such a queue MUST survive a restart. Removing a contact MUST drop what waits for them alone. A full queue returns `503`.
### 4.2 Accounts
Registration proofs carry no timestamp. Device ids are single-use forever.
```
Register { username; optional<Attest> attest; NewDevice { device_id, device_key, certificate, auth_key, push, registration_id, prekeys, proof } }
proof = XEdDSA(account key, "yo register v1" || Handle(username) || device id || device key || auth key)
```
```mermaid
sequenceDiagram
  participant A as App
  participant H as Hub
  Note over A: persist registration
  A->>H: POST /register (proof)
  Note over H: check proof, name, device id
  H-->>A: Registered (previous device replaced)
  A->>H: GET /certificate
  Note over A: answer lost: look up own 🔐 account key, resend unchanged
```
- Current `🔐 account key`: the hub re-registers under the current name and replaces the previous device. A hub with `YO_ADD_DEVICES=1` keeps it and MUST return `409` with body "device_limit" ‖ `OwnDevices` at 16; `RegisterReplacing { username; optional<Attest> attest; NewDevice device; uint8 replace }` first retires device `replace` (it then gets `410`).
- Another key: the hub creates a user if the name is free; a taken name or a replay MUST get `409` and replace nobody.
- Signed and last-resort `🔐 prekeys` are REQUIRED. The hub rejects (`400`) a registration id outside 1–16383 or a non-canonical Curve25519 `🔐 auth key`.
- Clients MUST persist registration before sending and MUST NOT generate a new key on resend. Account deletion MUST remove everything at once.

**Hub `🔐 prekeys`.** The hub stores keys as uploaded; receivers verify signatures (§3.1).
- An upload MUST replace the signed and `🔐 last-resort keys` it carries (others stay) and append `🔐 one-time keys` above the highest id (§4.1).
- The hub MUST return one bundle per device outside `except`, MUST hand out each `🔐 one-time key` only once, then the last-resort key, and MUST omit a bundle without signed or `🔐 last-resort key`.

**Device attestation.** Optional, off by default. Clients fetch the challenge, then post the payload (1 App Attest, 2 Play Integrity). Before registering, clients SHOULD fetch the challenge unsigned and send the payload in `Register` with the challenge in `Yo-Attest-Challenge`; it binds the challenge, not the account. A name check carrying an open challenge gets `Yo-Name-Min` 4 while that challenge is unanswered, and at least 12 once a registration with it was refused for its device's short names of the day (§2.2). A challenge is the network's, not one node's: issued at any node, it is open at every node of a mesh, and the registration that uses it consumes it once, together with the account it writes (one that writes nothing leaves it open). Too many unsigned challenges open at once: `429`. App Attest counts from production builds only; a hub for development builds may also accept the development environment (AAGUID `appattestdevelop`). The hub MUST NOT let attestation affect access, limits or delivery, except the name minimum and its short names per device (§2.2). Devices that cannot attest (no Google services, F-Droid, CLI, bots) get 8.

**Push.** A push wakes the device to fetch; it carries no content. The hub learns only urgency. Clients set the token with `PUT /v1/push`.
- `yo-urgent: true|false` defaults to true; the hub MUST reject other values with `400`. Senders SHOULD mark a shown app message (§3.2) urgent, and nothing else (control messages, own-account copies). Apps SHOULD show only urgent deliveries.
- The hub SHOULD pace pushes at 1/s for contacts and 1/10 s for requests, and 1/10 min above 50 unacked.
- The hub SHOULD send urgent pushes as APNs mutable-content alerts at priority 10, others as background at priority 5; FCM data-only HIGH/NORMAL. A push APNs refuses with `429` goes again after 5 s, 30 s, 2, 8 and 15 min, as the same push (one random `apns-id`, also its `apns-collapse-id`), until it is taken, the device has its envelopes, or a later push to it went.
- UnifiedPush (platform 4, opt-in per app): the token is `ENDPOINT P256DH AUTH`, one space apart (UTF-8, ≤ 512 bytes): the endpoint URL (`https://`), then the device's Web Push P-256 public key (uncompressed, 65 bytes) and auth secret (16 bytes), each base64url without padding. The hub POSTs `{"yo":1,"urgent":true|false}` encrypted per RFC 8291 (`Content-Encoding: aes128gcm`, one record, a fresh sender key and salt each time, no VAPID; `Content-Type: application/octet-stream`, `TTL: 86400`, `Urgency: high` or `normal`), so the distributor learns only the time, the size and the `Urgency` header. 2xx succeeds; `404` or `410` forgets the token. A hub whose app has it off, or a token without valid keys, gets `PUT /v1/push` for platform 4 answered `400`, so the client keeps another way to be woken. Because the client chooses the URL, the hub MUST require `https://` without user info, reject `localhost` and non-public IP literals and resolved addresses (loopback, private `10/8`/`172.16/12`/`192.168/16`, CGNAT `100.64/10`, link-local, unique-local `fc00::/7`, multicast, unspecified, documentation, and IPv4-mapped forms), refuse redirects, use no proxy, and never log the URL.

A hub can run in several places, for example three: each takes deliveries and pushes on its own, the envelopes sync in the background, and a short fetch at any of them asks the others.
```mermaid
flowchart LR
  S[Sender] -->|delivery| B
  B -->|push| R[Receiver]
  R -->|short fetch| A
  A <-->|"sync, peer fetch"| B
  A <-->|"sync, peer fetch"| C
  B <-->|"sync, peer fetch"| C
  A[Hub A · Europe]
  B[Hub B · Americas]
  C[Hub C · Asia]
```

- **Messages follow the reader.** Oy keeps each envelope on two hubs: the one that took it, and the device's fetch node, the hub it last fetched at (at first the one it signed up at). A hub notes itself as the fetch node when a device fetches there, only when that changes, never waited for: a device's first move at once, then at most once an hour, counted over all hubs, and once more in it where a device stayed two minutes without a gap, unless the hub noted is down or gone. Only the note is limited: a device fetches at any hub at any time. No hub holds every envelope of a device. While a hub of an earlier release is in the mesh (a rolling update; each hub marks in a synced table that it fetches from all), the device's home keeps a copy too, as earlier releases read it there.
- **Fetching in two stages.** A short fetch (no `wait`) answers at once with what the hub holds, and what the other hubs held at its last ask (kept 5 s, each handed out once, none acknowledged here meanwhile; with nothing of its own to hand out it asks them anew for that first, below), and asks all the others in parallel in the background, each within 3 s; one that does not answer is left out and asked again with the next fetch, so its envelopes come later, never lost. Right after a device moved to a hub (it is not yet, or only just, its fetch node: what came before waits elsewhere) the hub does not use what it kept, asks the others and answers once they have answered or timed out (up to 3 s with one down). A long poll answers with what the hub holds, or with nothing there with what the others held; with nothing at all, it asks the others and waits for whichever comes first: an envelope arriving at the hub (copies come to the fetch node and wake it) or the others' answer. An ack at one hub removes the envelopes from all their holders. A push stays a bare wake-up.
- With `split=1` on a short fetch a hub of a mesh answers at once with what it holds: `200` (whole) when the others' last answer, at most a minute old, found nothing at any hub, all of them answering, else `206`; after a `206` the client sends `split=2` at once, which the hub answers `200` with only what the others add: once they have answered or timed out right after a move; else what they were found to hold before, asked for anew first (the device may have acknowledged it at another hub since) for 0.3 s at most, then as it was found. What the hub holds itself never waits for that: a long poll answers with it at once, the others' with the next fetch. Without the parameter clients get one answer.
### 4.3 Storage
**Stateless accounts** (§3.3) keep no friend list and no contacts' profile keys in the storage, take identity keys from the hub without key-change warnings, and send no sent-transcripts to siblings and no delivery receipts on received messages.

**Blobs.** The 128-bit id inside the encrypted message grants access to the media ciphertext. The sender allots one fetch per recipient device.
```mermaid
sequenceDiagram
  participant S as Sender
  participant H as Hub
  participant R as Recipient device
  S->>H: PUT /blobs/{id}
  S->>R: message with Media
  R->>H: GET /blobs/{id}
  Note over R: verify, decrypt, store
  R->>H: DELETE /blobs/{id} (one fetch)
  Note over H: last DELETE: row and file gone
```
- The hub MUST check the signed base64url `Yo-Body-SHA256` and `Content-Length` before keeping an upload (§4.1).
- Answers: 201 stored · 409 id taken (after that upload completes) · 503 same id in progress (two uploads of it may be; a third of the same device and content takes the place of one that went silent) · 400 < 16 bytes · 411 no length · 408 > 5 min · 413 > 10 MiB · 429 quota · 507 no room; retry later on `429`/`503`/`507`.
- The hub MUST persist the GET budget (§4.1), reserved at start and refunded on cut-off; exhausted → `404`. `DELETE` MUST still work and return `204`, also for unknown or expired ids.
- The hub MUST delete an uploader's blobs with the account; others expire per §4.1.
- **One upload for several chats.** Media sent to several chats at once MAY share one blob. The hub then knows that its anonymous fetches belong to one sending, and a recipient can tell that others were sent it, not who.
  - What the hub learns by it, exactly. For any blob it knows the uploader's account, size and time, for how many devices it is, and the IP and time of each fetch and acknowledgement. New: that the fetches of several chats are of one file, so the IPs that fetched it were sent the same by this account (as in a group; before, only a guess from equal sizes at about the same time); the number of all their devices together, not how many are whose; that it was picked for sharing (`open=1`), and when the sender was done. Not: any recipient's account, name, inbox or group, nor whether one is a contact. The TLS proxy sees equal ciphertext in the transfers. It keeps no IP; what it keeps until the blob goes are the count and the tags below.
  - Uploaded with `open=1`, its number of fetches is not known yet: no `DELETE` takes it, whoever fetches first. The uploader names the number once, signed (`POST`), when nobody is added any more; the hub counts the `DELETE`s before it too and deletes the blob with the last, at once if all are there. Never named, it expires per §4.1.
  - Once it decided the number, the sender MUST NOT name the blob in a message to a further chat, and it MUST save that decision before the `POST`. A message undone before it was queued is not in the number; one the hub refused stays in it, as it may be sent again.
  - A hub from before answers the `POST` with `405` (one that knows it `404` for an id nobody has): the sender then uploads per chat.
- A `DELETE` SHOULD carry `Yo-Blob-Ack`: 16 bytes (base64url), HKDF of a secret of the device and the blob id, so the hub counts one sent again (a lost answer) once. They name neither device nor account and differ for every blob.
- Receivers MUST verify size and hash before storing, SHOULD persist the ack intent and write atomically, and SHOULD retry on later wakes.

**Storage.** The hub versions one encrypted record per account and up to 512 encrypted pages. Settings, contacts and groups converge across devices; the pages hold every friend and profile key, so the storage has no limit in friends below some 80,000.
```mermaid
sequenceDiagram
  participant D as Device
  participant H as Hub
  participant B as Sibling
  D->>H: GET /storage (before receiving)
  Note over D: change
  D->>H: PUT /storage (version)
  H-->>D: 409 (newer version)
  Note over D: merge, PUT again
  D->>B: Sync StorageChanged
  Note over B: read, merge
```
```
key  = HKDF(private part of the 🔐 account key, "yo storage v1")
       // an account with a vault (§2.6): HKDF(🔑 vault key, "yo storage v2"); readers take the v1 key until rewritten
data = nonce[12] || ChaCha20-Poly1305(key, nonce, pad(JSON), aad = "yo storage v1" || user id)
       // pad to 1, 4, 16 or 60 KiB minus 28 bytes so encrypted data fills the bucket
JSON = { "version": n,
         "friends": { "<user id>": { "n": name, "c": colour, "b": blocked, "r": removed, "bs": [[from, to], ..],
                                         "v": { "h": 0 not checked | 1 matches the code | 2 verified with the person,
                                                "k": the 🔐 account key it is about (base64url) } } },   // §2.3
         "ro": requests from strangers,
         "pk": own 🔑 profile key, "pg": its generation,
         "pd": [generation, tag] of the own key every contact was given,   // tag: the first 6 bytes of its SHA-256
         "k": { "<user id>": their 🔑 profile key | null once forgotten },   // base64url
         "g": { "<group id>": { "k": 🔑 master key (base64url, plain), "a": joined, "r": left } } }
       // every field is [value, ms when set]; other fields are the app's, kept as unknown fields (§4.1)
```
- `PUT` MUST carry the current version. On `409` clients SHOULD merge the returned record and retry ≤ 4 times per call, then SHOULD send `Sync` StorageChanged (§3.2). Receivers SHOULD merge after the inbox read. Merging MUST settle: a device sets a field only when it changed (a group's standing when the hub said so, §3.4), never again because its own view differs from the record's; it MUST NOT `PUT` a record that says what the hub's does, and devices that keep writing over each other SHOULD wait longer each time, but not with a block, nor with someone the person let in (an unblock, a yes, a group made, requests on).
- Clients MUST merge objects field by field and friends by union; per `[value, ms]` the newest wins, ties go to the bytewise larger JSON. Clients MUST set the own `🔑 profile key`'s time past the stored one. The app's fields (Yo's `s`) merge by the same rule; the client tells the app which of them (and which key of an object) another device changed.
- Readers MUST ignore a different version or a record that fails to open. They MUST accept unpadded JSON (first byte ≠ 1). Writers MUST pad storage and backups.
- Groups are kept as in Signal's `GroupV2Record` with `🔑 master key` and restored on first sync. Clients MUST mark left groups `r`, also when the hub denies membership. `ro` is absent until first set, then shared by all devices (§3.3).
- Names MUST be ≤ 64 bytes.

**Pages.** Every user with a friend entry or a profile key is kept on its page, sealed as the record (same key, own aad), each page versioned on its own:
```
page    = first 2 bytes of HKDF(HKDF(private part of the 🔐 account key, "oy storage pages v1"), user id as hex) mod 512
data    = nonce[12] || ChaCha20-Poly1305(key, nonce, pad(JSON), aad = "oy storage page v1" || user id || page[2, big-endian])
          // pad("z" || raw deflate(JSON)) to the next 1 KiB (≤ 60 KiB), minus 28 bytes
JSON    = { "version": n, "friends": { … }, "k": { … } }      // the record's JSON, only the page's users
GET  /storage/pages/{since} → { pages: [{ page, version, change, data }], more }   // written after change number since
PUT  /storage/pages         ← { pages: [{ page, version (replaced), data }] } → the pages not written: page, version, change
```
- The hub MUST give every page write the account's next change number and answer `GET` by it, ≤ 512 KiB per answer (`more` when others follow). It MUST write each page only at the version named (0: none), MUST name each page not written with its current version (no data; the writer reads it), MUST treat a repeat of a write it made as done, and MUST refuse with `507` a page that would take the account past 16 MiB of pages (others of the write may be written). Pages go with the account. In a rolling update the hub MUST answer `404` to both, as a hub of before, until every node of the mesh keeps pages (each node's `node_feature` level, 2 from Oy 0.7.0, the one level for all a mesh counts on, each thing from its own number on); the client keeps its pages to write and tries again.
- Readers MUST read the pages changed since their last read before the record, and merge both (union, newest per field). They MUST ignore a page whose JSON version differs from its version and write it anew.
- Writers MUST write a user's page when its entry changes and SHOULD write only pages that changed. The record keeps every field but the lists, and the friends and keys of the users it held when read; writers SHOULD add changed users while its JSON stays below 48 KiB, so a client without pages (which reads and writes only the record) sees what it saw before. Above 60 KiB writers MUST shed from the record only (keys, groups left, removed friends, then others, blocked ones last); the pages keep all.
- A client SHOULD treat `404` from the pages as a hub without them and keep its pages due.
- **New key.** The storage changes its key as the old path goes off (§2.6) and with each new vault key, page by page, each at the version it replaces; it can break off anywhere, and any device goes on with it. From then on writers MUST seal under the new key only, and SHOULD write the record after the pages. Readers MUST keep the keys of before (the account key too, on the first move) and take what is under them, writing it anew, until they have seen every page and the record under the new one; only then MUST they drop them. The write of a vault under a new key SHOULD keep the storage keys that may still be in use in the vault's contents (`storage_keys_before`, the latest 16, the last one last), so that a device that comes in can read what its writer did not get to move. A writer MUST keep those another device noted there, adding its own, unless it has seen all of the storage under the vault's key of now, read since it holds this very vault (a device behind may have written a page under a key of before and noted that key only then); one that has leaves them out, and writes the vault for it if nothing else does: a removed device had them. A device that has read none of the storage yet leaves none out, whatever the vault says of the move. A device that finds a page or the record under a key of the vault has the old path off.
- A page (or the record) that opens with no key a device has MUST NOT hold up the others, and MUST NOT be written over at once: the device that has its key may still write it. One that still does not open a minute later, with the vault read again and at the same version, SHOULD be written anew by a device that has entries of its users, from these; a device with none MUST leave it, never write it empty. Readers MUST write a page again that lacks an entry they have, also one it does not name.

### 4.4 Apps
One network of hubs serves several apps. Each app has accounts of its own; apps differ in the hub only by its configuration (`oy.toml`, `[apps.NAME]`), never by code. What an app's messages mean is its clients' (§3.2); helpers an app runs on servers (bots) are clients with accounts of their own (§3.5).
- **Example.** Yo is an app on Oy; its own layer (what a Yo is, its config section) is [Yo's spec](https://github.com/YoAgain/yo/blob/main/core/SPEC.md).
- **Wire names.** Some names on the wire still say `yo` (the `Yo-` headers, `/.well-known/yo-*`, HKDF labels), from Oy's origin in Yo. They are protocol facts and change only with a protocol v2.
- **Name.** An app is named by 2–16 of a–z, 0–9 and `-`, a letter first. The name never changes. `yo` is the app of every account, name, group and help thread from before apps, and of requests that name none.
- **Naming the app.** Clients MUST send `Yo-App: APP/PLATFORM/BUILD[ VERSION]`. A `Yo-App` of `PLATFORM/BUILD` (clients from before apps) names `yo`. A signed request is its account's app; one whose `Yo-App` names another is `400`. An anonymous request is the app its `Yo-App` names. Inside OHTTP the inner `Yo-App` names it (§4.1).
- **Unknown, disabled, later.** A request naming an app the hub does not serve is `404`; a disabled app answers `410` and keeps its data. A hub that does not yet serve an app another hub of its network already serves (a configuration rolled out node by node) answers `503`; clients retry as for any `503`.
- **Per app.** Accounts, devices, usernames and reserved names (a name is unique within its app), groups, blobs, storage, backups and help threads are an app's. Lookups (§3.1, §4.2), deliveries (§3.2), reports and profile key credentials (§3.4) reach accounts of the same app only; another app's account is `404`, as an unknown one. An account key belongs to one app's account; registering it for another is `409`.
- **The app's keys.** Each app has its own server certificate under the network's one trust root, with a key id of its own, and its own zkgroup server params. Clients of an app MUST pin its key ids and accept sealed sender certificates (§4.1) only under them, and MUST pin its zkgroup public params (§3.4): another app's sender certificate or group credential does not hold. The trust root and the OHTTP key configs are the network's, shared by all apps.
- **The app's rules.** Name rules (§2.2), limits and quotas (§4.1), totals (accounts, blob bytes: beyond them `507`), retention, push credentials and texts (§4.2), attestation and minimum builds (`426` for that app's older builds) are each app's. New accounts by address count per app; requests by address once for all apps, before the app is known.
- **Release cycles.** Apps release independently: a hub MUST speak every protocol version some app's live clients use. A change comes to the hub first and is removed only once every app's minimum builds exclude the clients that need it.
- **Old clients and old data.** Two rules:
  - *The hub's compatibility with old clients* (routes, wire formats, keys only older builds use) is removed once `YO_MIN_APP` excludes every build that needs it.
  - *Migrations of a device's local data* (state, keychain items, saves, the vault from an account of before) are kept permanently, in the client's `migrations/`, so an install of any age can always update. What the hub needs to serve such a migration stays as long as such data can exist, whatever the minimum builds.

  Kept now:

  | Kept | Where | Rule | Goes when |
  |---|---|---|---|
  | `GET /.well-known/yo-hub-key`, an empty `200` | hub `lib.rs` | old clients: iOS takes its status for "the hub answers" | `YO_MIN_APP` ≥ the first iOS build that asks another discovery path |
  | X25519 OHTTP key | hub `ohttp.rs` | old clients | `YO_MIN_APP` ≥ the first ML-KEM-only builds (§4.1) |
  | A registration saved without `attest` (`Register::saved`), sent with an empty one | protocol `net/api.rs`, client `lib.rs` | local data | never |
  | `Yo-App` without the app (`PLATFORM/BUILD[ VERSION]`, names `yo`) | hub `config.rs` (`app_header`) | old clients | `YO_MIN_APP` ≥ the first builds that name the app |
  | Groups past 20 with clients before `group_size` in them (Yo before 1.1): such a client receives and sends as any member, but refuses by itself, before it asks the hub, every change that leaves more than 20 in the group: to rename it from 21 members on, to leave it from 22 on, to remove one while more than 20 stay. The hub would take them; nobody can see from outside that a member has such a client (the hub cannot read who is in a group). Its ways out: the update, a member with a newer client who removes it, or a group of 21 or fewer. While it fetches a group that changed, it holds 64 messages of all groups together and drops the next ones. Invited past 20 (no friend of the inviter's) it shows the request with every member; its yes counts on the device and gives the members its profile key, but its own entry at the hub stays without one, so the hub endorses nobody to it nor it to anybody: its Yos arrive, to a member whose key it does not have yet as a request, within a request's limits (§4.1). From 22 members on its no is refused too: the request stays until the update. A photo or video it sends is stored for 320 fetches at most | nothing to serve (client `groups.rs`) | old clients | – |
  | A profile name from clients before profiles | client `receive.rs` | old clients | `YO_MIN_APP` ≥ the first builds without it |
  | Link v1, safety number v2, backup v3 writes | §2.4, §2.5, §2.3 | old clients | the vault cutoff (§5.2) |
  | Schemas 1–11 (a hub database from before the mesh, imported by `oy migrate`) | hub `migrations/` | old hub data | never while an archive with such a database is kept (the final archive of the first node holds schema 9 and 11 databases) |
  | A backup v3 record kept for its migration: an opaque blob per account, handed out only to a request signed by one of its doors' keys (§2.4) and deleted once the account has a vault | hub `account.rs` (`GET /backup/{id}`), `vault.rs` (`DELETE /backup`) | a device's migration of an account from before | no backup v3 record left |
  | Keychain item v1/v2, state files and rows of before, saves from before multi-device, the old storage key, crash reports as text, devices from before attestation, backup v3 → vault | client `migrations/`, `state.rs`, `statedb/`, `help.rs` | local data | never |
  The client alone knows backup v3: reading and opening a record (the recovery key's derivations) is part of its migration to the vault, never of its sign-in or doors. The hub reads nothing in a record it hands out.

### 4.5 Services
Status: draft ([#1](https://github.com/chriopter/Oy/issues/1)). How a mesh runs the services of §3.5, so that each one answers from every node; not part of what apps and hubs exchange.

Every node runs its own instance of every service, as a separate linked device (§2.5) of the service's one account. Senders encrypt per device (§3.2), so every instance receives and opens every message with its own sessions: no device state is copied, moved or synced. What a service remembers, its timers and its secrets live in synced tables. One synced claim per trigger (a message, a timer, a web call) decides which instance handles it.
```
oy (one process per node)
├─ hub        §4.1–4.4, and /v1/svc/NAME/hook/… for web calls
├─ murmur     synced: service, service_instance, service_claim, service_state(_floor), service_timer, service_secret
└─ services   one child per enabled, pinned service; one local socket each
```

| Table (synced) | Columns | Written by |
|---|---|---|
| `service` | name, app, args, enabled | `oy service add`, `args`, `enable`, `disable`, `remove` on any node |
| `service_instance` | service, node, device number, link code, link until, seen at | each node's Oy, for its own instance |
| `service_claim` | service, id, node, round, lease, until, done | Oy, for an instance (`/claim`) |
| `service_state` | service, key, value, version, removed at | Oy, for an instance (`PUT /state`, a done write); removed rows go after a day (the floor) |
| `service_state_floor` | service, version | Oy, as removed state rows go |
| `service_timer` | service, id, due, node, generation, data | Oy, for an instance (a done write) |
| `service_secret` | service, name, value | `oy service secret set`, `rm` |
- A service's name follows an app's (§4.4); `args` is a list of strings. No table holds a program, a path or a command.
- Service state is stored in plain form like other hub data; services should not store secrets in it — secrets come from the node's environment.
- **Claim ids** (16 bytes, hex). A message: SHA-256("oy service claim v1" ‖ 0 ‖ account secret ‖ sender user id ‖ `sent_at`), first 16 bytes; every instance holds the account secret, so the id is the same at each, and the tables never name the sender. A timer's occurrence: SHA-256("oy service timer v1" ‖ 0 ‖ service ‖ 0 ‖ timer id ‖ generation), first 16 bytes. A web call: 16 random bytes from the node that took it.

**Pinning.** A node runs a service only if its operator pins it: in `services.toml` of its pins directory (`service_pins`, root's; oy-deploy writes it), or a `[services.NAME]` of its config. One standard for all: every service of the checkout starts the same way, with the same sandbox and limits; a service is its folder, nothing in it is Oy's.
```
app      = "APP"                                 # the services' app
commit   = "HEX"                                 # the checkout's COMMIT file MUST start with it, else nothing starts
services = { NAME = "DIR", … }                   # each service and its folder in the checkout (service_checkout)
[process.PROC]                                   # how every service starts: processes, one of them main
program = "{oy}", "/ABSOLUTE" or "IN/CHECKOUT"   # Oy itself, a program of the node, or of the checkout, links resolved; no shell
argv    = ["{checkout}/{dir}/{name}.py"]         # {dir}, {name} (the service's), {checkout}, {state}, {runtime} (its sockets)
env     = { KEY = "{state}/y" }                  # the same placeholders
listen  = true                                   # gets its socket {runtime}/PROC.sock as fd 3 (LISTEN_FDS=1); not main
```
A row of such a service has no arguments (its folder is the pin's). `{oy}` is the node's own `oy` (the runner's program): every service runs as `{oy} service-host {checkout}/{dir}` (main) and `{oy} service-script {checkout}/{dir}/{name}.py` (`listen`), see **The service host** below; no program of another release beside Oy. A `[services.NAME]` of the config (tests, a single program) has `app`, `commit`, `program` (in the checkout) and `args` (the lists a row's arguments MUST equal, `[]` always), or `[services.NAME.process.PROC]` as above with `{1}`…`{9}` for the row's arguments.
- Only `main` gets the service socket, the state and the secrets; another process only its own `env`.
- Oy MUST NOT start a row without a pin, with another app, with args the pin does not list, or with a program that, its links resolved, is not inside the checkout (unless `{oy}` or absolute, the node's own); `oy service list` says why. Arguments go as argv. Oy reads the pins again every 2 s: a service that comes, changes or goes counts without a restart.
- A taken-over node can write any row: stop, delay or withhold answers (a service disabled everywhere, a claim taken and never done, state or timers changed), as a malicious hub withholds deliveries (§1.2). It cannot make another node run a program, argv or commit that node's operator did not pin.

**Sandbox** (`service_sandbox`). All services of a node run in one sandboxed unit, the **runner** (`oy service-runner`): our own code only, so one sandbox for all of them, and a new service needs a pin, nothing of root. The runner's unit (`oy-svc-runner.service`; with this user's manager `oy-svc-NODE-runner.service`) names nothing of a service. Oy writes the runner's **plan** (`{runtime}/runner.plan`: each service's name and its row's arguments) and each process's environment file (`{runtime}/NAME/PROC.env`: the row's arguments as `OY_ARGS`, `OY_ARG_1`…, for main Oy's variables and the secrets). The runner checks every name and its arguments against the operator's pins (it reads them itself, `service_pins`), builds every process from the pins alone (program, `argv`, `env`; the pin's `env` overrides the file, and of the file it takes nothing that steers what a program loads or runs: `PATH`, `HOME`, `LD_*`, `PYTHON*`, `NODE_*`, `BASH_ENV` and the like, which are no secret's names either), starts, restarts (1 s, doubling to 5 min, reset after 10 min up) and stops them as the plan changes, and says what runs in `{runtime}/NAME/status.json`, named by its run (its unit's `InvocationID`). A runner that stopped or started anew (a crash, an OOM, by hand, a new unit) took every process with it, and a status a runner before left is not true any more: Oy takes each service of that runner out of the plan without waiting for it and starts it again after its backoff, all of them. Each process gets a cgroup of its own under the runner's (`Delegate=yes`) with the same limits as every other (256M of memory, no swap, 128 tasks), so one process cannot starve the others. A process that listens gets its socket from the runner (`{runtime}/NAME/PROC.sock`, fd 3, `LISTEN_FDS=1`).
- `system` (the default, real nodes): oy-deploy writes the runner's unit into `/etc/systemd/system` as root (`oy service-units --mode system`) and lets Oy's user `start`, `stop` and `restart` exactly that unit (a polkit rule naming it); nothing else: Oy creates no unit and sets no property (systemd refuses a transient unit of a name that has a unit file). Units that went are masked, never removed; every unit is written by rename. At each start Oy checks that the unit file is what it would write, and refuses one that is not. The runner runs as user `oy-svc`, Oy's unit is in its group (`SupplementaryGroups=oy-svc`): the runtime directory is the group's (`2750`; a service's `3770`, sticky: the runner writes sockets and statuses there and replaces none of Oy's files), the environment files (written whole, by rename) and statuses `0640`; each start a new generation in the plan, which alone restarts a service. Its state: `/var/lib/oy-svc/NAME` (`StateDirectory=oy-svc`). The runner's unit gets at least: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables/Modules/Logs`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid`, `CapabilityBoundingSet=`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `UMask=0077`, `MemoryMax=2G`, `TasksMax=4096`, families `AF_UNIX AF_INET AF_INET6`, the checkout and the pins read-only, the runtime directory writable; not `ProtectControlGroups` (it writes its delegated cgroups, its own user's subtree only).
- `user`: the runner as a unit of Oy's user's own manager, which Oy writes itself into `$XDG_RUNTIME_DIR/systemd/user`, for machines without root (tests, a local mesh): the same sandbox as far as it goes unprivileged (no user of its own, the homes read-only, state and runtime bound in).
- `none`: plain children of Oy in a process group of their own, a single `program` only, no sandbox.
- **What one sandbox costs:** the services of a node share its user, its network (what the most open needs: a bridge calls out) and its file system view: one service could read another's state, sockets, environment files (secrets) and signal its processes. The per-process limits keep one from starving the others by accident; a service could raise its own (its cgroup is its user's). Acceptable while every service is our own code; a service that is not needs a sandbox of its own first (none today).
Their output goes to the journal (the runner's: each line named `NAME/PROC`). The service socket answers only the runner's user (`SO_PEERCRED`). A plan an Oy that was killed left is emptied when it starts again.

**Supervision.** Oy starts each enabled, pinned service, at most one per service and node; stops the group when the row is disabled or removed or the pin goes (`SIGTERM`, `SIGKILL` after 10 s); restarts it when its row, pin or secrets change. A child that exits is restarted after 1 s, doubling to 5 min, reset after 10 min up; what it started goes with it. Without a sandbox, children get `SIGKILL` when Oy dies, and what an Oy that was killed left of an instance (its processes carry its `OY_SVC_STATE`) is ended before it starts again. The child gets an empty environment but for `PATH`, `HOME`, its secrets, and:
- `OY_SVC_NAME`, `OY_SVC_NODE`; `OY_SVC_STATE`, its directory: its device state, never synced or copied to another node; `OY_SVC_HUB`, this node's hub; `OY_SVC_SOCKET`, `service_runtime`/NAME/`oy.sock`, HTTP/1.1 with JSON bodies.
- A client with `OY_SVC_SOCKET` set asks `/claim` before it answers; without it the client behaves as any client (§3.5).
- **Secrets** (an AI service's API key, a partner's client secret): `oy service secret set SERVICE NAME` takes the value on stdin (also before `add`), never as an argument; each is the environment variable NAME (A–Z, 0–9, `_`, not `OY_…`) of every instance. `oy service list` and logs show names only. Synced secrets are in the mesh's backups as all synced rows are.
- While its child runs, Oy notes it every 10 s (`seen at`): an origin seen within 30 s counts as there.

| Socket | Body | Answer |
|---|---|---|
| `POST /claim` | `{id}`, `{id, inbox}` (a message's inbox id; with `local: true` it may answer first) or `{id, timer: {id, generation}}` | `200 {round, until}` its own; `200 {local, by}` answer it now, before `by` (local first); `200 {round, done}` done by this node; `202 {retry_ms}` not yet, or another holds it; `409` done by another; `410` too old |
| `POST /claim/renew` | `{id, round}` | `200 {until}`; `200 {done}`; `409` lost |
| `POST /claim/done` | `{id, round, state: [{key, value or null, version}], timers: [{id, due or null, data, generation}]}`; local first `{id, local: true, inbox, state, timers}` (no round): its claim and done in one | `204`; `409` lost (local: another claimed it); `412 {key, value, version}` a state row moved; `410 {timer}` the timer occurrence it moves or ends is gone; `507` over a limit: nothing written but on `204` |
| `GET /state/{key}`, `GET /state?prefix=P` | – | `200 {value, version}`, `404 {version}`; `{keys}` |
| `PUT /state/{key}` | `{value or null, version}` | `200 {version}`; `409 {value, version}`; `507` |
| `PUT /timers/{id}`, `DELETE /timers/{id}` | `{due, data}`; – | `204`: a timer set (a new occurrence, replacing one of that id) or removed, outside a job |
| `GET /timers/due?wait=s` | – | `200 {timers: [{id, generation, due, data, claim}]}` it may claim now; `204` |
| `GET /hook?wait=s` | – | `200 {id, round, method, path, query, headers, body, body_b64}` a web call; `204` |
| `POST /hook/{id}` | `{round, status, content_type, location, body, headers}` (headers: CORS and `referrer-policy` only) | `204`; `409` its claim is not done in that round; `410` the caller is gone |
| `POST /link` | `{code}` | `204`: this instance offers its link code (unlinked) |
| `POST /link-approve?wait=s` | – | `200 {code}` another node's instance waits to be linked; `204` |
| `POST /instance` | `{device}` | `204`: this node's instance is that device |

Waits are at most 60 s; `503` (no leader) is asked again.

**Claim rule.** A trigger's origin and time: a message's from the inbox id of the instance's copy, which the instance hands over as its client got it (oy-client: `inbox_of`; Oy's own ids, §4.2, carry the node that took the delivery and when); a timer's are the node that set it and `due`; a web call's are the node that took it, now. Without an inbox id the origin is not known.
- No claim yet: at the origin, or without a known origin, Oy writes round 1 at once (a timer: once `due` has passed). Elsewhere only 3 s after the time, or at once when the origin's instance is not there (not seen within 30 s); before that `202`. A message older than 10 min is not claimed (`410`). A web call's claim is written by its node as it comes: only that node has it.
- **Local first** (a message only): the origin's instance asks with `local: true`; while the message is at most 5 s old (`by`), its instance was seen within 15 s and every member says it answers so (`node_feature` level 2, at most 3 h old), Oy writes nothing and answers `{local, by}`. The instance answers at once: its script, its waits and the start of its send before `by`, then its claim and done in **one** write beside the send (round 1, done; only if no claim row is there; its changes as in any done). Elsewhere a message of an origin at level 2 is claimed only 15 s after its time (not 3 s), or at once when the origin's instance is not there. An answer that would start after `by` (a slow script, long waits) is claimed as any other (at the origin at once) and done before it is sent. The instance notes each message it answers so in its state directory until its done is written; a start writes the done of each note left, and answers none again. Every node answers so only once every member does: during a rolling update with a node of a release before (level 1) every message is claimed first, as before, and a node started again on a release before writes its level 1 at its start. Two answers only when the origin's done stays out more than 15 s (a partition, no leader) and another node took it meanwhile; then the origin's done is refused, and the instance logs it (`answered twice`). An answer that fetches a picture from elsewhere is never answered first. Limits, as for any done before its send: the origin dying after its done went and before its send loses that answer (at most once); a member started again on a release before while a message is answered first may claim it after 3 s and answer it too (a rollback, rare and by hand).
- A claim held by another, not done: `202` until `until` has passed by more than 2 s, then Oy writes the next round. An instance keeps a trigger until `409` or its own done, so any of them can still take over.
- Every write is conditional on the row as read and goes through Murmur's leader, all or nothing (`service_guard` fails a write whose condition does not hold). A takeover requires the round and the lease it read: a renewal (which counts the lease up) since makes it fail. A done write requires this node's round, not done. So one instance holds a round at a time, and one round is done. A write of unknown outcome (a timeout) is read back after a read barrier. Without a leader nothing is written: a holder can neither renew nor finish, and waits.
- **Done is one write.** It carries the job's state changes (each checked against the version it read) and timers (set or replace: a new generation; with `generation`, only if still that occurrence: moved or ended by its own job), with the service's limits checked after them. A change is made exactly when its trigger is done.
- `until` is 30 s ahead; the holder renews while it works, every ≤ 10 s.
- **Jobs.** The instance keeps each trigger until it is decided (the client core keeps handed-out messages until acknowledged, §3.2), and resumes them at start; asking `/claim` again gives its own round back (`200`, or `done` if it finished). It marks the claim done, then queues its answer (§3.2). A crash between the two loses that answer, never doubles it.
- Clocks: Oy assumes its nodes' clocks within 2 s (NTP). Safety never rests on them; a fast clock takes over or fires early, a slow one late.
- Claim rows go 1 day after `until`. A removed state key (`null`) keeps its row, its version and no value, so a write at an older version is refused; 1 day after its removal the row goes too (its key may name a user), as one write through the leader like any other, so every node drops it. Its version stays as the service's **floor**: the version of every key without a row (0 before any went), so a writer still holding a version it read before (the key's, or 0 of a key that was not there yet) is refused (`409`, `412`), at any node; a key written again starts after the floor. The database holds both rules itself, alike on every node, also against a node of a release before (a rolling update): a write that makes a row at or below the floor fails whole, and a row that holds a value has no removal time. State and timers: ≤ 100 000 keys, 64 MiB, 100 000 timers per service; a key or timer id ≤ 128 bytes, a value ≤ 4 KiB; ≤ 64 changes in one done write.

**Timers** (reminders, retries, polls). A job sets one in its done write, with an id of its choosing (setting the same id again replaces it) and data (≤ 4 KiB); each setting is a new occurrence with a random generation, so an occurrence never repeats, also after its id went. Its origin is the node that set it, so the message rule applies: it fires there once due, elsewhere 3 s later, at once anywhere when the setter's instance is not there. The row is synced: a timer outlives its node. `/timers/due` hands an instance the occurrences it may claim, with their claim ids; the occurrence's job ends it (`due: null`) or moves it (a new `due`), with its `generation`, in its done write; an occurrence set again or cancelled meanwhile is nobody's to fire: its claim is `409`, its done write `410`, and nothing of it is written.

**Web calls in** (a partner's webhook, an OAuth return). Only a service whose definition says so has an address from outside: `external = true` in `{dir}/{folder}.toml` of the checkout (the service host's definition, below), or `external = true` in a `[services.NAME]` of the config. Every node serves `/v1/svc/NAME/hook/…` for such a service (any method; direct, outside OHTTP, behind the proxy, so the nearest node takes it; body ≤ 64 KiB; ≤ 64 waiting per node, else `503`; ≤ 120 per minute from one address, IPv6 by /64, else `429`); for any other name, one not pinned on this node or one that declares nothing, `404`, the same answer, so nothing tells which services there are.
- **The services' API host** (`service_api_host`, e.g. `api.example.org`): a request to that host for `/NAME/REST?QUERY` is the web call `/v1/svc/NAME/hook/REST?QUERY`, rewritten before routing; every other path there is `404`, so none of the hub's own routes answers on it. One rule at the proxy (the host to every node, path kept) serves every service: a new one needs no change there. Logs MUST NOT keep its path. Oy writes the call's claim (round 1, this node), hands it to its own instance by `/hook`, and answers the caller with what the instance posts to `/hook/{id}` once that claim is done: `Cache-Control: no-store`. The instance checks the path (a token in its state; Oy reads none). No answer in 20 s: `504`. No instance running on this node: Oy hands the call to the mesh (the synced `service_hook`, its body at most 64 KB), a node whose instance runs takes it by the same claim (one only) and writes the answer back, which this node sends; the row goes once answered. None takes it within 3 s, or none reachable for the claim: `503` with `Retry-After`. The host's own pages: `/services` (the services of the checkout, `[{name, group, about, bridge, logo}]`, `Access-Control-Allow-Origin: *`), `/services/FOLDER.png` (a logo) and `/` (a redirect to `service_api_home` where set, else `404`).
- **The catalog for the apps.** `GET /v1/services` answers the same list and `GET /v1/services/FOLDER.png` the same logo (one over 60 KiB: `404`; its answer fits the 64 KiB bucket), inside OHTTP only, from any hub of the mesh: unsigned, on the anonymous connection, no install id, counted at its address as every request (§4.1 limits). So the TLS proxy cannot tell that a phone looks at the services. A client MUST NOT ask the API host instead, also not of a hub without the route (`404`): it keeps the catalog it has. The catalog is not trusted: what it names is shown and opened only as far as the app knows it.

**The service host** (`oy service-host DIR`, `oy service-script FILE [SECONDS]`). How every service of a checkout runs, the same for all; the services repository holds only definitions and scripts.
- `DIR/NAME.toml` (NAME the folder's name): `names` (its accounts' names, the first the folder's in upper or mixed case), `about`, `triggers` (`yo`: it answers a message; `cron`: it may set one reminder per message, and then remembers who until it fires), optional `external` (above), optional per-sender rate-limit overrides `burst` (1–1000, default 3) and `per_second` (0.01–1000, default 1), and only with `external` a `[bridge]` (`client_id`, `return_url`, `help_url`, `call_urls`, `key_header`, optional `open`): a partner whose users connect, OAuth 2 and its key handled by the host, never the script. `open = false`: not open to everyone yet; the catalog says so (`bridge.open`) and a client MUST NOT offer to connect it, all else works, also a connect begun at the partner. An unknown field, or one missing, and nothing starts. A message refused by the rate limit still marks its claim done on the mesh so other nodes do not take it over later.
- `service-host` is the account (the app's CLI as `YO_BIN`, its state `YO_STATE`, linked through Oy as above), claims each trigger, asks the script, lets through only what the definition allows, waits what the answer says to wait (`wait_ms`), and only then writes the job's changes (its state, its timers) in the claim's one done write; then it sends. The claim is renewed while the script runs, the answer waits and its done is written, and a node that stops meanwhile leaves the trigger to another once the claim runs out (a web call answered late is not done: its caller asks again); after the done only the send is left (a crash in it loses that one answer: at most once). A message that came in at its node is answered first (local first, above), its done beside the send. Every minute it logs each message's steps, in ms after it came in at its node (taken, claimed, script, sent, done: medians and most, how many answered first), never who. A web call's answer goes with that done. A device cannot remove itself (the hub refuses its own number): the instance that approved a link notes the device it made in the service's state (`link:N`, when); the new instance marks its device up for good (`link:N` = "up"; a note that comes later leaves it, one that came before is replaced) as soon as its device is known (asked of the CLI before its listener starts, else of its listener until it answers: a new device's listener may be busy for many minutes with its first round to every contact, and is never stopped for not answering then; the account is checked by the listener's `ready`), and a device gone for good (the CLI exits 3) sets its state aside so the next start links anew; any running instance removes a noted device that has not come up after 15 min, and its note, after taking it against the note as read (compare and set to "removing" with its time, and read again right before the removal: a device marked up meanwhile is left; a removal that fails puts the note back; one left taken by an instance that stopped is taken again once as old). A link done marks its device up at once (the number `signin` names). A link that fails once its device was made (exited, not stopped by a signal) sets what it left aside, so the next try links anew: no device is left behind for good. Secrets by name (`oy service secret set`): of a bridge `SERVICES_KEY`, `SERVICES_CLIENT_SECRET`, optional `SERVICES_TEST_USER`, `SERVICES_TEST_KEY`.
- **One account process per node, services asleep** (`[shared.PROC]` of `services.toml`, and `YO_SERVE` in main's `env`). A process the runner starts once for the node, beside the services, in a cgroup of its own (768M, 2048 tasks, within the runner's), its state `{state}` of `_shared` (no service is named so): for Yo `yo serve {state}/yo.sock --root {state}/..`, every service's account in one process, each opened only while used. With `YO_SERVE` (that socket) `service-host` starts no CLI of its own: its commands and its listening go through it. With nothing to do for `SERVICES_IDLE_S` (default 60 s: no job, no event, no web call, no answer whose done is still to be written) it asks Oy to sleep (`POST /sleep {device_id}`, its device at the hub); Oy refuses (`409`) while mail for that device is here or a web call waits, else takes the service out of the runner's plan (none of its processes runs, the script neither) and keeps it **asleep**: it counts as running (its heartbeat, `alive`), and Oy starts it again at once for mail to its device at this node (a long poll's wait; a Yo taken elsewhere has a copy where the device fetches), a web call, a timer due within 5 s, or a link another instance offers. Asleep services and their devices are kept in `{runtime}/asleep.json`: after Oy's restart each sleeps on. Asleep, a service costs Oy a small entry and its waker (under 10 KiB): its pin, its definition and its secrets are read when it wakes, the pin file again only when it changes; a woken one is started before the others are looked at. Of those that nothing woke, at most 8 start at once (a node's first start of a thousand services), and one started so sleeps after 10 s without work. A Yo that `yo serve` fetched as its host went to sleep reaches nobody: nothing of it is saved or acknowledged, the account is opened again from what was saved, and the mail wakes the service. Without `YO_SERVE` a service never sleeps, nor does one whose definition says `awake = true`: Oy starts it wherever it is found asleep.
- `service-script` runs `NAME.py` in one Python process (`OY_SVC_PYTHON`, else `/usr/bin/python3`, `-I -B`): each event in a fork of it, as if started anew, at most 45 s (or SECONDS) and 5 s of the processor. One JSON object in (stdin): `name, trigger ("yo"|"cron"|"webhook"), kind ("yo"|"picture"|"video"|"probe"|"cron"|"webhook"), media, group, remembered, now, out, id, method, path, body, yos, test, keyed`; one JSON list out (stdout), at most 4 actions, one send, one reminder, one reply, one call: `{"send": "yo"}`, `{"send": "picture"|"video", "media": …}`, `{"send": "picture", "jpeg"|"file"|"url": …}`, `{"send": "probe"}`, `{"wait_ms": N}`, `{"remind": UNIX}`, `{"forget": true}`, `{"reply": JSON, "status": N}`, `{"call": URL, "body": JSON}`. Anything else and the whole answer is refused. The script learns no user id, no key, and has no network.
- Its state keys are the same as the executor's of before (yo-services ≤ 0.1.3), the socket the same: during a rolling update a node with the one and a node with the other share accounts, claims and state, and each trigger is answered once. The executor of before refuses a definition with `external`, and this host a `[bridge]` without it: the order is (1) every node's Oy and its runner on a version with `{oy}` (the runner restarted: it resolves `{oy}` itself), (2) node by node the pins to `{oy}` with the checkout of before, (3) then the checkout with `external`.
- `{oy}` names the file at the runner's own path (its unit's `ExecStart`); an update that replaces that file reaches the services when the runner starts again.

**Web calls out.** Any instance may call out from a job. It sends `Idempotency-Key`: the claim id and the call's number within the job, the same in every round. A call whose result the job needs goes before done; one nothing waits for, after it.

**Guarantees.** The work of a trigger may run more than once (an instance that stalled while another took over); what it commits runs once.

| Trigger | Handled | Its state and timer changes |
|---|---|---|
| message | answered at most once (local first: twice only when its origin's done stays out more than 15 s and another took it meanwhile); lost only when the node that did it crashes between done and its outbox, or after 10 min without a leader or an instance | with done: once |
| timer | fires once, at `due` (within the clocks' margin) or later, on any node; late while no node runs the service | with done: once |
| web call in | at most once per request: a node dying mid-call loses it, and the caller's retry is a new request. Once per event only if the service keeps the caller's own event id in its state (compare and set, in the done write) | with done: once |
| web call out | at least once: a takeover repeats a call made before done; once where the other side honours `Idempotency-Key` and the call is the same. A call after done is lost with that node | – |

**Linking.** The operator signs the account up once, by hand, on one node (the first instance's state). An instance without an account starts a link (§2.5; v2 for an account with a vault, §2.6) and offers its code (`/link`); Oy writes it into its `service_instance` row for 10 min. Only the mesh's members write synced rows (Murmur's mutual TLS with node keys), so a code there comes from a node of the mesh. `/link-approve` hands each running instance such a code of another node once; the instance links it without a tap, the one exception to §2.5's tap, for service accounts only. Another instance approving the same code gets `409` (§2.5). Registered, the instance tells Oy its device number (`/instance`); Oy clears the code. The service's app takes more than one device (`[apps.NAME] link`).

**Lifecycle.**
- **Add** (`oy service add NAME APP`; `[ARG …]` only for a config's own pin): every node with a pin starts its instance within seconds; the new ones link. A node joining the mesh starts every pinned service the same way.
- **Remove or disable:** every node stops its instance; timers wait, web calls get `503`. Remove drops the row; the state, timers and secrets stay, and each node its device state, so adding it again needs no link and loses nothing (`--purge` deletes them).
- **Arguments, secrets:** a change restarts each node's instance; triggers wait meanwhile.
- **Update:** a new commit of the checkout (oy-deploy: a release and the pins file's `commit`), rolled out node by node; each node restarts its instance, the others keep answering. Old and new versions share the state for that while: a service changes the form of its values only in a way both read.
- **A node leaves:** an instance elsewhere takes out its device (`DELETE /devices/{n}`, §4.2; with a vault, a vault write with `remove`, §2.6), so senders stop encrypting to it; its timers fire elsewhere.

**Failure cases.**

| Case | Result |
|---|---|
| origin node or its instance down before the claim | another instance claims after 3 s, 15 s for an origin that answers first (at once once the origin is not seen for 30 s) |
| origin answered first, dies before its done | its answer may have gone: another claims after 15 s and answers too only if the origin's done did not come; a start of the origin writes the done of a noted answer |
| origin node down after its claim | the claim expires; another takes the next round after ≤ 32 s, if its node reaches a copy of the envelope (§4.2) and a leader |
| slow job | the holder renews; one that lost its round gets `409` and drops its answer and its changes |
| holder stalls past `until`, comes back | its done is `409` if another round was written; else it finishes: either way once |
| two jobs change one state row | one done wins; the other gets `412`, reads again and decides again |
| a timer due on several nodes at once | one claim wins; the others get `202` or `409` |
| clocks apart | timers fire up to the skew early or late; nothing fires twice |
| a node dies during a web call | the caller gets an error and retries at another node, as a new call |
| the child restarts | its triggers resume with their claims (`200` own round or done) |
| no leader in reach | no claims and no writes; messages wait up to 10 min, timers until a leader is back, web calls `503` |
| all instances down | envelopes and timers wait (§4.2); handled at start (messages if younger than 10 min) |
| more nodes than devices | an account has ≤ 16 devices (§4.2): ≤ 16 instances per service |

**What the hub learns.** In its tables: the operator's rows (names, arguments, secrets, which node holds which device number); per trigger an opaque claim id, its origin node (which it saw anyway), the answering node and times; the service's state, plain, and its timers. Of a web call what any web server sees (IP, time, size, its path). Not the sender of a message (sealed sender, a claim id keyed by the account secret). To the hub each instance is a device of the service's account like any other (§1.1). The instances run on every node: whoever controls a node reads the service's messages, state, secrets and senders, as anyone running a service does (§3.5).

## 5. Considerations
### 5.1 Known limits
- Trust the hub for user, key and device bindings (§2.1) and the current backup (§2.4). Only the hub itself can serve an older backup (OHTTP stops it in transit); a replaced `🔑 recovery key` opens it until the hub drops the old record. OHTTP prevents swaps and replays in transit. The hub itself can lie (§4.1).
- Comfort: the platform keychain (iCloud Keychain, Google Block Store) restores the `🔐 account key`, so whoever controls that cloud account can restore the account. Push urgency and opt-out crash reports are similar trade-offs.
- Keychain door (§2.6): its secret syncs in the person's Apple or Google account. A device taken out of the roster that is still signed in to that account can read the keychain item and come back through the door; signing it out of that cloud account (or removing it there) ends that. A door only the device taken out had goes with it; one another device has too (the same iCloud Keychain) stays, and can be taken out by itself. A locked phone is protected by the platform's device encryption, not by Oy.
- Restore rollback (§2.6): a door binding stops a hub from handing a restoring device a vault of another identity. A new phone has no roster serial of its own yet, so a hub can still hand it an older, genuine vault whose roster lists a device taken out since; the phone's first write signs that device in again and seals it the new vault key. Until key transparency (§5.2, #9) nothing on the phone shows it.
- Hub and a device taken out (§2.6): a device taken out keeps the identity's seed, so with the hub's help it can sign a roster of its own (itself in it, a vault key it knows committed) that devices and contacts take as the account's. The roster's chain shows such a fork only to whoever sees both; until key transparency (§5.2, #9) logs every roster, nothing does. A rotatable identity is the other fix.
- Strangers cannot lock out contacts. No rate limit applies solely by recipient across both delivery classes (§4.1). Forged decryption errors can only repeat content (§3.2).
- Groups (§3.4): a message to a group can reach the hub as one request. The hub then learns for certain which accounts it goes to, and that they share a group with the sender. It is not told who sends, but the sender is the member who is missing. Before, it could only infer this from deliveries made at the same moment. It cannot read the message, the group's name or its picture, and it neither stores nor logs who was in such a request. What is stored for its devices until they fetch it names one common body.
- Copied state (§3.4): a device that finds its state in another file than before takes it for a copy and begins its groups' keys anew. A state put back in place (the file overwritten, a disk or a virtual machine rolled back) it cannot tell; it may then encrypt two messages with the same step of a key, as sessions between two people may today. Whoever holds both, encrypted, can tell whether they begin alike, but reads neither, and the receivers take the second for one they had.
### 5.2 Planned
- Accounts and groups: additional devices (phase 2), username changes or releases, group admins and invite links.
- Backup v4: bind version, door and user id as AAD, and commit to `K`. With the vault (§2.6) its doors replace backup v3's.
- Vault cutoff (§2.6): once the apps with it on are past their minimum builds, backup v3 writes and signed requests of devices whose account has a vault go; the hub password and the doors remain. An install from before the vault updates at any time after it (§4.4): its account is migrated from the device's own state, which needs the first vault write and its hub password without a device signature (proven by the account key's signature in `BoundIdentity`). A new phone of an account that never got a vault signs in with the recovery key: the client's migration fetches the account's backup v3 record (an opaque blob to the hub, handed out against the recovery key's proof), opens it, makes the vault and has the record deleted.
- Privacy: cover traffic, key transparency (#9: each account's signed rosters, §2.6, as they are, in a log every device checks its own against) and private contact discovery.
- Abuse: attestation at registration if accounts are made in bulk.
### 5.3 References
- M. Marlinspike, T. Perrin, "The X3DH Key Agreement Protocol", Signal, 2016.
- E. Kret, R. Schmidt, "The PQXDH Key Agreement Protocol", Signal, 2023.
- T. Perrin, M. Marlinspike, "The Double Ratchet Algorithm", Signal, 2016.
- M. Marlinspike, T. Perrin, "The Sesame Algorithm: Session Management for Asynchronous Message Encryption", Signal, 2017.
- T. Perrin, "The XEdDSA and VXEdDSA Signature Schemes", Signal, 2016.
- Encoding and terminology: RFC 2119 and 8174 (key words), RFC 8446 §3 (presentation language), RFC 9000 §16 (variable-length integers).
- Cryptography: RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305).
- Unicode: UTS #51 (emoji), UAX #15 (normalization).
