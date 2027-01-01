<h1 align="center">Oy</h1>

<p align="center">
<b>Oy is a server for the Signal protocol.<br>Run it on one machine, or on several as a mesh near your users.</b>
</p>

<p align="center">Used by <a href="https://github.com/YoAgain/yo">Yo</a></p>

<p align="center"><a href="protocol/SPEC.md">Spec</a> · <a href="OPERATING.md">Operating</a> · <a href="https://github.com/chriopter/Oy/releases">Releases</a> · <a href="https://github.com/chriopter/murmur">Murmur</a></p>

Oy is a private messaging backend you run yourself. Your app gets Signal's own encryption,
[libsignal](https://github.com/signalapp/libsignal), through the Oy client, a library for iOS, Android and the command line; a reference client lets you try it in minutes. Start with
one node, and add nodes around the world later without changing the app: they share one database through
[Murmur](https://github.com/chriopter/murmur).

<p align="center"><img src="dev/img/world.svg?v=2" width="800" alt="A world map with Oy nodes in North America, Europe and Asia, linked as one mesh, and a dashed new node joining near Sydney. A message from Alice in Europe goes to the node in Europe, along the mesh to the node in Asia, and on to Bob in East Asia. It is end-to-end encrypted: the nodes carry sealed envelopes they cannot read."></p>

- 🔒 **End-to-end encrypted** with libsignal, the library inside Signal. The servers store messages they cannot read.
- 🌍 **One node or a mesh:** nodes share one database through [Murmur](https://github.com/chriopter/murmur), so each
  user is served by a node nearby. One network can serve many apps.
- 🛡️ **Post-quantum:** key exchanges built to resist future quantum computers: libsignal's PQXDH between phones,
  ML-KEM-1024 between servers and, as apps move over, for every request.
- 🧅 **Hidden from the proxy:** each request is encrypted once more, to the server itself (Oblivious HTTP), so
  Cloudflare in front sees only the IP, the time and the size.

## Messages follow the reader

```
  sender ──▶ node A ──────── copy ────────▶ node B ◀── reader fetches here
             (keeps one)                    (keeps one)

  fetch at B:  B's own messages ─────────────────────▶ answer, at once
               ask all other nodes in parallel ──────▶ the same long poll, or the next fetch
```

A message is kept on two nodes: where it was sent, and where its reader last fetched. So it is usually already
waiting where the reader asks. A fetch answers at once with what its node holds and gathers the rest from the other
nodes in parallel: fast and complete, with no fixed home node, from three nodes to many. A node that is down does not
hold up the usual fetch: its messages come with a later one (only a reader who has just moved to another node waits
for the others, up to 3 s). On a three-node test mesh with the round trips between
Europe, North America and Asia, a fetch takes 2–4 ms (p50) on every node, and a lookup under 1 ms; before, a fetch away
from the reader's home node took 106–249 ms and a lookup 102–347 ms.

## How a message travels

<p align="center"><img src="dev/img/journey.svg?v=6" width="640" alt="A message goes from Alice's phone through Cloudflare and the mesh of nodes to Bob's phone. It is end-to-end encrypted: readable only on the two phones."></p>

Who sees what:

| Hop | Sees | Keeps |
|---|---|---|
| Alice's and Bob's phones | the message | what the app keeps |
| Cloudflare | IP, time and size of each request; not its content (OHTTP) | Cloudflare's own logs, outside Oy |
| Nodes | recipient's inbox, size, time, sender's IP; not the sending account (sealed sender) | the sealed envelope and its time, on at least 2 nodes in 2 zones, until delivered (max 30 days); IPs only in memory, for rate limits |

<p align="center"><img src="dev/img/relay.svg?v=1" width="640" alt="How the app finds its nearest node: its first request goes to the shared host and Cloudflare hands it to any node; the answer names the nearest live node in an Oy-Relay header; from then on the app sends its OHTTP requests straight to that node's own host, and back to the shared host if no hub got a request. Only transport changes."></p>

**The nearest node (#45).** Cloudflare hands a request to the shared host to any node, so every answer names, in
`Oy-Relay`, the nearest live node for the Cloudflare data centre the phone came in through, at a host of its own. The
app sends its OHTTP requests there from then on, and goes back to the shared host only when Cloudflare says no hub got
one. Only transport changes: the hub's identity, its OHTTP keys and the vault stay with the shared host, and the home
hub and where messages are kept stay the same ([SPEC §4.1](protocol/SPEC.md#41-transport), Relay).

## Data

[`murmur.toml`](murmur.toml), built into `oy`, lists the stray and the local tables; every other table is synced (a
server's own murmur.toml holds only its node and mesh)
([Murmur's modes](https://github.com/chriopter/murmur#modes-per-table)). The stray tables' schemas are Oy's code,
their copies follow `redundancy` (the operator's to change: OPERATING.md, Murmur's config):

| Kind | Tables | What it means |
|---|---|---|
| 👑 Synced | accounts, devices, keys, names, groups, backups, support, statistics, problem reports | every node has every row; the leader orders the writes, so a name is taken once |
| 🕊️ Stray, 2 copies in 2 zones | messages, photos and videos, photo receipts, user reports | written where it arrives, with a copy on a node in another zone |
| 🏠 Local | per-node counters and buffers | stays on its node |

## Quick start

Try a mesh of Oy nodes on your machine. You need Rust, `protoc` and [uv](https://docs.astral.sh/uv/).

**1. Install** `oy`, `oy-client` and `oy-deploy`, from the repository's root:

```sh
cargo install --locked --path server              # oy, the server
cargo install --locked --path client/reference    # oy-client, the reference client
uv tool install ./ops/deploy                      # oy-deploy
```

**2. Start a node** on this machine, in the background:

```sh
oy-deploy local up
```

**3. Two clients talk** through it:

```sh
oy-client alice register
oy-client bob register
oy-client alice send bob 'Oy!'
oy-client bob sync                 # Bob gets "Oy!"
```

**4. Add a second node** and send through it to Alice on the first:

```sh
oy-deploy local add                # hub-2 joins the mesh
oy-deploy local status             # both list hub-1 and hub-2 as members
oy-client carol register --node 2  # Carol stays on node 2
oy-client carol send alice 'Oy from node 2'
oy-client alice sync 5             # Alice gets it on node 1
```

`oy-deploy local down` stops the nodes and keeps their data; `--purge` deletes it too.

To run a network of servers, use `oy-deploy` ([ops/deploy](ops/deploy)). [OPERATING.md](OPERATING.md) has every step.

## Run it safely

This is the setup `oy-deploy add` builds, and the one we recommend.

<p align="center"><img src="dev/img/safe.svg?v=1" width="800" alt="Apps reach Cloudflare. Each node opens an outbound tunnel to Cloudflare from cloudflared, which passes requests to oy on localhost. Nodes deny inbound connections; they sync with Murmur over Tailscale, and the operator reaches them by SSH over Tailscale."></p>

- **Exposed:** no port for apps. On each node with ingress, `cloudflared` dials out to Cloudflare, and `oy`
  listens on localhost only.
- **Firewall:** inbound is denied except Tailscale and SSH. SSH takes keys only and post-quantum key exchange only
  (ML-KEM or sntrup761). Set `public_ssh = false` to allow SSH over Tailscale only (recommended).
- **Cloudflare sees** each request's IP, time and size. Oblivious HTTP hides which account or inbox it is for.
- **Between nodes:** Murmur's port 7400 is open on Tailscale only, with mutual TLS 1.3 (ML-KEM-1024, ML-DSA-87 node
  keys) inside. A Tailscale ACL that lets only the nodes reach each other is recommended; oy-deploy does not set one.
- **Secrets** stay in your password manager. A node gets only the keys it uses (see Secrets below).

## Security

Threat model and known limits: [SPEC §1.2](protocol/SPEC.md#12-threat-model) and [§5.1](protocol/SPEC.md#51-known-limits).
Every route the server answers: [Endpoints](#endpoints).
Report vulnerabilities privately through [Yo's form](https://github.com/YoAgain/yo/security/advisories/new).

## More

<details>
<summary><b>What is in this repository</b></summary>

| | |
|---|---|
| [`protocol/`](protocol) | the protocol OyIP: [SPEC.md](protocol/SPEC.md) and the crate `oyip` |
| [`server/`](server) | the server: crate `oy-hub`, binary `oy` |
| [`client/`](client) | the Oy client every app links (`oy-client`, with Swift and Kotlin bindings) and the reference client in [`client/reference`](client/reference) |
| [`ops/`](ops) | `oy-deploy`, which sets up servers over SSH, and the admin page |
| [`dev/`](dev) | end-to-end tests, rehearsals, diagrams |

</details>

For a cluster, start with [oy-deploy.example.toml](oy-deploy.example.toml) and the [deployment guide](OPERATING.md).

<details>
<summary><b>Configuration and apps</b></summary>

A server reads `oy.toml` ([example](server/oy.example.toml)), [`murmur.toml`](murmur.toml) and its
key files from one directory. Environment variables are listed at the top of [server/src/main.rs](server/src/main.rs).

Each app gets an `[apps.NAME]` section with its own accounts, limits and push settings. Add a section and its keys,
then run `oy reload`. Details: [SPEC §4.4](protocol/SPEC.md#44-apps).

</details>

<details>
<summary><b>Secrets</b></summary>

No secret is ever in git. The model is [YoAgain/yo#20](https://github.com/YoAgain/yo/issues/20); details in
[OPERATING.md](OPERATING.md#the-service-seed-issue-20).

**Stored: 3 secrets**, in your password manager and nowhere else.

| Secret | Does | Rotate |
|---|---|---|
| Operator key | signs each new server's join (Murmur) | new key, its pin on every server |
| Service seed | derives the service keys below | switch to the spare seed |
| Spare seed | derives the spare keys the apps already pin | only used when the seed leaks |

**Derived from the seed, never stored:** the OHTTP key (ML-KEM-1024), the trust root (signs the server certificates,
then forgotten), each app's server certificate and zkgroup params, and oy-node-stats' read key (`oy/stats-read/v1`,
the admin's bearer token to every node's stats; `oy-deploy admin --stats-key`, a new `stats_key_version` rotates it). The spare seed gives the spare OHTTP key and
trust root. Servers hold them as files; `oy service-keys hub` makes them again. Keys made before the seed stay valid
until you rotate them.

**Per server, never copied:** the node key (`node.key`), the server's identity in the mesh. Rotate: remove the server
and join it again.

**From vendors and operations**, rotated where they come from:

| Secret | For | Lives in |
|---|---|---|
| APNs key, FCM account | push, per app | each server, `/etc/yo/APP/` |
| Cloudflare tunnel token | connects servers to Cloudflare | password manager, servers with ingress |
| Tailscale auth key | adds a server to the private network | password manager |
| Backup storage keys | upload backups to R2 / S3 | password manager, each server |
| Backup key (age) | decrypts backups | your machine and offline, never a server |
| Vultr token, SSH keys, admin login | servers, access, the admin page | password manager, your machine |

**Going away (#20):** the X25519 OHTTP key (once all apps use ML-KEM), the admin token (the node is the
admin through its admin socket, `oy admin`; the token is removed by configuration), and the Play Integrity keys.

</details>

<a id="endpoints"></a>
<details>
<summary><b>Endpoints</b></summary>

Every route the server answers ([server/src/lib.rs](server/src/lib.rs)). **OHTTP ✓**: served inside
`/v1/ohttp` only (direct `426`), support's direct too. Without ✓: direct only. Bodies and answers:
[SPEC §4.1](protocol/SPEC.md#41-transport).

| Route | For | Auth | OHTTP |
|---|---|---|---|
| **Discovery** | | | |
| `GET /` | a landing page | none | |
| `GET /.well-known/yo-hub` | the app's features | none | |
| `GET /.well-known/yo-hub-key` | empty; iOS builds ask it whether the hub answers | none | |
| `GET /.well-known/yo-trust-root` | the trust root | none | |
| `GET /.well-known/yo-zk-params` | the app's zkgroup params | none | |
| `GET /.well-known/yo-ohttp` | the OHTTP key | none | |
| `GET /.well-known/apple-app-site-association` | passkeys on iOS | none | |
| `GET /.well-known/assetlinks.json` | passkeys on Android, if set | none | |
| **OHTTP** | | | |
| `POST /v1/ohttp` | one wrapped request | the inner request's | |
| `PUT` `GET /v1/blobs/t/{ticket}` | one photo or video | ticket (any hub of the mesh) | |
| **Accounts** | | | |
| `POST /v1/register` | a new account | proof of the account key | ✓ |
| `GET /v1/username/{name}` | is the name free | none | ✓ |
| `POST /v1/lookup` | a user's keys | signed device | ✓ |
| `PUT /v1/prekeys` | upload prekeys | signed device | ✓ |
| `GET /v1/certificate` | a sender certificate | signed device | ✓ |
| `PUT /v1/push` | the push token | signed device | ✓ |
| `PUT /v1/access-key` | who may write to me | signed device | ✓ |
| `PUT /v1/bot` | mark as a bot | signed device | ✓ |
| `GET /v1/devices` | my devices, and whether the account has a backup | signed device | ✓ |
| `DELETE /v1/devices/{n}` | remove a device | signed device | ✓ |
| `DELETE /v1/account` | delete the account | signed device | ✓ |
| `POST /v1/link` | start linking a device | none | ✓ |
| `GET /v1/link/{id}` | wait for the link | link id | ✓ |
| `PUT /v1/link/{id}` | send the link | signed device | ✓ |
| **Messages** | | | |
| `POST /v1/inbox/{user}` | deliver an envelope | access key, or signed | ✓ |
| `GET /v1/inbox` | fetch, long poll | signed device | ✓ |
| `POST /v1/inbox/ack` | mark as received | signed device | ✓ |
| **Photos and videos** | | | |
| `PUT /v1/blobs/{id}` | upload, or ask for a ticket | signed device | ✓ |
| `GET /v1/blobs/{id}` | download, or ask for a ticket | blob id | ✓ |
| `DELETE /v1/blobs/{id}` | count a fetch | blob id | ✓ |
| **Groups** | | | |
| `GET /v1/group-auth` | a group credential | signed device | ✓ |
| `POST /v1/group-credential` | a profile key credential | none | ✓ |
| `PUT` `POST /v1/groups/{id}` | create, read or change a group | zkgroup proof | ✓ |
| **Backup and storage** | | | |
| `PUT /v1/backup` | store the backup | signed device | ✓ |
| `POST /v1/backup` | store a first backup, replacing none | signed device | ✓ |
| `GET /v1/backup/{id}` | fetch the backup | door key | ✓ |
| `GET` `PUT /v1/storage` | the account's encrypted settings | signed device | ✓ |
| `GET /v1/storage/pages/{since}`, `PUT /v1/storage/pages` | its friends and profile keys, in pages | signed device | ✓ |
| **Attestation** | | | |
| `GET /v1/attest/challenge` | a challenge | none or signed | ✓ |
| `POST /v1/attest` | App Attest or Play Integrity | signed device | ✓ |
| **Support**, if enabled (not OyIP) | | | |
| `GET` `POST /v1/help/messages` | talk to the operator | install id | ✓ |
| `POST /v1/help/read`, `/v1/help/report` | read mark, report a user | install id | ✓ |
| `POST /v1/help/crash`, `/v1/help/error` | crash and error reports | install id | ✓ |
| **Admin** | | | |
| `DELETE /v1/admin/users/{user}` | delete an account | the node (admin socket; the token during the change) | |
| `/v1/admin/messages/…` | support threads | the node (admin socket; the token during the change) | |
| `GET` `PUT /v1/admin/diagnostics` | diagnostics; `PUT` marks a group done or open: `{"id"}` this hub's own, `{"signature"}` the mesh's | the node (admin socket; the token during the change) | |
| `/v1/admin/reserved/…`, `/v1/admin/names/…` | reserved names, name rules | the node (admin socket; the token during the change) | |
| `GET /v1/admin/live` | the live stream | the node (admin socket; the token during the change) | |

</details>

<details>
<summary><b>Build, test and release</b></summary>

```sh
cargo test --workspace --locked
(cd ops/deploy && uv run --with pytest --with textual pytest)
(cd ops/admin && python3 -m unittest discover -p 'test_*.py')
```

CI runs these on every push. Tags are signed: `vX.Y.Z` is a [release](https://github.com/chriopter/Oy/releases)
with the static `oy` binary, and apps pin it; `release-N` is what runs on Yo's network.

</details>

<details>
<summary><b>Dependencies and their watchers</b></summary>

Every pin has a watcher. [Dependabot](.github/dependabot.yml) opens weekly PRs (one per ecosystem for minor and patch
releases, one per major); [watch-pins.yml](.github/workflows/watch-pins.yml) runs
[dev/watch-pins.py](dev/watch-pins.py) every hour (and by hand). A new Murmur release (its newest `vX.Y.Z` tag): a PR
`pins/murmur` of its own, auto-merge on and its Test run approved by the workflow: it merges itself (squash) once
Test's jobs pass, which main
requires of a merge (ruleset "Tests before a merge"; an admin's own push bypasses it). Everything else that
moved: one PR `pins/auto` with Test started, merged by a person with **Squash and merge**. Main takes signed commits
and a linear history only; GitHub signs the squash. Cargo.toml and Cargo.lock always name one Murmur tag and its
commit: every build is reproducible, and the newest release follows within the hour.

| Pin | Where | Watched by |
|---|---|---|
| crates.io crates (exact `=x.y.z`) | `Cargo.toml` of every crate, `Cargo.lock` | Dependabot `cargo` |
| Murmur (git, a release tag) | `Cargo.toml` `murmur`, `Cargo.lock` (its entry only) | watch-pins: newest `vX.Y.Z` tag, auto-merged |
| libsignal (git tag: `libsignal-protocol`, `zkgroup`, `libsignal-core`, `libsignal-account-keys`) | `Cargo.toml` | watch-pins: newest `vX.Y.Z` tag |
| Rust | `rust-toolchain.toml` | watch-pins: newest stable |
| GitHub Actions (major tags) | `.github/workflows/*.yml` | Dependabot `github-actions` |

Held on purpose: `rand` stays 0.9 while libsignal takes rand 0.9 RNGs (Dependabot skips 0.10 and later). Not
pinned, newest at install: protoc (apt on the runner), oy-deploy's `textual` and `pytest`, cloudflared and Tailscale
on a node (their apt repositories, then unattended-upgrades).

</details>

<details>
<summary><b>Lines of code and history</b></summary>

<!-- loc -->
![Lines of code: per day and by part](dev/loc-chart.png)
<!-- /loc -->

Shaded: the history imported from Yo (tag `import/yo-2e56caf`). [dev/yo-commit-map.txt](dev/yo-commit-map.txt) and
[dev/yo-client-commit-map.txt](dev/yo-client-commit-map.txt) map Yo's commits to the ones here. Redraw:
`python3 -I dev/loc-chart.py`

</details>

## License

[AGPL-3.0-only](LICENSE.md). Oy links [libsignal](https://github.com/signalapp/libsignal) (AGPL-3.0).
[Murmur](https://github.com/chriopter/murmur) is MIT.
