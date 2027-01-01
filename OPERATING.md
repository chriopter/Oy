# Operating an Oy network

The operator's guide: provisioning and running servers with `oy-deploy` ([ops/deploy](ops/deploy)), the admin page
([ops/admin](ops/admin)), backups and restores, and the go-live rehearsal that moved Yo's hub onto Oy. What Oy is and
how to build it: [README.md](README.md); the protocol: [protocol/SPEC.md](protocol/SPEC.md).

## oy-deploy

The one ops tool for Oy servers: `add` provisions a bare Ubuntu server end to end and joins it to the
Murmur mesh, `update` rolls a new hub binary over the nodes, `status` shows them all. A Textual TUI on a
terminal; `--plain` for scripts; `--dry-run` prints every command and runs nothing.

```sh
uv tool install ./ops/deploy            # or: pip install ./ops/deploy
mkdir -p ~/.config/oy-deploy && cp oy-deploy.example.toml ~/.config/oy-deploy/config.toml
# Edit the copy: set your own addresses and operator fingerprint before connecting.
oy-deploy status
oy-deploy add --from hub-1 --ssh root@NEW-ADDRESS --id hub-8 --zone us --binary target/release/oy
oy-deploy update --all --dry-run                 # blocked without --dry-run
```

### Config

`--config`, else `$OY_DEPLOY_CONFIG`, `./oy-deploy.toml`, `~/.config/oy-deploy/config.toml`. It holds the nodes
(id, zone, SSH login, mesh address), the hub's `[limits]` and module switches; see
[minimal inventory](oy-deploy.example.toml) and [optional sections](ops/deploy/oy-deploy.example.toml). Hostnames, addresses and tailnet names live there only, never in
the repo. One file per network or service (e.g. `yo.toml` in an operator's private repo) holds everything:
relative paths in it (`tables`, each `[[app]]`'s `section` and `keys`) are relative to that file; `[apps.NAME]` in it
is this network's values for an app, merged over the `[[app]]`'s section files (the app repo's defaults; a list is
merged in order, sub-tables key by key) and used only with an `[[app]]` of that name; `[secrets.*]` may list where
each secret lives (references, never values), which oy-deploy does not read. Secrets live nowhere: the Tailscale auth key comes from `OY_DEPLOY_TS_AUTHKEY` / `TS_AUTHKEY` or is typed
into the TUI and goes to the server over SSH stdin; the hub's keys go from the existing node to the new one
through memory; the operator key never leaves this machine (below).

#### The mesh's trust: node keys and the operator key

Murmur's nodes speak TLS 1.3 with ML-KEM-1024 only and know each other by ML-DSA-87 node keys; nobody joins
without a join authorization signed by an operator key the nodes pin. The config says:

| Key | What |
|---|---|
| `mesh_name` | the mesh's name (`[cluster] mesh`); an authorization is for this mesh only |
| `operator_keys` | SHA-256 pins (hex) of the operator keys whose authorizations the nodes take (`[cluster] operator_keys`); a second pin is how a new operator key comes in (rotation: pins in the config, every node's `murmur.toml` again, a restart each) |
| `operator_key_command` | a command that prints the operator key (its seed, hex), e.g. `["op", "read", "op://Private/oy-operator-key/password"]`; else `$OY_DEPLOY_OPERATOR_KEY`, else a prompt (or the TUI's field) |
| `local_binary` | an `oy` that runs on this machine, to sign (default: `binary`) |
| `authorization_valid` | how long an authorization admits its node (default `1h`) |

The operator key is made once, on the operator's machine: `oy operator-key new op.key` prints its pin; put the file's
one line (the seed) into the password manager, delete the file, and the pin into `operator_keys`. It is held in
memory only to sign, never written to disk, never sent to a server. A node's key is made on that node
(`oy node-key new`) and never leaves it.

SSH logins are key-based (`ssh` with `BatchMode`, one shared connection per host). A login other than root runs
every step with `sudo -n`.

### add

| Phase | On | What |
|---|---|---|
| base | new | packages, user `yo`, SSH by key only and with post-quantum hybrid key exchange only (ML-KEM, else sntrup761: what the node's OpenSSH knows; `sshd -t` before the reload, which keeps open sessions; your own `ssh` needs OpenSSH 9.0 or later), ufw (all in on `tailscale0`, SSH public unless `public_ssh = false`), unattended-upgrades for every origin, never an automatic reboot (`oy-deploy reboot`, below) |
| tailscale | new | install, `tailscale up --auth-key=file:…` (a file in `/run`, removed at once), hostname = node id |
| node | new | `/opt/yo/oy`, `/etc/yo/hub.toml` (Oy: listen, `[limits]`, modules), `/etc/yo/murmur.toml` (`[node]`, `[cluster]` mesh, operator keys, the other nodes as seeds and `redundancy`, the tables of [`murmur.toml`](murmur.toml) with the operator's parity), the keys (`server.cert`, `zk.params`, `ohttp.key`, copied from the existing node), `oy.service` |
| join | new | `oy node-key new` as user `yo` (a key there from a try before is kept): its key id |
| join | existing | its mesh address and key id (`oy status --json`: `key_id`) |
| join | here | `oy authorize` with the operator key on stdin: this key may join this mesh as this node id, through the existing node, for `authorization_valid`; refused unless the key is one of `operator_keys` |
| join | new | the authorization into `/run/oy-deploy/join.env` (`YO_MURMUR_JOIN`) over SSH stdin, start |
| online | new | wait until the hub answers and has a Raft role; drop the used authorization |
| sync | new | wait for the main sync |
| media | new | the countdown until media distribution starts (always after the main sync), then its progress |

Every step is an idempotent shell snippet: after a failure, fix the cause and run the same command again.
Once done, oy-deploy prints the `[[node]]` entry to add to your config.

### Credentials and app defaults

`oy-deploy` 0.10.6+ accepts `op://vault/item/field` references in `operator_key`, `service_seed`,
`tailscale_auth_key`, `[provider.NAME] token`, `[cloudflare] token`, `[ingress] token` and `[backup] offsite_conf`.
It runs `op read` locally only when needed. Use either the reference or the corresponding `*_command`.
For an existing tunnel, `[ingress] token_from = "hub-1"` reads its connector token over root SSH from that
ingress node. Keep the source online until another node takes over.

Omit `section` when the app is configured inline. Oy looks for `NAME/server.cert` and `NAME/zk.params`
by default. The `yo` app also has built-in defaults for `alert`, `sound`, `category` and `data_key`.

### Shared node settings

With `oy-deploy` 0.10.6 or later, put common settings in `[node_defaults]` once per network.
Each `[[node]]` can override them, including `ingress = false`. The same validation applies after merging.
The supported keys are `provider`, `plan`, `ingress`, `listen`, `etc`, `data`, `bin`, `run_as` and `service`.
Keep identity, role, region and mesh addresses on individual nodes. Defaults apply only to nodes in the file.
`tailscale_ip` on a node sets SSH to `root@IP` and both mesh addresses to `IP:mesh_port`.
For a different SSH user or bind address, use `ssh`, `mesh` and `mesh_listen` instead.

```toml
[node_defaults]
provider = "vultr"
plan = "vhf-1c-1gb"

[[node]]
id = "hub-8"
zone = "eu"
region = "fra"
```

### add NAME: a node of the network config, complete

`oy-deploy add hub-8 [--yes] [--dry-run]` takes `[[node]] id = "hub-8"` from the config and does everything:

| Step | What |
|---|---|
| preflight (here) | the binary's SHA-256 against `binary_sha256`; the operator key, the Tailscale auth key (`tailscale_auth_key_command`, `$OY_DEPLOY_TS_AUTHKEY` or a prompt), the tunnel token (`[ingress] token_command`): read into memory only |
| server | `provider = "vultr"`, `region`, `plan`: created through the API with cloud-init (the operator's SSH keys from `ssh-add -L`, no password login, ufw, unattended-upgrades, NTP, swap, sysctl), label `<label_prefix><id>`, the provider's `tags` (never the test tag `load-test`); found again by its label on a re-run. Without a provider: the server at `ssh` is adopted |
| stage 1 | `base` (as for every node), a full upgrade and a reboot if one is required, Tailscale; then the node's mesh address (its tailnet address, or the provider's) |
| stage 2 | the pinned binary (checksum checked again on the node), `hub.toml` and the mesh's tables from the source node, `oy.socket` + `oy.service`, keys, `oy.env` and credentials from the source node (through memory), the operator-signed join, **the role checked** (a learner that came up a voter fails here, before any traffic), sync, media, backups |
| ingress | the ports of the tunnel's other routes (`forward`) passed to `forward_to` over the mesh network (there: a socket on its mesh address that admits the ingress nodes only, `IPAddressAllow`), cloudflared and its token (root only), `oy-ingress-check` (hub answers, member, lag ≤ `max_lag`), the connector started only once the check passes, and `oy-ingress-watch.timer` (every 15 s: healthy → connector on; three failed checks → off, out of rotation) |
| final check | member, role, lag, the hub under the tunnel's hostname, the forwarded ports, the connector's connections, the backup timer |
| cloudflare | with `[cloudflare]`: the tunnel's routes, DNS and Access as the config says (below) |

Every step is idempotent: run the same command again after fixing a failure. `remove NAME` is the reverse: out of
rotation, `oy remove` on a member, the hub off, the source's forwarding for it gone, with `[cloudflare]` its
connector's connections cleaned up at Cloudflare, the server deleted at the provider (`--keep-server` to keep it), then
its device deleted from the tailnet (only with the server: an adopted or kept server keeps its device). Whatever fails
of these is named at the end ("left: …"); the same `remove` again finishes it. `rotate NAME on|off` runs the
Cloudflare sync too, and `off` cleans up the connector's connections there.

**Node names and numbers.** A node is named `hub-N` (N 0 to 1023) or freely (`hub-fra`: lowercase letters, digits
and `-`, a letter first, at most 32; its relay host is `<name>.<domain>`). Every node has a number, 0 to 1023, the
lowest ten bits of every inbox id it gives: N for `hub-N`, and for any other name `number = M` in its `[[node]]`
(written to its hub.toml as `node_number = M`). The config check refuses a free name without a number, `hub-N` with
another number, and two nodes with one number, and names the next free number. The hub claims its number in the mesh
(the synced `node_number`; `oy status` shows `number` and `numbers`) and serves only once the mesh confirmed it as this
member's: at its start (no leader for two minutes: exit 1, systemd starts it again) and every hour. A number another
member holds stops it (exit 78), and a number once given is never given again, also after its node is gone (a name
taken again by a new member needs a new number). `add` of a node of a free name reads the mesh's `numbers` before it
creates anything and refuses while any member claimed none: a member of a release before 0.7.6 would name that node's
messages `hub-<number>`. So: update every node first, then add the first one of a free name.

### Cloudflare and Tailscale through their APIs

`[cloudflare]` in the network config makes Cloudflare's side of the tunnel the config's (`cloudflare.py`): the
remotely managed tunnel's routes (each `routes` entry an ingress rule to `127.0.0.1:PORT`, in order; `keepalive`
seconds as the origin's keep-alive timeout; the catch-all kept as it is, else a 404; any other origin setting a rule
has at Cloudflare kept), a proxied `CNAME` to the tunnel per hostname, and per route with `access = true` an Access
app: one allow policy for `[cloudflare.access] emails` ("Only me"), sessions of `session` (default 24 h). Every run reads the
state and writes only what differs; a route that is not in the config is taken out. `--dry-run` reads the same and
prints the writes (method, URL, body) without making them. `add`, `remove` and `rotate` run it; `oy-deploy cloudflare
[--dry-run]` alone.

```toml
[cloudflare]
account = "ACCOUNT_ID"           # the account's id
zone = "example.org"             # every hostname is in it
tunnel = "example"               # the tunnel's name
token_command = ["op", "read", "op://Vault/Cloudflare oy-deploy/credential"]   # else $OY_DEPLOY_CLOUDFLARE_TOKEN
access = { emails = ["me@example.org"], session = "24h" }
routes = [
  { hostname = "hub.example.org", port = 8080, keepalive = 86400 },
  { hostname = "example.org", path = '^/\.well-known/(apple-app-site-association|assetlinks\.json)$', port = 8080 },
  { hostname = "admin.example.org", port = 8081, access = true },
]
```

The Cloudflare token: an API token with Account › Cloudflare Tunnel › Edit, Account › Access: Apps and Policies ›
Edit, Zone › Zone › Read and Zone › DNS › Edit (that zone only), from `$OY_DEPLOY_CLOUDFLARE_TOKEN` or
`token_command`. Cloudflare scopes tunnels by account, not one by one: oy-deploy itself only ever touches the tunnel
named in the config, the DNS records of its routes' hostnames and their Access apps. Tailscale, for `remove`: an OAuth
client (scope `devices:core`, read and write), its id and secret from `tailscale_oauth_command` (one command that
prints both, e.g. `["op", "item", "get", "ITEM", "--vault", "VAULT", "--fields", "username,credential",
"--reveal"]`: one password manager read) or `$OY_DEPLOY_TS_OAUTH_CLIENT_ID` and `$OY_DEPLOY_TS_OAUTH_CLIENT_SECRET`,
exchanged for a token of an hour at each use (nothing that expires is kept); `tailnet` (default `-`, the client's
own). Without it `remove` leaves the device and says so. All of them are read into memory when needed and go to their
API only; never in a repo.

Never taken over: a DNS name without the tunnel's `CNAME` that holds another record (an `A`, say; an apex's `MX` and
`TXT` beside the `CNAME` are left as they are), a `CNAME` to anything but this tunnel, an Access app that covers more
than its hostname (other domains or destinations), or a path's own app beside the one for all of it (a public path);
the run stops there and names it. An app that is there is made exactly the configured one: the whole hostname, one
allow policy, the session's length (the policy's too); its own settings (name, identity providers, cookies) stay, and
its policy, when it is the configured one, stays by reference (a reusable policy is the account's: never changed
here). Routes count as the same in another order between hostnames (each rule matches its own hostname): only the
order of one hostname's paths, and with a wildcard hostname every place, counts. A protected hostname gets its Access
app before its route and DNS (a failure there stops the rest). A leaving node's
connector is cleaned up by its id only, read from the node's journal before it stops; without it, a connector still
connected from the node's addresses is left for the operator (it may be another node's behind the same address).
`remove` deletes the server only once that is done, so a re-run can still find it.

### A host name per node (`[relay]`, Oy spec 4.1 Relay)

Cloudflare hands a request that enters at a data centre with a connector of the tunnel to that connector; one from any
other data centre goes to any connector, often across an ocean. With `[relay]` each ingress node gets a tunnel and a
host name of its own beside the shared one: `<node id>.<domain>` (hub-2.example.org, one label under the zone, so
Cloudflare's universal certificate covers it) on tunnel `<[cloudflare] tunnel>-<node id>`, one route to the node's hub,
a proxied `CNAME`. Its connector is a second cloudflared unit (`cloudflared-oy-relay`, 64 MB at most) that follows the
main one: enabled into its wants and `PartOf` it, so rotation, the way out and back around a restart, the watch and
`remove` move both, and nothing of the relay runs while the node is out. `YO_RELAY_DOMAIN` in each node's oy.env tells
the hub its own host (at its next start: `oy-deploy update`). The hub asks its host every minute through Cloudflare and
notes it in the mesh only while it answers as that node (`Oy-Node`); every answer through Cloudflare then names the
live node nearest the request's data centre (`Oy-Relay`). Apps from Yo 1.1 send their OHTTP posts and ticket transfers
there, and fall back to the shared host on any failure; everything else, and the hub's identity, stays on the shared
host. Old apps ignore the header.

```toml
[relay]
domain = "example.org"
```

`oy-deploy relay [NODE...] [--dry-run]` makes it (`--off NODE...` takes it back) for every ingress node (or those
named): at Cloudflare the tunnel, its route and the `CNAME` (never a name that points elsewhere), then on the node the
connector's token (root only) and unit, and the oy.env line; last a cache rule of oy-deploy's own over every relay host
(`oy_relay_no_cache_<tunnel>`, this network's own, beside any rule of the operator's, none of which it touches). `add`
does the same for its node; `remove` takes the connector, the token and the line off the node first, then the `CNAME`
(only one to that tunnel), the tunnel's connections and the tunnel, and the host out of the cache rule. The token needs
Zone › Cache Rules › Edit too. Safe to repeat; safe before, during and after a hub release that knows it: a hub without
`YO_RELAY_DOMAIN`, or whose host does not answer as it, names nothing. Off again for a node: `oy-deploy relay --off
NODE`; the other hubs stop naming it within a minute (its host no longer answers as it), its own hub from its next start,
and the apps go back to the shared host at their next request there.

**A learner stays a learner.** The node's `role` is signed into its join authorization (`oy authorize --role`) and
Murmur keeps it in the member record: a `learner` never gets a voter seat (not among the first members, not when a
voter is removed or leaves); a `voter` takes a free seat. `add` still checks the role once the node is online.

### promote: a member's role, a voter swap

`oy-deploy promote NAME [--replace OLD]` changes roles of members (`oy grant`): NAME becomes a `voter` (a free seat
at once; with every seat taken it waits, nobody is pushed out); with `--replace`, OLD becomes a `learner` right after
and its seat goes to NAME in the same change, so the mesh never has fewer voters. Each change is signed here with the
operator key (its key id from the member itself, its markers as they are) and applied on NAME's hub, which refuses a
change that would leave fewer voters than now and than the mesh's (`redundancy`), or one zone holding the majority where none
does now; Murmur's leader checks the signature, the mesh, the key and the name. The same role again is done already.
OLD stays a member (a learner): `remove OLD` after, once it has handed over. Then the network config: NAME without
`role = "learner"`, OLD gone or `role = "learner"`.

By hand: `oy grant NAME voter|learner|auto --operator-key - --node-pub KEYID --mesh MESH [--pin PIN] [--marker L]`
on the operator's machine (no `--via`: it admits no node), then `oy grant --apply FILE|-` on any member. A role change
must be signed in a later second than the one that set the role.

### A lost or restored node never comes back

A node's Murmur state (its data dir, `node.key` in it) is its own and is never restored, copied or reused:

- **No data dir is ever restored.** Neither oy-deploy nor oy restores a data dir from a backup or a snapshot, and
  `add` never copies one from another node (`steps.copies_no_data_dir` refuses such a plan). A restored copy has
  forgotten votes and log entries the mesh counted; Murmur refuses most of them itself, but not every one (a copy of
  the founder's single-node image, a copy younger than its last mark). The backups (below) hold no identity: they
  restore only into a NEW first node, through `oy migrate`.
- **A lost or restored node is removed and joins anew**: `oy remove NAME` on the node that leads (one that is lost:
  `--accept-loss`, see "Removing a member that does not answer"), then delete the
  node's whole data dir (`node.key` included) and `oy-deploy add` it again: a NEW key, an EMPTY data dir, a new
  authorization. A key that was ever a member never joins again: Murmur's leader refuses it ("was a member").
- **The hub refuses at start (exit 78, not restarted)** a data dir marked `restored-from-backup` (in it or beside
  it: put that file there if you ever restored one by hand), a data dir older than the runs it recorded beside
  itself (`<data dir>.last-run`, written at start and every minute), and a `node.key` without its data on a start
  that does not join (a lost disk with the key kept). The join step refuses the marker before it makes a key; a join
  with a kept key of a member is refused by the mesh (exit 78, "was a member").
- **Not caught** by those checks: a whole-machine or whole-volume snapshot (the data dir and its ledger restored
  together) and a copy younger than the ledger's last write (at most a minute). The rule covers them: never restore.

### Operating rules (Murmur's pilot rules, for the operator)

These keep the mesh inside what Murmur guarantees; each avoids a known gap (Murmur's SPEC, "Pilot operating rules").

- **A removed or lost node rejoins with a new key and an empty data dir**, never from an old data dir (a backup, a VM
  snapshot, a removed node's): see above.
- **One membership change at a time:** one `add` (join), `oy leave` or `oy remove`, and wait for its result
  before the next. After an unknown outcome ("the outcome is unknown", Murmur's TimedOut) look at `oy-deploy status` /
  `oy status --json` first, and repeat a removal only by `--id` and `--generation`, as the message says.
- **No name reuse during recovery:** a replacement node gets a new id (`--id hub-10`, not the lost node's `hub-3`)
  until the old member's removal is done.
- **Clocks on NTP** on every node (Ubuntu's systemd-timesyncd is on by default; keep it on). A large correction
  (minutes or more) is an incident: note the time, check every node's clock, and check that deletes and removals still
  behave.
- **Another Murmur wire version stops every node:** all at once, and only when no node joined in the last 5 minutes.
  Then update all of them and start them again. A binary whose Murmur speaks the same wire version goes one node at a
  time (`oy-deploy update NODE`), the leader last; no node joins meanwhile.
- **Limits:** an election takes about 6 s (synced writes and reads wait for it), up to about 100 nodes, clock skew well
  under 25 hours, and a lost or restored disk never returns.

### update

`oy-deploy update NODE --binary OY [--dry-run]`: one node per run, in place; never `--all`, never several nodes, and
never `oy leave` (final in Murmur 0.2: a node that left never comes back). The next node only once this one is healthy
and caught up.

First the hub must say the mesh is safe to update (`upgrade.safe` in its status, Murmur's upgrade blockers: a retired
member, a removal within 23 h, a join within 5 minutes, a handover under way; "cannot tell" when the leader does not
answer); else the plan stops with the reasons. A removal holds updates for 23 hours, in case the removed node still
hands its rows over; when the operator knows every such node is stopped after its handover (its hub exited as removed,
its unit and socket disabled, its Murmur port unreachable), `--removed-stopped` (on `update` and `murmur`) lets those
removals alone pass, and names them; any other reason still stops the plan. A binary other than the config's `binary_sha256` is refused before
anything runs. Then: the binary uploaded beside the old one and its SHA-256 checked on the node; in a mesh of more
than one node, a binary of another Murmur wire version refused (that update stops every node at once, above); the new
binary reads the node's configuration as its start will (`oy check-config`, below) and the update is refused, the
new binary removed and nothing restarted, if it would not start; the old binary kept as `BIN.prev`; the new one
swapped in; an ingress node out of rotation (below); restart; wait until healthy and caught up; back into rotation.

A node that does not answer (`oy status`) is never taken for healthy or caught up. The run waits, and stops with "this
node does not answer" after 5 minutes without a word while it catches up (after `--timeout`, an hour, while it starts or
is behind): no other node touched, an ingress node still out of rotation. Look at its hub, then run the same command
again: it goes on from there, and `BIN.prev` stays the binary of before.

Rollback of a node: `mv BIN.prev BIN` and restart it, the same way. To 0.10.1 or before, first `oy yo-store off` on a node
that has it on, and wait until `oy yo-store` says `off` ("Where the envelopes that wait lie", below). The same before an
update from 0.10.0 or 0.10.1.
It goes on with the database that runs, never with a backup of the newer release (Backups, below). So before an update
to another release, make a backup and keep it outside the retention: `oy-deploy backup now LEADER`, then
`oy-deploy backup fetch --offsite --to DIR` (or `backup fetch NODE`).

**After a full disk:** make room, then restart the hub. Until that restart the node may not take what the whole mesh shares
(accounts, devices, groups), also once there is room again.

**From 0.8 to a release after 0.9.2** go in two rounds: every node to 0.9.2, and only then every node to the new one. The
new one counts on what a node keeps from 0.9 on; beside one of 0.8 a message may not come. `oy-deploy update` looks at every node's
binary and refuses the direct way in a mesh of more than one node; nothing is uploaded then.

`collect_deletes_s` in hub.toml (top level, 0 through 60, 10 without it): how many seconds a node collects the
envelopes devices have acknowledged before they leave its database file, all in one commit; the first four
within that time leave at once. `0`: each at once, as before it. Restart the node after a change. Before going back to a release that does not know the key, take the line
out: it refuses to start with it. A stop takes out what still lies there. After a crash the next start does, also with
`0`; if that start is of a release before it, an envelope that was fetched in the last seconds may be handed out once
more (an app does not show it twice) and then goes, at the latest a day later.

`oy check-config [--config DIR|FILE]` (Oy 0.6.13 on) reads hub.toml strictly (an unknown key, or a top-level key that
landed in a table, refuses), its apps with their key files and certificates, the services' pins, murmur.toml and its
node key, exactly as the start does, and starts nothing; exit 1 with the reason. Run it after every change by hand,
before a restart (8 Dec: service keys put in front of `[limits]` landed in `[killswitch]`; the running hub never read
the file again, the next binary refused it 72 times). A file the environment names (a credential) is read where the
environment says: by hand, run it with the unit's environment; `oy-deploy update` does, for exactly the unit
oy-deploy writes (its one `ExecStart`, its `LoadCredential` lines, no `WorkingDirectory`, plain `Environment`; its
environment files read by systemd itself); any other unit is refused, to be checked by hand. A hub that never comes up stops
after 10 starts in 15 minutes (the unit's start limit, the restarts in a row waiting up to a minute) and shows as
"Hub down" in the admin's Problems: `journalctl -u oy`, fix, `systemctl reset-failed oy`, start.

The unit settings oy-deploy owns (that start limit and the growing restart delay) are one drop-in of its own,
`/etc/systemd/system/SERVICE.service.d/oy-deploy-restart.conf`, written by `add` and by every `update` (before its
restart, then `daemon-reload`), also over a hand-written base unit; one by that name written by hand is taken over.
The base unit itself is never rewritten by an update. Change those settings only in oy-deploy.

### reboot

Nodes never reboot by themselves: unattended-upgrades installs every origin's updates daily and leaves the reboot
to `oy-deploy reboot [NODE ...] [--force] [--dry-run]`. First every named node (default all) gets that setting
(idempotent: a node set up with fixed reboot times loses them here), and the mesh must be healthy: every node reachable,
its hub healthy, lag 0. Then one node at a time, the followers first and the leader last: only a node that asks for a
reboot (`/var/run/reboot-required`; `--force`: each), refused unless the mesh is safe to update now (as `update`),
leadership handed over if it leads, the reboot, back with another boot id, healthy and caught up, and the whole mesh
healthy again before the next. A server that runs nodes of several services (live and dev): reboot it with the one
that matters; the others ride it out as a restart (their leader elects).

### Out of rotation around a restart

A restart of a few seconds with the node's connector still connected lets Cloudflare route requests into the
restarting hub (502s). So `update`, `murmur` and `reboot` take an ingress node's connector out of rotation first
(cloudflared's grace period lets requests under way finish; a connector that does not stop stops the plan), check
that the tunnel's `[ingress] hostname` still answers through Cloudflare (the other connectors; else the connector goes
back in and nothing restarts; without a hostname this is refused, as for the only connector below), restart, and
once the hub is healthy and caught up bring it back as `rotate NAME on` does (the health check, then the connector with
a connection to Cloudflare). oy-deploy marks what it took out (`/etc/oy-deploy/rotation-off-for-restart`, beside the
operator's `rotation-off`): a node the operator took out stays out, and `rotate NAME on|off` ends the mark. A failed
run leaves the node out; `rotate NAME on` brings it back. Nothing happens for a node without a connector. A node that
is the only connector in rotation is refused (out of it nothing serves) unless `--force` (`update`, `murmur`) or
`--force-rotation` (`reboot`: its `--force` reboots regardless of need): it then restarts in rotation, 502s included.
`--dry-run` shows the steps without asking any node.

Linking a device across a rolling update from a release that kept links in each node's memory (v0.3.0 and before) to
one that keeps them in the mesh: until every node runs the new release, a link goes through only when its three
requests (opened, answered, waited for) all reach new nodes, or all reach one old node; any other link answers `404`
and the user starts it again. Tested in the latency mesh (`links_during_a_rolling_update`, `OY_BIN_OLD` = v0.3.0's
oy): 6, 6, 18 of 54 ways through with 0, 1, 2 nodes updated, all 54 once all three are.

A binary of another Murmur is taken node by node when it speaks the same Murmur wire version (`oy --version` ends in
`wire N`; the oy of release-6 to release-8, which does not say it, speaks 2); another wire version, or one that cannot
be told, is refused: such an update stops every node at once.

### Murmur's config: Oy's tables, the operator's node and mesh

Murmur reads two files, which never overlap:

- **Oy's** [`murmur.toml`](murmur.toml), part of the release and built into `oy` (oy-deploy ships a copy to check
  against): which tables are stray and which local (`[tables] default = "synced"`: every other table is synced), and
  the redundancy Oy recommends (`redundancy = 3`). Nothing of a node or a mesh. The stray tables' schemas, the blob
  quota's triggers included, are Oy's code (`crate::murmur::STRAY_SCHEMAS`), registered on every node before its
  Murmur starts. A test holds the file and the code together: every table the hub makes is where the file says, and
  every table it lists the hub makes.
- **The server's** `/etc/yo/murmur.toml`, the operator's, written by oy-deploy from its config (`yo.toml`):
  `[node]`, `[cluster]` (the mesh's name, the operator keys, the other nodes as seeds, `redundancy`), and in
  `[tables]` only a stray table's parity the operator sets. From `yo.toml`:

```toml
[murmur]
redundancy = 3                              # 3 voters; each stray table 2 copies in 2 zones (Oy's default)
[murmur.parity]
message_blob = { nodes = 3, zones = 3 }     # this one on 3 nodes in 3 zones
```

Murmur merges them (`Config::from_parts`): Oy's tables, the operator's redundancy over Oy's, a table's parity over
redundancy's, never a type. Refused, by oy-deploy before anything is written and by Murmur at start: a table Oy does
not list, parity for one that is not stray, another type, any other key in `[murmur]` (`voters` too: it is
`redundancy` now), parity under what redundancy needs. A server's file of release-8, which lists every table, reads
with Oy's tables as it is (the same types): a node updated before its file runs as before. `redundancy = 3` without
parity is the mesh of release-8 (`voters = 3`, `parity.nodes = 2`, `parity.zones = 2` on the four stray tables):
ops/deploy/tests/test_config.py and server/src/murmur.rs render both and compare them as Murmur reads them, and so
did a check of the live and the dev config (all 41 tables of release-8 the same kind, 3 voters, 2 in 2; 189 lines a
server before, 13 now).

`oy status --json` lists every table (`tables`): synced, stray or local, why (listed, the default, found), where it
lives, a stray table's parity and schema. A table that lives elsewhere than Oy's tables say is in the hub's log at
start (`oy: murmur.toml: ...`).

### murmur: a changed redundancy or parity

`oy-deploy murmur NODE [--dry-run]`: one node per run, as `update`: refused unless the mesh is safe to update now and
unless the node's oy reads today's form (one whose `--version` names the wire version); shows the change, keeps the
file before as `murmur.toml.prev`, hands leadership over if the node leads, restarts, waits healthy and caught up.
The next node only then. No Oy release: one line in `yo.toml`, then each node once.

Murmur reads its config at start, so each node takes the change at its restart. Throughout the rollout writes go on
and no row has fewer copies than it had (Murmur's test, 4 nodes, parity 2 → 3 → 2 node by node: no row from before
under 2). Lowered: the extra copies go as soon as the last node runs the new parity. Raised: a node still on the old
parity lets go of a new copy it is sent, so the rows reach the new parity in each node's next full repair sweep. It
begins at most an hour after the one before ended and takes minutes with many rows; the journal says when it is done
("full repair sweep: every stray row checked with its holders", with the rows checked and those that needed work).
`oy status`'s `pending_parity_copies` shows only rows that need work. Redundancy also
sets the voters: a raise gives the next free seats as members can take them (`promote` for roles).

Rollback of a node: `mv murmur.toml.prev murmur.toml` and restart it.

### Members show the operator's authorization (`[murmur] verify`)

Murmur checks what members say: every member shows the operator authorization for its key, mesh and name in its
certificate; Raft messages come only from the member they name; DDL from the log runs only under the leader's own rules.
`[murmur] verify` in the config (Murmur's `[cluster] verify`) says what a failed check does: `"warn"` (Murmur's default,
also when the config does not set it) logs one line naming the member (name, key id) and what failed, counts it and goes
on as before; `"enforce"` refuses. The count is `verify_warnings` in `oy status --json` (`murmur status`: "mesh verify
warnings"); the admin page's Problems shows it per node. A node that joined with oy-deploy keeps the authorization it
joined with; a node that joined before (or founded the mesh) has none until the operator gives it one.

1. Every node on a release with it (`oy-deploy update`, node by node), `verify` unset or `"warn"`. No joins meanwhile.
2. Per node that joined before: `oy grant NODE ROLE --operator-key - --node-pub KEYID --mesh MESH --valid 90d
   [--marker ...] --out NODE.grant` on the operator's machine (its key id, role and markers from `oy status --json`
   there: one operator-key signature each, so one password-manager prompt for all when signed in one process), then
   `oy-deploy grant-apply NODE NODE.grant`: applied on NODE itself (Murmur keeps it), then a restart.
3. Once every node shows its authorization: `verify_warnings` stops rising on every node (a node restarted after all the
   others shows 0).
4. `[murmur] verify = "enforce"` in the config and `oy-deploy murmur NODE`, node by node (rewrites its murmur.toml and
   restarts it). Back the same way with `"warn"`.

Not covered: a member taken over can tell one other node a member list of its own making, or that it was removed, and
so cut that node off or stop it; it cannot get a node the operator did not authorize taken by the others.

### A restart without an election (leader handoff)

A hub that leads and is stopped on purpose (SIGTERM: `systemctl stop` or `restart`, `oy-deploy update` and `murmur`)
first hands leadership to another voter, at most 3 s, still serving meanwhile: the one that has every entry, then the
one that answers fastest (the nearest). The mesh writes on without an election; the hub comes back as a follower.
`oy leader-handoff` does the same by hand (`ok: leadership handed to hub-10 in 556 ms`, or `not the leader`); oy-deploy
runs it as a step before each restart (a hub of before has no such command: then the mesh elects, as it did). A hub
that crashes or is cut off still takes an election: the timeouts (2–4 s) stay as they are, since a round trip of
250 ms to Asia makes shorter ones elect for nothing.

Measured in the latency mesh (live round trips, three voters), synced writes through the two other hubs every 50 ms
while the leader restarts: release-8, 1–2 writes failed and none was confirmed for 1.4–1.5 s (and only because the
leader was back within 1.7 s, before the others' election timeout; a slower restart adds an election); with the
handoff (556 ms) none failed, the longest wait 0.48–0.62 s; Yos, taken where they arrive, did not wait either way.

### Removing a member that runs

`oy remove NAME` of a member that runs waits while it hands over what it holds, as long as rows still go (the
remover's log says how many are left), and gives up only once none has gone for 60 s, saying how many are left and
why; repeated, it goes on from there. A row the others released on purpose (Oy's prune of expired photos and acks)
counts as handed over once the leaving hub's prune released it too (its prune runs hourly: a remove that gave up at
such rows goes on when repeated after it). A row only the leaving member keeps holds the remove, as before.

### Removing a member that runs a release before group messages

Once group sending was ever on in the mesh, `oy remove` of a member that runs v0.9.2 or before is refused at once, and
nothing is begun: rows of group messages may lie on it, deleted ones too, and that release cannot hand them over. **Put
this release on it, with the `group_send` section or without, and remove it then**: it hands everything over. The hub
reads that they were ever on from `group_first_build`, which stays, and the member's release from the level it says at
every start (`node_feature`); one that has said none within 3 hours is refused too. So this ends for a member once it has
this release, not after a time, even where a day has cleared everything (below, "Back to a release"): nobody but Murmur's
tables there could tell. Where they never were on nothing is asked.

A remove asked at a hub of the release before is not refused: it fails after 60 s ("the member hands over nothing more")
and must be finished the same way: this release on that member, then remove it again. **Once a remove has failed so,
the deleted rows stay on that member for good**, also after a day: Murmur drops none of a member that is being removed. With the section in its hub.toml and no
other hub of a release before, group sending comes on again when it starts; without it that hub takes none.

### Removing a member that does not answer

What only that member holds goes with it for good: Yos (ordinary ones too), photos and files it took and no other hub
has a copy of yet. So `oy remove` of a member that is stopped or out of reach does nothing but say so (since 0.10). Start
it again and remove it then: it hands over first. Only if it never comes back, say so: `--accept-loss` after the name, or
after `--id ID --generation G`. The word counts only for one that does not answer: one that does goes the ordinary way,
with it or without.

The leader has a member hand over, by its own connection. So only the hub that leads removes one that answers; another
says who leads, and does nothing: run it there (a leader of a release before asks nothing: v0.9.2 and before take out
one they do not reach without a word). A member that leads hands that on first (`oy leader-handoff` on it). `oy-deploy
remove` does both, and looks again if another leads meanwhile. A hub does not remove itself: on it, it is `oy leave`.

A removed node that was not asked to hand over (it dropped out at that moment) does so by itself while it runs, for up to
23 h. So before its hub is stopped or its server deleted: it ended by itself with these words, the last of
`journalctl -u oy | grep -E 'oy: (listening on|Murmur node stopped)'`:

    oy: Murmur node stopped: removed from the mesh; a removed key never joins again: join with an empty data dir, a new node key and a new authorization

Followed by `; N rows in this data dir were not handed over`, or without that line (it crashed, it is starting, it was
stopped, it was refused as it started: the same words after `oy: database:`), it may hold what no other hub has: start
it. It then says `oy: removed from the mesh, handing over before it ends`, every minute with how many rows are left,
answers nobody (`oy status` neither), hands over and ends. While no other hub answers it, it goes on without an end:
`systemctl stop` ends it, and nothing is lost by that. A release before 0.10 ends at once instead, with whatever had not
gone by then: put this release on it first. Refused again at once, it had most likely nothing left, but does not say so
for sure: then it is your word. No `handover_pending` in its status is no sign: it says none before it begins, nor once
the others take nothing more. `oy-deploy remove` waits for those words 3 minutes, and else leaves hub and server,
also when its connection breaks off meanwhile; it says at which step it stopped, and the same command goes on from there;
repeated while the hub does not answer, it asks for your word as below.

A member that goes out of reach while it hands over ends the remove with "the outcome is unknown"; the repeat asks for the
word again if it is still a member and does not answer, and goes on where it was if it does.

`oy-deploy remove` asks for it on its own, beside its first question: `--yes` does not answer it, and without a terminal it
stops with the sentence and has done nothing.

### From v0.7.9: the hub key and `YO_DIRECT_GONE` go

Releases after v0.7.9 answer OyIP only inside OHTTP and have no hub key. Every node needs an OHTTP key
(`/.well-known/yo-ohttp` lists it); then `oy-deploy update` node by node, as any update. A node's `hub.key`,
`YO_HUB_KEY_FILE` and `YO_DIRECT_GONE` are ignored: leave them until every node runs the new release and none goes back.

Going back to v0.7.9 (`oy.prev`, above) needs either the unit's hub key lines with the file, or neither of them and
`YO_DIRECT_GONE=1` in `oy.env`. A node added or restored by a newer oy-deploy has no hub key: there it needs the second.

Then the hub key goes, node by node. The unit's line first: systemd starts no unit whose credential is missing.

```sh
sed -i -e '/^LoadCredential=hub\.key:/d' -e 's#YO_HUB_KEY_FILE=[^ ]* \{0,1\}##' /etc/systemd/system/oy.service
systemctl cat oy | grep -i hub.key      # nothing, drop-ins included
systemctl daemon-reload && systemctl restart oy
rm /etc/yo/hub.key
```

Last, `YO_DIRECT_GONE` out of `oy.env`, and the hub keys, current and spare, out of the password manager. Backups made
before still hold `hub.key`; a restore leaves it out. An app that pins the hub key loses nothing: inside OHTTP it
never asked for a signature.

### Limits (`[limits]`)

Three limits and two sizes, in `[limits]` for the server and every app, in `[apps.NAME.limits]` for one (spec 4.1):

| Key | Default | |
|---|---|---|
| `accounts_per_ip_per_day` | 10 | sign-ups: new accounts by address, at all nodes together |
| `requests_per_ip_minute` | 3000 | requests by address, at each node; one count for all apps, by the largest any names |
| `requests_per_device_minute` | 1200 | signed requests of one device, at each node |
| `new_contacts_per_day` | 20 | messages to strangers: new people a sender writes to; half as many messages to one (at least 1, at most 10), fifty times as many to one from everyone (at most 1000) |
| `storage_per_user` | 1 GiB | bytes of photos and videos a person has waiting; independent of daily uploads |
| `max_pending_per_device` | 15000 | envelopes one device holds |

For example, `new_contacts_per_day = 100` allows 100 new people, 10 messages to one and 1000 to one from everyone.
Those buckets refill evenly over a day. `storage_per_user = 104857600` allows 100 MiB waiting. Each user may
upload up to 2 GiB and 2000 files per UTC day regardless of waiting capacity. Earlier `blobs_per_user_day` and
`blob_bytes_per_user_day` values still apply if stricter; larger values are capped at 2000 and 2147483648.
Lowering storage keeps existing files available. New uploads get `429` until they fit all three
limits. A download alone frees no space: the last acknowledgement or expiry does. Neither refunds daily uploads.

The names up to 0.10 load too: `anonymous_per_ip_minute`, `signed_per_device_minute`, `request_recipients_per_sender`,
`blob_bytes_stored_per_user`. A lower `expensive_per_ip_hour` still applies. Registrations, new links and failed
recoveries share 1200/h per address and app, and cost 30 requests each. Signed attestation challenges and vault
reports each keep their own 20/h per device. The other old settings (`requests_per_pair`, `push_window_*` and so on)
are passed over, with one line in the log naming them; take them out when convenient.

**Back to 0.10:** it refuses to start with a key it does not know. As long as a node may go back, keep
`requests_per_ip_minute` and `requests_per_device_minute` out of its file. Keep `group_size` in the app section only. What oy-deploy writes both know. While a mesh runs both releases, `oy status` says its
apps are not the same everywhere.

Whether an address meets its limit: `http-429-ip` in `stat`, by the hour, requests refused by address. A sum, no address,
and more than the messages held: a phone asks again after some seconds. The refusals
after that (by device, to a stranger, sign-ups) are in `http-429`.

### Groups past 20 (`group_size`)

`group_size` in `[apps.NAME.limits]` (2 to 100, default 20; another number refuses the start, and `oy check-config` says so
before it) is the most members of a group. It holds up to 50 once **every** member of the mesh runs a release that takes
larger groups (after v0.8.0), and past 50 once every member runs 0.10 or later (`node_feature` level 6): until then, and
while such a member has not been seen for 3 hours, every node names and takes 20 (with a v0.8.0 member) or 50 (with a
v0.9.x member), whatever its configuration says. So the order does not matter; the simple one:

1. `oy-deploy update` node by node, as any update.
2. `group_size` into each node's `oy.toml`, then a reload (SIGHUP) or restart, node by node. A node without it yet keeps
   to its own number; it takes every change of a larger group but growth.
3. `/.well-known/yo-hub` names the new number at each node; the apps follow it by themselves.

Lowering it again, or the 3 hours, break nothing: groups larger already keep working and only grow no more.

Clients from before `group_size` (Yo before 1.1) read and write in a group past 20, but from 22 members on cannot
leave it by themselves (Oy spec 4.4, Kept); the hub cannot see that one is in a group. So raise it once few are left,
or with a `min_build` that turns them away: then none is in this state.

**Back to v0.8.0** with a group past 20 there: its members go on receiving and sending at every node, but the v0.8.0 node
answers `400` to any change of such a group (rename, remove, leave, a join's own key; those that land on a new node work)
and to a photo or video for more than 320 devices. The apps say so and do not try again by themselves (a join's key
they do, with each sync). With every node back, such a group can be read and written to and nothing else until a newer
release runs again.
`group_size` can stay in `oy.toml`: v0.8.0 reads it as 20. Nothing in the database has to change either way.

### Messages to several accounts (`group_send`)

`[apps.NAME.group_send]` switches on that a sender hands the hub one message for a whole group (Oy spec 3.4), and says
which builds read it, one line a platform:

```toml
[apps.yo.group_send]
ios = 202612240000
android = 202612240000
```

Without the section (the default) none is taken, and every sender delivers to each account, as before. A platform not
listed does not read them: an account with such a device, or with one of an older build, comes back to the sender, who
gives it a delivery of its own. It holds once **every** member runs a release that has it (`node_feature` level 6; a
member not seen for 3 hours counts as one that does not); until then every node answers `404` and
`/.well-known/yo-hub` does not name it, whatever the configuration says.

A mesh that never had the section does not look for such messages at all. With the first section every node hears of it
within a minute, looks from then on and says so (`group_look`, a row a member); the first is taken once all did. So a member
that is down at the first switching on holds it up until it is back or removed. `oy status --json` names in
`group_send.says` whom it waits for (`waits_for`: `away`, on an `older release`, or `not heard yet`: just
started, or `oy group-send-back` ran there), then that group sending
is on; a mesh that never had the section has no `group_send` there.

1. `oy-deploy update` node by node, as any update.
2. The section into each node's hub.toml, then a reload (SIGHUP) or restart, node by node. **Only once every node runs
   this release:** an earlier build with group messages (level 5) takes them as soon as every node has their tables, and its
   `oy group-send-back` can lose some when it runs on two nodes at once. A node of this release waits for all of them
   (`waits_for`: `older release`), also when one is put back to such a build later.

**Off again:** the section out, and a reload. What waits is still handed out, to builds at least as new as the
configuration asked for when it was taken.

**Back to a release that does not have it** (v0.9.2 and before), which would hand out nothing of what waits in
`group_message`:

0. If there is time (a day), so that nothing is left behind: the section out of every hub.toml and a reload, node by
   node; `oy group-send-back` on one; and the binary only once it says `clear` at **every** node. Else its last line says
   what still lies there and for how long at least: deleted rows, which Murmur drops a day after the delete, and none
   while a node is away (a node that comes back could otherwise bring back what was acknowledged), and rows kept for an
   app that cannot read them. Nothing waits for it at a terminal: ask again with the same command, or
   `oy status --json` (`group_send.remains`: `waiting`, `deleted`, `hours`). Going back sooner loses no message; but a
   node with such rows on it cannot be removed while it runs the release before. There too the deleted ones go after a
   day, unless a remove was tried before, and the kept ones never: then this release on that node, with the section or
   without, and remove it ("Removing a member that runs a release before group messages").
1. `oy group-send-back` on the node that goes back first. The mesh takes no more of them until that node starts again, and
   all that wait, at every node, become ordinary envelopes of the same id and time, but for those *kept for devices on an
   app that cannot read them*: such an app would drop and acknowledge one. No ordinary envelope is ever deleted for it, and
   a group message only once two nodes have its envelope (in a mesh of one, that one). It takes a minute at least: so long a
   node may need to tell of an app that was put back.

   **`ok:`** comes only when nothing waits anywhere and nobody may still take one. It says how many became ordinary ones and
   how many are kept. While some are kept: **remove no hub and restore no backup under the older release**, and stay there no
   longer than envelopes are kept. They lie in their two tables, at two nodes each, which a release before leaves alone and
   does not mend, and are handed out once every hub has this release again and the device's app reads them. The hub goes by
   what the device's last fetch named (`device_build`: a build its app is not below; written once the app reads them, then
   only when it is put back, or new again). A device that has not fetched since they are taken is not known, and what waits
   for it is kept as well: late, not lost.

   **An error** says what is in the way, by node. Put that right and run it again: whatever it ended in, nothing is lost.
   - `may have waiting messages in append.db`: `oy yo-store off` on each hub it names, and wait until `oy yo-store` says it is
     done. Nothing was begun, or, said at the end, all else is done.
   - `is away`: start it, or remove it ("Removing a member that does not answer").
   - `is leaving or has left`: it stays on the list until it is removed. Start its hub again, then `oy remove` on the node
     that leads, which has it hand over what it still has. Only if it cannot be started any more, and its `oy leave` had
     ended with ok: `oy remove NAME --accept-loss`.
   - `runs an earlier build with group messages`: start its hub again, so that it surely has heard that none are taken.
   - `runs a release before group messages and has N of them`: it went back too soon. This release on it again.
   - `stay` or `gone when asked for again`: rows whose body or second copy is not to be had, or that are nowhere to be found.
     A row that cannot be found counts as open: it may be on its way from one node to another.

   One node at a time. Nodes of this release refuse a second command while the first runs, and for five minutes after a node
   stopped in the middle of it (on that node it may be run again at once). Two at once lose nothing all the same. Beside a
   node of an earlier build with group messages (level 5) nothing but this rule keeps its own command from losing some: run
   it on nodes of this release only. Breaking the command off (Ctrl-C, a lost connection) does not end it, the node works on:
   it no longer runs once `oy status --json` on that node answers, or that node's hub was stopped. That does not mean it is
   done: run it again until it ends with `ok:`. Now and then a device is handed one of them a second time; its app shows it
   once.
2. `oy status --json` names in `group_send` whether they are taken (`on`) or `configured`, the `rows` that wait at each node, those
   `kept` there, and the `bodies` here. `oy-deploy update` refuses a binary that does not know the table while any node
   has `rows`, does not say, or this one has the section. It does not wait for the `kept` ones.
3. The section out of hub.toml (a release before refuses to start with it), then the binary, node by node. The
   envelopes stay as they were sealed, and a release before hands them to any build.

**What is left, and is lost:** what a hub of the *release before* hands to an app that cannot read it. That is a device
whose app went back after its messages were made ordinary envelopes, or before it on the same day, if only a hub of the
release before saw that. So put no app back while the hubs run a release before, or wait until its devices have fetched.

**Forward again:** a hub of this release hands such an envelope only to a build that reads it, with the section in hub.toml
or without: the mesh remembers the builds each node was last configured with (`group_first_build`; the highest counts, and
where none is known nobody is handed one). The section decides only whether new messages are taken.

Counted, sums only (`stat`): `group-send`, `group-send-accounts`, `group-back-devices`, `-old`, `-full`, `-unknown`,
`-later` (accounts given back, by why), `expired` and `group-expired` (envelopes nobody fetched in time); by the hour
`group-messages`, `group-bodies`, `group-held-back` (rows that wait because the device's build does not read them) and
`message-oldest-s`, `group-message-oldest-s`, `group-body-oldest-s`. Who was in a request is in no table and no log.
`group-alone`: messages to be shown that went to one account alone on a group's token, the way of before. An indication,
no share of all.

### Where the envelopes that wait lie (`oy yo-store`)

A hub keeps them in `stray.db`, or in `append.db`, a file that is only appended to: the same envelopes with a fraction of the
disk writes, and each on the disk before its sender hears "accepted". Photos, reports and messages to several accounts stay in
`stray.db`. It is each hub's own choice and changes nothing between the hubs. The default is `stray.db`.

- `oy yo-store`: what this hub does now. `oy status --json` has it as `yo_store`.
- `oy yo-store on`, then a restart (`systemctl restart yo`): from that start on new envelopes go to `append.db`; those in
  `stray.db` stay until they are fetched. Refused until every hub of the mesh runs a release that has it. One hub at a time.
- `oy yo-store off`: at once, without a restart. New envelopes go to `stray.db`, the others are carried back meanwhile; done
  once `oy yo-store` says `off`.

**From 0.10.0 or 0.10.1,** which have them in `yo.db`: `oy yo-store off` there and wait until `oy yo-store` says `off`, then the update, then
`oy yo-store on` again if you want it. `oy-deploy update` refuses it before that. A hub that finds a `yo.db` with envelopes does
not start (exit 78, `yo.db holds rows`) and leaves its databases as they are: put the binary of before back (`BIN.prev`) and
turn it off there. **Between one of these and a later release, both ways, use the `oy-deploy` of the later one:** it
knows both files and compares them.

**Back to a release that does not have it** (0.10.1 and before): `oy yo-store off` on that node and
wait until `oy yo-store` says `off`, then the binary. `oy-deploy update` refuses it before that. While `append.db` holds envelopes
the data dir has the file `restored-from-backup` with a text that says why: every release before refuses to start there
(exit 78). **Its advice to remove the member and delete the data dir is for a restored backup, not for this: it would throw the
waiting envelopes away.** Never delete that file by hand either: the hub would start and hand out none of them. Start this
release again and turn it off.

`oy backup snapshot` puts them into the archive's `stray.db`, so any release reads the archive. A snapshot that the binary of a
release before takes on such a node lacks them. `oy group-send-back` waits until every hub is off.

### Release-9 from release-8

Node by node: `oy-deploy update NODE --binary OY` (Murmur 0.6.0, wire 2 as release-8's de294fe: `update` takes it node
by node). The node keeps its `murmur.toml` of release-8 (every table listed, the stray schemas in it, `voters = 3`):
the new oy reads it with Oy's tables, the same mesh, and registers the same schemas from its code. The first node of
release-9 that leads hands over at its next restart; release-8's still elect. Then, once every node runs release-9,
`oy-deploy murmur NODE` node by node writes today's form (node and mesh only): the same mesh to Murmur, no copy
moves. Tested in the latency mesh from release-8's oy and file, node by node to this build with today's file under
load: 3 753 and 3 759 Yos, 0 lost, 0 twice, the longest pause 103 and 270 ms, no error line.

Rollback of a node, in this order: its file first (`murmur.toml.prev`: release-8's oy reads no file without its
tables), then its binary (`oy.prev`), then restart. A node whose file is still release-8's rolls back by its binary
alone.

### apps

`oy-deploy apps push [NODE ...] [--dry-run]`: the apps of the config onto every node, one after the other: each
app's key files (`server.cert`, `zk.params` and the files its section names) from its local `keys` directory to
`/etc/yo/NAME/` over SSH stdin, `hub.toml` with an `[apps.NAME]` per app (its `section` file, kept in the app's
repo without secrets), each staged as `FILE.new`, then into place and `oy reload` in one step. A section that does
not check is refused on the node, which keeps the apps it had, and its files go back to what they were (the next
start reads what the node serves, never the refused files); a node that does not know an app yet answers its requests "later" meanwhile. Each app's certificate is made
where the trust root is (`oy trust-root server ROOT KEY_ID NAME/server.cert`, a key id per app), its zk params
with `oy zk new NAME/zk.params`; or both from the service seed (below, `--app NAME`).

### Services

An optional `[services]` section puts a checkout of the services repository on every node and runs its services, all
the same way (protocol/SPEC.md §4.5). Its paths in hub.toml (`service_checkout`, `service_state`, `service_sandbox`,
`service_runtime`, `service_pins`) are oy-deploy's: a new node's hub.toml has them, and `services push` writes them into
the existing one the unit starts with, at the top of the file and checked as TOML, refusing when one sits in a table
or has another value; never by hand:

```toml
[services]
checkout = "../yo-services"          # relative to this file; its HEAD goes to every node
commit = "…"                         # optional: this commit (40 hex) instead of HEAD; the checkout must have it
app = "yo"
services = { ping = "yo/ping", yogpt = "yo/yogpt", ifttt = "partner/ifttt" }   # each service: its folder
[services.process.script]            # how every service starts ({dir}, {name}, {checkout}, {state}, {runtime})
program = "{oy}"                     # the node's own oy: no program of another release beside it
argv = ["service-script", "{checkout}/{dir}/{name}.py"]
listen = true
[services.process.main]
program = "{oy}"
argv = ["service-host", "{checkout}/{dir}"]
env = { YO_BIN = "/opt/yo/yo", SCRIPT_SOCKET = "{runtime}/script.sock", YO_STATE = "{state}/account", SERVICES_DB = "{state}/book.sqlite" }
```

With `commit` the nodes get exactly that commit (`git archive`), whatever the working tree is at; each service's
folder is checked in it. A folder named `_…` (the repository's `_template`) is never a service: oy-deploy refuses to
pin it and Oy never starts it.

A thousand services on one node: one account process for all of them and services asleep while idle (spec 4.5).
Add the node's `yo serve` and point every service's main at it; an idle service then sleeps after 60 s
(`SERVICES_IDLE_S`) and costs nothing until mail, a web call or a timer wakes it:

```toml
[services.shared.yo]                 # one process per node, beside the services
program = "/opt/yo/yo-svc"
argv = ["serve", "{state}/yo.sock", "--root", "{state}/.."]
[services.process.main]
program = "{oy}"
argv = ["service-host", "{checkout}/{dir}"]
env = { YO_BIN = "/opt/yo/yo-svc", YO_SERVE = "{state}/../_shared/yo.sock", SCRIPT_SOCKET = "{runtime}/script.sock", YO_STATE = "{state}/account", SERVICES_DB = "{state}/book.sqlite" }
```

For this setup, set `runtime = "yo-shared"` in `[services]` and omit all `process` and `shared` tables.
It supplies the script process above, the shared `yo` process and the main process with its five environment values.

With either form, set `pins_from = "pins.toml"` and `pins_sha256 = "…"` together in `[services]`.
Paths resolve like `checkout` (relative to the inventory, absolute or starting with `~/`). Use the 64 hex digits
from `sha256sum pins.toml` for the exact file bytes, including line endings. A mismatch stops deployment.
Give it exactly three top-level strings: `YO_TRUST_ROOTS`, `YO_ZK_PARAMS`, `YO_OHTTP_KEYS` (unpadded base64url;
separate multiple roots or keys with commas). They go into the main process environment. Inline duplicates are errors.

`oy service list` shows a sleeping one as `"asleep": true`. The order: Oy first on every node (an Oy of before knows
no `[shared]` and no `/sleep`), then a CLI with `yo serve` at `YO_BIN`, then the pins.

A service whose definition says `awake = true` (from Oy 0.10.1) never sleeps, about 9 MB a node; an older Oy refuses the whole definition, so first Oy on every node, then the services' commit with the key, and back in the opposite order.

The services repository holds only each service's definition and script (`DIR/NAME.toml`, `DIR/NAME.py`, assets): Oy
runs them all (`oy service-host`, `oy service-script`, spec 4.5). A service that declares `external = true` gets an
address from outside, at every node: `/v1/svc/NAME/hook/…`, and with `service_api_host = "api.example.org"` in
`hub.toml` also `https://api.example.org/NAME/…`. The proxy needs one rule for that host, to every node, path kept
(oy-deploy `[cloudflare] routes`: `{ hostname = "api.example.org", port = 8080 }`, the hub's port); a new service needs nothing there. Every other service, and every other path on that host: `404`.
The host's own pages, at every node alike: `/services`, the services of the checkout as a list for the web (each one's
name, group, about, bridge and logo path; any page may read it, cached an hour), `/services/FOLDER.png` their logos,
and `/` a redirect to `service_api_home` (`[services] api_home`, an `https://` address; without it `404`). The apps get
the same list and logos from the hub itself, inside OHTTP (`/v1/services`; a logo over 60 KiB not). A web call
goes to this node's instance first; where none runs here (its program gone, the runner down, a node starting) the hub
hands it to the mesh (the synced `service_hook`, the request with its body of at most 64 KB): a node whose instance runs
takes it through its claim (one node only), answers it, and the node the call came to sends that answer, then the row
goes (seconds). None takes it within 3 s: `503`, try again. A `503` is only for a call that did not run and will not; one
an instance took without an answer (it stopped, 20 s went by) is a `504`: it may have run. The services' old entrance (a daemon of its own on one
node, its port passed on by the others) is no longer needed.

`[services.executor]` (a program of the services repository's releases, pinned by version and SHA-256) is what ran
the services before Oy did; it stays for a rolling update: a node with it and a node with `{oy}` share accounts,
claims and state. The order: every node on an Oy with `{oy}` and its runner restarted (`systemctl restart
oy-svc-runner`: the runner resolves `{oy}` itself, and a runner of before knows no `{oy}`); then node by node the pins to
`{oy}`, the checkout as it was; only then a checkout whose definitions say `external` (the executor of before refuses
the field). After an Oy update the services keep the oy they started with until the runner starts again. Without it a program is the node's own. With it oy-deploy downloads
the release (`{version}` put in), refuses it unless its SHA-256 is the pinned one, uploads it, checks it again on the
node, and installs it as `PATH.d/VERSION-SHA` (root's) with `PATH` a link switched to it in one rename (the one
before is kept). The pins file names that file itself, not the link: another release is another start, and Oy
restarts each service with it.

`oy-deploy services push [NODE ...] [--dry-run]`: `[services]` onto every node again, one after the other (the
executor release, the checkout's `HEAD`, the pins file, the runner's unit), for a new release or commit; a new node
gets them with `add`. It writes neither `hub.toml` (its service keys) nor Oy's unit (`SupplementaryGroups=oy-svc`):
those come with `add`, `found` or `restore` with `[services]`.

The checkout's `HEAD` goes as `git archive`, nothing of the working tree, as a release `/opt/oy-services.d/COMMIT` with
its `COMMIT` file, then `/opt/oy-services` switched to it in one rename (the release before is kept). The pins file
`/etc/oy-services/services.toml` (root's, `0644`: the services, their folders, the start, that commit) goes beside it,
and `hub.toml` gets `service_checkout`, `service_state`, `service_pins`, `service_runtime` (`/run/oy/services`) and
`service_sandbox = "system"`. Oy reads the pins again while it runs. Then `oy service add NAME APP` on any node starts
the service on every node that pins it (the first instance's account is registered once by hand, the others link
themselves); secrets with `oy service secret set SERVICE NAME`, the value on stdin, never as an argument.

All services of a node run in one sandboxed unit, the runner (`oy-svc-runner.service`, user `oy-svc`; `systemctl
status`, `journalctl -u`, each line named `NAME/PROC`), each process in a cgroup of its own with the same limits as
every other (256M, no swap, 128 tasks). oy-deploy writes the runner's unit as root (`oy service-units`), makes the user
`oy-svc` (Oy's unit gets `SupplementaryGroups=oy-svc`), and lets Oy's user start, stop and restart exactly that unit (a
polkit rule naming it, `/etc/polkit-1/rules.d/50-oy-services.rules`; no unit of its own, no property). Oy refuses a unit
that is not what it would write, and then starts no service: `oy-deploy update` therefore writes the unit anew with the
new binary, right before the hub's restart (a config without `[services]` cannot: it leaves the unit alone). A step back by hand
(`oy.prev` over `oy`, restart) needs `oy-deploy services push NODE` after it: the binary's own unit again. A runner that stopped or started anew (crash, OOM, `systemctl restart`, a new unit from
`services push`): Oy starts every service of that node again within its backoff (`oy: service NAME: ended (its unit …
started anew)`), no Oy restart needed.

### The service seed (issue #20)

The service's keys come from one 32-byte seed and a spare seed (protocol/SPEC.md §4.1, hub keys), both kept only in
the operator's password manager; `oy service-keys` runs on the operator's machine, never on a hub.

```sh
oy service-keys new seed                 # 32 random bytes (0600); prints the pins: OHTTP config, trust root, zk params
oy service-keys new spare --spare        # the spare seed: its OHTTP key id is 4; its pins go into the apps too
# into the password manager, then delete both files
oy service-keys hub seed out --keep /path/to/todays/keys   # a hub's set, into a new directory
```

`hub` writes `ohttp-pq.key` (the ML-KEM-1024 OHTTP key, id 3) and, unless `--keep DIR` holds today's file of that
name, `server.cert` and `zk.params` derived from the seed. **Today's live keys stay:** with `--keep`, `server.cert`,
`zk.params` and `ohttp.key` are copied as they are (checked first), so apps keep working on the trust root,
zk params and X25519 OHTTP key they pin; nothing rotates until the operator chooses (a new version, `--ohttp-version 2`,
`--root-version 2`, `--zk-version 2`, derives the next key of that kind alone). The seed and the trust root's private
key are never written.

**oy-node-stats' read key.** Every oy-node-stats endpoint (`/node.json`, `/stray.json`, `/live`) asks a bearer
token, `oy/stats-read/v1` from the seed (`oy service-keys stats-read SEED OUT` writes the same). It is no secret of its
own: never in the password manager, derived again from the seed whenever it is needed. `oy-deploy admin --stats-key`
derives it on the operator's machine from `service_seed_command` (one password manager read per environment; live and
dev have their own seed), writes it to every member as `ETC/stats-read.key` (root 0600, one key) and beside it
`ETC/stats-read-next.key` (empty but during a change, below), and systemd hands both to oy-node-stats and the admin
page as credentials. Without the flag the plan only checks the key is there (and makes the empty file where it is
missing). Rotate: a new `[admin] stats_key_version`, then `--stats-key` again.

Change from the key of before (Oy v0.6.0 to v0.6.2 derived it under the label `stats read`) without a gap in the
Mesh card, in two runs:
1. `[admin] stats_key_before = true`, `oy-deploy admin NODE --stats-key` with this release: the key file keeps the key
   of before (one line, as before) and `stats-read-next.key` gets the new one. Every program of this release accepts
   both and the page sends the first, then the second to a member that answers 401; a program of before restarted in
   between still finds the key it knows. So nothing depends on the order in which programs are updated.
2. Once every member and the page run this release: `stats_key_before = false` (or remove it), `--stats-key` again.
   The new key goes into the key file, the second file goes empty; every reader holds both until it restarts with
   the new one alone, so this run has no gap either. The key of before is accepted nowhere after it.

ML-KEM-1024 OHTTP cutover: copy `ohttp-pq.key` to `/etc/yo/` on every node and add `"ohttp-pq.key"` to
`credentials` in the oy-deploy config (it becomes `YO_OHTTP_PQ_KEY_FILE`; opt-in, as a credential systemd cannot find
stops the unit); `oy-deploy update`. Check `/.well-known/yo-ohttp` lists it first. Only then pin the printed OHTTP
configs (seed and spare) in the apps (`oy_client::ohttp::PINNED_PQ`). Once `YO_MIN_APP` leaves no app that pins only
X25519, remove `ohttp.key` from every node and erase it everywhere, backups included.

### admin

`oy-deploy --config SERVICE.toml admin NODE|--all [--with OTHER.toml ...] [--secrets-from NODE] [--levels-from NODE]
[--dry-run]`: the admin page
([`ops/admin`](ops/admin)) on that node, one instance for several **environments**: this config's service (the page's
default) and each `--with` service that has a node on the same server (the same id or ssh). The page has a switcher
in its top bar (remembered per browser; key 0 the next one): every card shows the selected environment. Each
service's `[admin]` section says how (all optional; [`ops/deploy/oy-deploy.example.toml`](ops/deploy/oy-deploy.example.toml)):
`label`, `node_stats_port` (oy-node-stats on its members), `bot_apps` (app platforms that are bots, counted apart),
`baseline` (platforms whose store builds set the current build), `services` (an app's bot services: their database,
units, files), `release_names`, `formerly` (its name in the admin before, so its history and done marks carry over),
and for the first service also the server's `tunnel_unit` and `reboot_timer`. Needs the operator's `/etc/yo/admin.env`
on the node (login, session key, Cloudflare Access; refused without, never written by oy-deploy). It installs:

| What | Where |
|---|---|
| the page's files (`admin.py`, `users.py`, `envs.py`, `oy_status.py`, HTML, JS, CSS) | `/opt/yo/admin` (the previous kept as `/opt/yo/admin.old`) |
| its units as they are in the repo | `yo-admin.service`, `yo-admin-users.{service,timer,path}` |
| `/etc/oy-admin/admin.toml` (no secrets; directory `0750 root:yo-admin`, file `0640`: the page's user reads it, nothing in a service's ETC) | the page's configuration ([`ops/admin/admin.example.toml`](ops/admin/admin.example.toml)): per environment its hub's address, its admin socket (and the token variable during the change), data dir, env file, unit, status dir, members (and their node stats), bot apps and extras |
| drop-in `SERVICE.service.d/admin-socket.conf`, each environment's hub on this node | the hub in group `yo-admin`, which it hands its admin socket to (`YO_ADMIN_SOCKET_GID`, its number as the system resolves it): the page's way in, taken at the hub's next start |
| `ETC/admin-tokens.env` (root, 0600) | during the change to the admin socket only: each hub's `YO_ADMIN_TOKEN` while it has one, copied **on the node** from that service's `oy.env` as `OY_ADMIN_TOKEN_<NAME>` (below) |
| drop-ins `oy.conf` | both read `ADMIN_CONFIG`; the page the token file; the collector runs as the first service's hub user (with read access to everything) and may write in each service's `DATA/murmur` (SQLite's `-shm` of a reader stays the hub's) |
| `oy-admin-status-NAME.service`, per environment | `oy status --json` every 3 s as that hub's user into `/run/oy-admin-status/NAME/status.json` (the Mesh card: the members by zone, up when reachable from this node) and `version` (the footer) |
| `oy-node-stats-NAME.service`, on **every** member of a service with `node_stats_port` | [`oy_node_stats.py`](ops/admin/oy_node_stats.py) once a minute as the hub's user into `/run/oy-node-stats/NAME/node.json`: the node's own last 24 h from its `local.db` (the apps' round-trip reports per continent, requests, 5xx, app error reports), its role and lag, the states of its `oy` and (on an ingress node) its tunnel connector (the Status card's mesh services), and two probes from the node itself: the service's public health URL (`[ingress]` hostname) through Cloudflare, warm on a kept connection, and a TCP connect to each member's mesh port (one round trip; one request and a few connects a minute). Restarts nothing else |
| `oy-node-stats-NAME.socket`, on every other member | `GET /node.json` and `GET /stray.json` on the node's mesh address, port `node_stats_port`, admitting the admin's server only; the page fetches `node.json` at most every 30 s for the Mesh card's per-node section |

Each hub counts what it takes in its own local tables (a Yo where it was taken, its ack where the device fetched it,
media, requests, push results, the apps' crash and error reports) and, from release-7 on, adds them to the mesh's
synced tables once a minute in one batch (`server/src/db/mesh_stat.rs`): its counters per hour (`stat_mesh`, the
hour's total written again while the hour runs, then left; by the UTC day after 30 days, `stat_mesh_day`), the live
strip's minutes (`stat_mesh_minute`, two hours), and its reports into the mesh's problem groups (`mesh_diag` with
builds, installs and uuids: a report sent again, to the same node or another, counts once; done marks are the
mesh's). The levels (active users, the queue, builds) stay each hub's own. The page reads all of it from the admin
node's synced database, summed over the nodes, and says under the header which members have no current counts there
(a node of an older release writes none). The first release-7 start of a node adds its problem groups from before
once (`mesh_diag_backfill`); its counters of the last 30 days by the hour and the days before by the day.

The server errors (5xx) are counted by why as well, one counter a reason (`http-5xx:mesh`, `http-5xx:database-busy`,
`http-5xx:inbox-full` …; the fixed list with what each means is `REASONS` in `server/src/error.rs`), never by who or
what for. The page lists them in the hover of the Problems row. A reason's first in a minute is also a line in the
hub's log, with the method and the route's first two parts: `oy: 503 POST /v1/inbox/* writer`.

The devices likewise: each hub keeps its per-request activity local (`local.device_activity`: last seen to the hour,
the build the app named, OHTTP), and once a minute writes a device's row in the synced `device_seen` (its last build
and version, the UTC day it was last seen, the last day it came inside OHTTP; days, never times) only when its day is
newer than the row's, or its build newer the same day: at most one synced write per device per day, plus its updates,
however many nodes see it. A node's first flushes add the devices it holds. The hourly levels (active users, phones,
devices per build) and the page's device figures (builds, Multi-device, OHTTP) count from it on every node: the
mesh's devices, not only those this node served. A mesh of a release from before has no `device_seen`: each node's
own, as before.

Each user's signed requests (the users table's "24 h") the same way: each hub counts them per user and hour locally
(`stat_request`) and writes an hour into `stat_mesh` (metric `request`, key the user's id) once it is over: one synced
write per user and hour, kept 48 hours, a gone account's removed. The page adds the mesh's finished hours and the
admin node's running one.

The vault (spec 2.6) on the page: a Vault row under Secured (accounts with a vault, on the old backup only, neither;
of the vaults those with one way back or none) and a Doors column in the users table (the vault's mailboxes, by kind
in the hover), from the synced `account_vault` and `account_mailbox`: existence, serial, time, kinds and counts, never
anything sealed. Hidden while the hub's `YO_VAULT` is off and nobody has a vault.

The levels' history is the admin node's own (each hub samples them every hour into its `local.stat`). When the admin
moves to another node, `--levels-from OLD` keeps the old node's levels (counts only, read there and copied to
`/var/lib/yo-admin/levels-NAME.db` before the page restarts; run again, it replaces them): per hour the page takes the
fuller of the two (more devices in its builds). Run it while the old node's data dir is still there.

The stray rows (waiting envelopes, photos, reports) live on two nodes or more each, so no node's copies are the
mesh's. Each member's oy-node-stats counts the rows it wrote itself (the writer keeps a copy), those it is for whose
writer has left, and sends the rest (neither node a member any more) as short hashes of their ids, the reports as
they are, and its own rows at each hour's end (30 days); `stray.json`. The admin adds them up once a minute, each row
once (`/var/lib/yo-admin/mesh-stray-NAME.json`), and the page's queue, its ages and history, the devices over the push
backlog, the photos and the reports come from there (a file older than 5 minutes: the admin node's own copies, as
before). An environment without `node_stats_port` has none of this. The header's CPU, memory and disk dials show the
busiest member's, the network all members' together, each member's in the hover (`node.json` "system").

The run takes over what the admin installed before environments: it stops and removes `oy-admin-status.service` and
the one `oy-node-stats.service`/`.socket` per node (its probe history moved to the environment's), and deletes
`ETC/admin-oy.env`. The admin settings that `/etc/yo/admin.env` held besides the login (hub URLs, databases, units,
bot files) are no longer read: the configuration has them.

What the page shows from an Oy node: accounts, devices, names, backups, groups and attestation from the mesh's synced
tables; last seen per device as this node saw it; waiting envelopes, photos and reports as the copies this node holds
(all of them on a mesh of one; two nodes hold each on a larger mesh); counts, support threads and diagnostics as this
node's own (local tables, as Oy keeps them). Support, reserved names, diagnostics and the live strip go to Oy's
`/v1/admin/*` routes as before.

#### Every node serves the page (`--all`)

With `--all` the page goes on every member of the service, each node serving its own on `127.0.0.1:8081` (`[admin]
port`): the tunnel's route for the admin hostname reaches whichever node the proxy picks, and a node that is down takes
none of the others' pages with it. The node the others passed the port to before (`[ingress] forward_to`) comes last;
each run takes away that port's forward (`oy-forward-8081`, and on that node `oy-expose-8081`) as its own page starts
(take `8081` out of `[ingress] forward` too). The login, session key and Access settings must be the same on every
node (a session signed on one is checked on the next): `--secrets-from NODE` reads `/etc/yo/admin.env` there (root)
and writes it onto the others (root 0600) where it differs, kept in memory between the two, never shown.

What every page shows comes from the mesh, not from one node's files, in the synced `ops_row` (written through each
hub's admin socket, `/v1/admin/ops/rows`; read from the node's own copy, so a node cut off from the others still shows
what it has):

| Rows | Written by | How often |
|---|---|---|
| `node` `NODE/now`, `/probe`, `/events`, `/stray`, `/stray-hours` | each node's oy-node-stats, its own figures (`OY_ADMIN_SOCKET`) | each part only when it changed: now each minute, the probes' slots every 10 min, the journal's events when new, the stray rows' scan every 10 min, their hours each hour; a part over 4 KB compressed |
| `node` `NODE/admin` | each node's page | its heartbeat, each minute |
| `incident`, `seen` | the incidents (incidents.py MeshStore), the marks on them | the writing page, each minute, only what changed; a mark by any page |
| `done` | Feedback marked done | any page |
| `version` | the app versions over time | the writing page, at most every 10 min and each new hour |
| `level` | the hourly levels (active users, builds, the queue) | each node's collector its finished hours where the mesh has none or a lighter one, 48 at most every 10 min |
| `snapshot` | the collector's slow figures (all but those of the minute) | the writing node's collector every 10 min, only the keys that changed |

Every write is a request within the hub's limit for any other (65 KB, `413` beyond): a change goes in calls of at most
60 KB, each one small entry of the mesh's log, and a value too large for a row (45 KB) in pieces named by what they hold,
which the row written after them names, so a reader finds the value of before or the new one, never a mix (rows.py). A
node's stray rows go in as sums: those of nodes that left (after nodes got other names, nearly all) count for half at
each of the two nodes that hold them, not one by one. Sizes with a live service's data (47,000 waiting envelopes a
node): now 2 KB, events 6 KB, stray 8 KB, 30 days of its hours 28 KB at most; the slow figures 240 KB in six calls, of
which only what changed is written again. Together some 30 MB a day for three nodes.

One page at a time writes what is the mesh's: the first by name of those whose heartbeat is under 3 minutes old;
if it goes, the next takes over. The other nodes' collectors compute only the figures of the minute (the live strip,
the counts of today, the queue) and take the slow ones from the mesh (`slow-ENV.json` beside `users.json` keeps them
between runs); without them for 30 minutes, or when the page asks after a change, a node computes all itself. The
users' table is built on the node whose page shows it, when it is opened (at most every 10 minutes). The live strip
shows this node's Yos as they come and the others' from the mesh's minutes (a minute late at most): no connection
between the nodes but the mesh's own. A node's rows not written for 7 days (it left) go.

The page's files of before are taken in once, on the node that has them, each row only where the mesh has none (an
incident another node's page found meanwhile gives way to the kept one, with its mark):
`incidents.db`, `feedback-done.json`, `version-days.json` (each then `*.migrated`), the levels kept by `--levels-from`.
A hub of a release before these rows answers `404`: its node's page keeps its own files and pulls the members'
oy-node-stats as before, so old and new work side by side while the nodes are updated.

oy-node-stats on every member with `[admin] node_stats = true`; with `node_stats_port` also its socket on the mesh's
network as before (the read key then too). Without the port the socket goes (and the read key is not needed).

Light enough for a node of one core: the collector runs each minute (`Nice=19`, idle I/O, `CPUQuota=50%`,
`MemoryMax=160M`) on the writing node and where the page is looked at, every 5 minutes else (a page that comes has it
run at once); the status writers every 3 s only while the page is looked at (else every 30 s), the page caches units'
states for 5 s. Measured on a live node of 5,700 accounts with 137,000 envelopes: the figures of the minute 0.1 to 0.25 s
of CPU (0.3 to 0.6 before), the slow run of the writing node 7.7 s every 10 minutes (17 before). To measure again:
`ops/admin/dev/bench_data.py` makes a data dir of that size, `bench_collector.py` runs the collector on it.

A node writes the row of its minute (its time, load and memory, read without the disk) whatever else hangs: the counts,
the probes, the units' states and the scans of `stray.db` are each a thread of its own, waited for 5 s; what is not done
keeps its last value (`late` in `node.json` names it and its age). The scans every 10 minutes read only the envelopes that
came since (`stray-index.db` in the state directory, hashes and times, about 10 MB; made again when it is gone or broken),
and go behind every other read of the disk.

An environment whose TOML has no `[backup]` (a dev service) has no backup checks: `oy-deploy admin` writes `backups = false`
into the page's configuration; an open backup incident of it closes. With `[backup]` a failed, old or missing one is red.

The Mesh card: each answer may come from another node's page, so the page keeps each node's newest figures, whichever
page said them, and goes by the servers' clock. Red is only a node whose own figures stopped coming more than 3 minutes
ago and that the mesh does not reach either (`oy status`, another node's probe); reached it is "busy", yellow, no incident; one the mesh does not see for a moment is yellow; what is not known yet is "loading". A read of the mesh's rows that
fails keeps the last ones and is never "no node reports".

Which nodes there are the page asks the mesh (`oy status`), not its configuration of the installation: a node removed is
gone from the cards, the services' and the backups' checks within a minute and its open incidents close by themselves (its
past ones stay), one added is there without `oy-deploy admin` run again. A member that is down stays red. The Incidents
row's number is the incidents going on now; its hover has those of the last 24 hours not marked seen and the range's.

Rollback: the page's files of before (`/opt/yo/admin.old`), the `*.migrated` files renamed back, the forwards again by
the release of before; the rows stay in the mesh, unread.

#### The node is the admin (no admin token, issue #20)

Every hub serves its `/v1/admin/*` routes on its admin socket, `/run/SERVICE/admin.sock` (`YO_ADMIN_SOCKET`, set by
oy-deploy's unit; mode 0660, the directory 0711): whoever controls the node is the admin, the same who could read its
node key. That is an authority local to the node, by file permissions: no request is signed with the node key, and no
caller needs one (the page is on the node, the operator comes over SSH). Admitted are the hub's user and root, and on
the admin page's node the page's group, delegated (`yo-admin`, which a drop-in of
`oy-deploy admin` has the hub hand the socket to: `YO_ADMIN_SOCKET_GID`). Over TCP the admin routes answer only the
token, and only while it is set (then `404`, as for anyone else). The operator's scripts ask through the socket on the
node, over SSH:

```sh
ssh root@NODE /opt/yo/oy admin GET /v1/admin/diagnostics            # the service oy: /run/oy/admin.sock
ssh root@NODE /opt/yo/oy admin --socket /run/oy-dev/admin.sock GET /v1/admin/reserved
echo '{"signature":"…"}' | ssh root@NODE /opt/yo/oy admin PUT /v1/admin/diagnostics -
ssh root@NODE /opt/yo/oy admin DELETE /v1/admin/users/USER_ID_HEX
```

Banned push tokens (spec 2.2): a new account carrying one gets `403`. The hub keeps only their SHA-256. Ban by an
account (the tokens its devices have now; a squatter's newest account holds the token its next one takes) or by a hash;
list and lift:

```sh
echo '[{"user":"USER_ID_HEX"}]' | ssh root@NODE /opt/yo/oy admin POST /v1/admin/push-banned -
ssh root@NODE /opt/yo/oy admin GET /v1/admin/push-banned
ssh root@NODE /opt/yo/oy admin DELETE /v1/admin/push-banned/SHA256_HEX
```

Registrations a limit refused (new accounts per address, short names per device or address; spec 2.2) are kept at the
node that refused them for 7 days, by time, app and reason, in the local table `registration_refused` (`local.db`); the
log says reason and app too. The client's address is in neither: `ip-limit` is one address over its limit, many of it one
source that goes on. Read on the node:

```sh
ssh root@NODE "sqlite3 -readonly /var/lib/SERVICE/murmur/local.db \
  \"SELECT datetime(at/1000,'unixepoch'), app, reason FROM registration_refused ORDER BY at DESC LIMIT 50\""
```

`YO_ADMIN_TOKEN` is still accepted while it is set (the hub says so at its start) and goes by configuration. Who used it,
and what each does now:

| Caller | Now |
|---|---|
| the admin page (support, reserved names, name rules, diagnostics, the live strip) | the socket, once the hub ran with the drop-in; until then the token while the hub has one (it falls back by itself) |
| `oy-deploy admin` (copied each hub's token into `admin-tokens.env` for the page) | copies a token only from a hub that still has one; without it, nothing to copy, never refused |
| `oy-deploy add` / `found` (copy `oy.env` from a node, keep the legacy lines) | carry a token only while `oy.env` still holds one |
| the operator's own scripts that sent `Yo-Admin-Token` to `localhost:8080` on a node (diagnostics, deleting test accounts) | `oy admin …` on the node, as above |
| the launch watch (SSH, `oy status`, read-only SQLite) | unchanged: it never used the token |
| local test hubs (`dev/golive/rehearsal.py`, `dev/backup/roundtrip.py`, the server's and Yo's tests, `dev/interop.py`) | keep their throwaway token until the token's code goes |

The change for a running service, the token working throughout until the last step:
1. `oy-deploy admin NODE` with this release (writes the page's configuration with each hub's socket and the hub
   drop-in on the page's node; restarts only the page), then `oy-deploy update` (each hub's next start serves the
   socket; on the page's node it hands it to the page's group).
2. Check on the page: support, reserved names, the live strip, diagnostics; switch the scripts to `oy admin`.
3. Remove `YO_ADMIN_TOKEN` from each node's `oy.env`, restart its hub (`oy-deploy update`), run `oy-deploy admin` once
   more (the page's token file is empty then). A later release drops the token from the code.

#### Name rules

Words no new username may hold (smut, slurs), in any spelling, are reserved names of another kind
([`server/src/names.rs`](server/src/names.rs)): `exact` (the names reserved by skeleton, as before), `contains`
(anywhere in the name: `porn` refuses `PornAnime`, `p0rn_x`, `pooorn`), `word` (a whole word of the name or the whole
name: `ass` refuses `kick_ass`, never `classic` or `Bassam`), `allow` (an exception: `scunthorpe` excuses `cunt` inside
it). A refused name answers `409`, as a taken one; accounts that hold a matching name from before keep it.

The seed list is [`server/names/rules.txt`](server/names/rules.txt) (curated after LDNOOBW, CC BY 4.0: EN, DE, JA in
romaji, ES, FR, IT, PT, NL, PL, TR, RU, AR, slurs). Import it once per app, on any node (it reaches every node through
the mesh; again later, it adds what is missing and keeps the rest and their notes):

    oy names import rules.txt [--app yo]     # as the hub's user, the file copied to the node

or paste it into the admin page (Database, `name_reserved`, Import rules). From then on keep the rules there: add a
name or pattern with its kind, remove one, test a name, and open "Existing accounts matching the rules" (a report;
nothing is renamed or deleted). `oy names check FILE [NAME ...]` checks names (or stdin's lines) against a rules file
without a hub.

The `kind` column is added to `name_reserved` by the first hub of this release that starts (once, through the
leader; old rows are `exact`). Hubs of the release before keep working beside it during a rolling update: a rule's
key is lower case, never a skeleton, so they neither enforce nor mistake one; enforcement is complete once every
node runs this release.

Back to the legacy hub's database (a rollback to yo-hub): `rm /etc/systemd/system/yo-admin*.service.d/oy.conf`,
`systemctl daemon-reload`, `systemctl restart yo-admin`, `systemctl stop oy-admin-status`. The page's files work with
either.

### backup, restore

Hourly, per node: a consistent snapshot of the node's databases and photos plus its etc, `zstd`, `age` to the
operator's public key. `[backup] remote = "local"`: the node keeps its newest two and `backup pull` (a systemd --user
timer on the operator's machine) copies them over SSH, checks that each decrypts, and keeps 24 hours hourly then 14 days
daily; or `rclone` to a remote with that retention there. `add` installs it when the config has `[backup]`. A backup
restores only into a NEW first node (`oy backup export` + `oy migrate`). See [Backups](#backups).

```sh
oy-deploy backup install [NODE ...]  |  backup now NODE  |  backup pull  |  backup status  |  backup fetch NODE --to DIR
oy-deploy restore --backup DIR --ssh root@NEW --id hub-N --zone eu --binary target/release/oy
```

### status

Per node: ping from here, reachable over SSH, hub healthy (HTTP), Raft role, lag, sync progress, the oy it runs
(`oy --version`: release and commit), on an ingress node its rotation (`on`: the connector runs; `off`: the
operator's `rotate NAME off`; `down`: stopped by the health watch, or not started yet), and a provider's server's
monthly price (Vultr's public plan list: one call per run, no token, nothing cached), with the total. Exit status 1
if any node is unreachable or down. `--json` for scripts, `--watch` for the TUI.

### What the hub must provide

oy-deploy talks to the running hub as user `yo` with `YO_CONFIG` and `MURMUR_CONFIG` set:

- `oy node-key new|public`: makes this node's key in its data dir (never over one) / prints its key id
- `oy leave`: hands over, then the hub stops
- `oy remove NAME` (on the node that leads; another says which): removes the member of that name by its member id and generation and names
  both; after an unknown outcome check `oy status --json`, then repeat only with
  `oy remove --id ID --generation G`, never by name (the name may be another node's by then); of a member that does
  not answer only with `--accept-loss` ("Removing a member that does not answer")
- `oy status --json` (as `oy service list` and `oy service secret ls`) waits 30 s at most for the hub, then says "this node
  does not answer" and exits with 2.
- `oy status --json`: one line, e.g.
  `{"role":"leader","lag":0,"sync":{"done":120,"total":120},"media":{"starts_in":0,"done":7,"total":9}}`
  (also `member_id`, `generation`, `leaving`, `leader_heard_ms`, `leader_answers_ms` (the leader asked just now, on the
  connection this node's writes go by; null: no answer within 8 s), `read_barrier_failed` (Murmur's reason and how long
  ago), `upgrade` (`safe` and its `blockers`), `handover_pending`: rows a leaving or removed node still hands over, null
  if none, `key_id` and `addr`: this node's key id and the address the others dial, `trust`: `mesh` and
  `operator_keys` as its config has them);
  a missing field is shown as `?` and a wait without it falls back to `lag` (sync) or is skipped (media)
- `YO_MURMUR_JOIN=<authorization>` at start (or `YO_MURMUR_JOIN_FILE`); a hub that is a member already starts as
  that member with it still set
- on this machine: `oy authorize --operator-key - --node-pub KEYID --name NODE --mesh MESH --via HOST:PORT=KEYID
  [--role auto|voter|learner] [--marker LABEL ...] [--valid 1h] [--pin PIN ...]`, `oy grant NODE ROLE
  --operator-key - --node-pub KEYID --mesh MESH [--pin PIN ...] [--marker LABEL ...] [--valid 10m]` and `oy
  operator-key new|public`; on a node `oy grant --apply FILE|-` (the hub checks the seats, Murmur the signature)

### A test network's vaults made again (`oy vault reset`)

A new binding or roster format (spec 2.6) is read by new clients only: on a test network the operator deletes the
app's vaults, and each device makes its vault again with the same identity (contacts keep their pin), its recovery key,
a new keychain door and the last roster's devices (spec 2.6, "Made again"). Only for an app whose section says so, and
only devices whose build allows it (`allow_vault_remake`, a test network's build; any other keeps waiting for the hub
to bring the vault back):

```toml
[apps.dev]
vault_reset = true     # never for an app of real people (or YO_VAULT_RESET=1 for a hub configured from the environment)
```

```sh
# first the hub's new release and the apps' new builds (they pin the network and app, `set_vault_scope`, and allow
# the remake, `allow_vault_remake`), then:
runuser -u yo -- oy vault reset --app dev --yes --config /etc/yo   # one write through the leader: vaults, mailboxes,
                                                                  # waiting offers, admit tokens of the app
```

The accounts, devices, names and hub passwords stay. Until a device of an account starts again its contacts' lookups
of it say "identity withheld" (they pinned one); its next start makes the vault, its siblings come in again with their
next sync. A passkey's door goes and is added again. An app without `vault_reset` answers `vault_reset is off`.

### Try it locally

`oy-deploy local up` runs a node on this machine (keys, `oy.toml`, `murmur.toml` and the test network's operator key
in `$XDG_DATA_HOME/oy-local`, or `--dir`), `local add` joins one more with its own key and an operator-signed
authorization, `local status` shows them, `local down` stops them (`--purge` deletes the directory). Every step is
one of `oy`'s own commands, as on a server. Tests: `cd ops/deploy && uv run --with pytest --with textual python -m
pytest`.

## Backups

Every node backs itself up every hour, encrypted to a key only the operator has, and the copies live off the
server: pulled to the operator's machine (`remote = "local"`) or uploaded to an rclone remote. A backup restores
into a **new** first node (a new key, a new mesh) through `oy migrate`: never as the old node, never as a data dir.
It restores with the release that wrote it or a later one, not with an earlier one, which knows fewer tables: v0.9.2
leaves out `account_device_proof` of a v0.10.0 backup. Back to an earlier release: the database that runs, or a backup
from before the update.

### What a backup is

`oy-backup` (this directory; run by `oy-backup.timer`, installed by `oy-deploy backup install` and by `add`):

1. `oy backup snapshot`: `stray.db`, `local.db` and `app.db` copied by SQLite's `VACUUM INTO`, each in one read
   transaction of its own (SQLite's consistent copy, taken while the node runs; it never blocks a writer), in that order:
   an envelope or photo cannot name a device or account the copy of `app.db` lacks. Then the photo files the copy
   names (hard links, so a photo fetched meanwhile stays in the copy). Never `node.key`, never `synchronized.db` (the
   Raft log, votes and marks), and the copy carries the `restored-from-backup` marker: a node pointed at it refuses to
   start (exit 78).
2. That and `/etc/yo` (the hub's keys, credentials, `oy.env`, the apps' files: what a new node needs) in one tar,
   `zstd`, then `age` to the operator's public key(s). The server can write a backup, never read one.
3. `remote = "local"`: kept on the node in `<data>/backup/out/oy-<node id>-<UTC time>.tar.zst.age`, the newest
   `keep_server` (2) only, for the operator to pull. Or `rclone` to `REMOTE/<node id>/`, the size checked on the far
   side, then retention there. `last.json` beside the spool says what and when.

Before anything the script checks the free space beside the spool (the last backup's size twice, plus 2 GiB): a full
disk would stop the node; a missed backup only shows in `backup status`.

### Off site only (`remote = "none"`)

`[backup] remote = "none"` with `offsite` set: no node writes the full archive above (no photos, no envelopes, no
node-local data in any backup), only the off-site copy below. Each hour the node that **leads** the mesh writes the
off-site copy straight from its `app.db` (one read transaction; the one-time prekeys, most of the file, are left out as
it copies, so nothing the size of `app.db` is ever written), uploads and checks it; every other node writes its skip to `last.json`
(`"name": null`, `"offsite": {"skipped": "follower", …}`) and reports `backup ok`, `offsite skip`. The free-space
check counts `app.db` (and its WAL) twice plus 2 GiB, at the leader only; the spool keeps nothing but `last.json` and
`offsite-last.json` (a full archive left from before is deleted at the next run). `backup pull` and a node's
`backup fetch` have nothing to take: restore with `backup fetch --offsite` (below). A restore is a new mesh with every
account and none of the Yos or photos in flight, as from the off-site copy.

### Pulled to the operator's machine (`remote = "local"`)

`oy-deploy backup pull` (hourly: `oy-backup-pull.timer`, a systemd --user timer, `Persistent=true`, so a run missed
while the machine slept happens when it wakes) lists each node's kept backups over SSH (the user's own ssh config and
control masters), copies the new ones with rsync (resumable) into `.incoming`, then checks each: its size, and that it
decrypts with `identity` as a stream through `zstd` and `tar` to the end, with the snapshot's databases and manifest
and `etc/` in it. Only then is it moved to `local_dir/<node id>/` (0700 directories, 0600 files). A copy that does not
check is deleted and the pull fails (exit 1, in the journal). Retention there: every copy of the last `keep_hours`
(24) hours, the newest of each day for `keep_days` (14). A pull stops before the disk here would have less than
`min_free_gb` (20) free. `backup status` shows the newest checked copy here and its age (stale: over 2 h).
`backup pull --dry-run` lists each node (read only) and says what it would copy and delete; it copies, deletes and
writes nothing. The unit fails (exit 1, an error in the journal) when a config it lists is not there.

```sh
uv tool install --force ./ops/deploy                                # oy-deploy in ~/.local/bin
install -D -m 0755 "$(command -v age)" ~/.local/share/oy-deploy/bin/age   # if age is not in /usr/bin
cp ops/deploy/backup/oy-backup-pull.{service,timer} ~/.config/systemd/user/   # REPORT_TO= in the service: its result to the admin page
cp ops/deploy/backup/oy-report-remote ~/.local/share/oy-deploy/
systemctl --user daemon-reload && systemctl --user enable --now oy-backup-pull.timer
journalctl --user -u oy-backup-pull                                 # what each pull did
```

The unit pulls the oy-deploy configs its ExecStart lists (each with a `[backup]`). Two configs whose nodes share an id
need their own `local_dir` (e.g. `~/oy-backups` and `~/oy-backups/dev`).

### Off site (`offsite`), beside the copy above: the mesh's synced state

`[backup] offsite = "r2:BUCKET/oy"` (any rclone remote path) adds a copy off site for a disaster (every node and the
operator's pulled copies gone): the mesh's **synced state only**, one archive an hour from the node that **leads the
mesh** at that moment.

- `oy/synced/oy-synced-<UTC time>-<node>.tar.zst.age`: `oy backup synced` of the snapshot: its `app.db` (every synced
  table: accounts, keys, devices, names, groups, vaults and mailboxes, the services' state) **without the one-time
  prekeys** (EC and Kyber, most of `app.db`; each device keeps its signed and last-resort prekeys), compacted, its
  `manifest.json` and refusal marker, and the node's etc (the hub's keys a new node needs), `age`-encrypted to the
  operator's key. No photos, no waiting envelopes, nothing node-local (`stray.db`, `local.db`): a restore from it is a
  new mesh with every account and none of the Yos in flight. A new contact starts its session with a restored device
  from the signed and last-resort prekeys (PQXDH with the last-resort Kyber key), and each app uploads new one-time
  prekeys at its next start (the hub tells it it has none left). The node's own snapshot is never changed. The names
  sort by time whichever node wrote them.
- Each node's `oy-backup` asks its hub for its role (`oy status --json`) at that moment: the leader uploads, the others
  skip (`last.json`: `"offsite": {"skipped": "follower", "last_upload": …}`, and `oy report offsite skip follower`).
  During a leader change two nodes may upload in one hour, or none for one run: both harmless. A hub that does not
  say its role fails the off-site copy (reported). The whole backup of each node stays hourly and complete, kept on
  the node and pulled to the operator's machine as above.
- Retention there: every archive of the last `keep_hours` hours, then the newest of each day for `keep_days`, over the
  mesh's archives (the leader of the run prunes); none with `offsite_delete = false` (below).
- `backup status`: each node's run decided (an upload or a skip), and the mesh's newest upload (whichever node made it,
  from every node's `last.json`, also with only some nodes named) no older than 2 h. The admin page: one off-site row
  for the mesh (below).
- **Switching over** from the per-node off-site copy (`<offsite>/<node>/db/`, `<offsite>/<node>/blobs/`, before this
  release): roll the release out (the nodes' `oy` takes `oy report … skip`), then the admin page (`oy-deploy admin`:
  an older page reads a skip as a success that never came and shows the node's off-site copy stale), then
  `backup install` on every node (the new script). Until then the new page counts the old script's uploads as the
  mesh's (they are off-site copies too). The old per-node directories are no longer written or pruned by anything
  but the bucket's lifecycle rule: delete them by hand once the new copy runs (`rclone purge …/oy/<node>`).

The off-site credentials never touch the operator's disk: `offsite_conf_command` prints the remote's rclone.conf
(e.g. `["op", "read", "op://Vault/Item/rclone.conf"]`); `backup install` sends it over SSH stdin to the node
(`/etc/yo/rclone.conf`, root 0600), `backup fetch --offsite` keeps it in a private temporary file while it runs.

```sh
oy-deploy backup fetch --offsite --to DIR   # the mesh's newest synced-state archive (or --name), decrypted: DIR/etc,
                                             # DIR/snapshot (app.db): what `oy-deploy restore --backup DIR` takes
```

**Under an object lock.** A bucket lock (no object deleted or overwritten for so many days, e.g. 42) keeps what a node
wrote even from that node's own credentials, which can read and write but not change the lock. Set
`offsite_delete = false` first (`OY_BACKUP_OFFSITE_DELETE=0`): the node then never deletes off site (each hourly
archive stays) and the bucket's lifecycle rule does the retention, set a little longer than the lock (e.g. 43 days;
the lock wins anyway). Size: 19.5 MB at 4,400 accounts (7 Dec; `app.db` 57 MB without the one-time prekeys, 722 MB
with them); hourly for 43 days is ~1,000 archives (~20 GB there). On Cloudflare R2 an account
admin (or any token with R2 storage write) can remove a lock rule at any time; it holds against the nodes'
credentials, not against the account.

A Cloudflare R2 bucket for it: a bucket (location hint EU), a lifecycle rule as a safety net (delete objects under
`oy/synced/` older than 43 days), a bucket lock rule on the same prefix (42 days) once `offsite_delete = false`, and
an R2 API token with Object Read & Write for that bucket only. Its S3 access key id is the token's id, the secret the
SHA-256 of the token's value, the endpoint `https://ACCOUNT_ID.r2.cloudflarestorage.com`:

```ini
[r2]
type = s3
provider = Cloudflare
access_key_id = …
secret_access_key = …
endpoint = https://ACCOUNT_ID.r2.cloudflarestorage.com
acl = private
no_check_bucket = true
# R2 has no HEAD ?versionId, which rclone 1.60 (Ubuntu's) sends after each upload (501); the upload's ETag check stays
no_head = true
```

### Setup (once, on the operator's machine)

```sh
age-keygen -o ~/.config/oy-deploy/backup-key.txt        # the private key: keep it (and a copy offline), never on a node
age-keygen -y ~/.config/oy-deploy/backup-key.txt > ~/.config/oy-deploy/backup.age.pub
rclone config --config ~/.config/oy-deploy/rclone.conf   # an rclone remote only (rclone.vultr.conf.example, filled in)
```

In `oy-deploy.toml`:

```toml
[backup]
remote = "local"                                         # kept on the node, pulled here; an rclone remote path; or "none" (off site only)
recipients = "~/.config/oy-deploy/backup.age.pub"        # sent to the nodes
identity = "~/.config/oy-deploy/backup-key.txt"          # never sent: pull checks and fetch decrypts with it here
local_dir = "~/oy-backups"                               # the pulled copies, one directory per node id
# keep_hours = 24, keep_days = 14 (here, or on the remote), keep_server = 2, min_free_gb = 20, calendar = "hourly"
# rclone_conf = "~/.config/oy-deploy/rclone.conf"        # an rclone remote only: sent to the nodes (root 0600)
# offsite = "r2:BUCKET/oy"                               # the synced state off site, the leader's (below); offsite_delete = true
# offsite_conf_command = ["op", "read", "op://Vault/Item/rclone.conf"]   # prints its rclone.conf
```

#### Vultr Object Storage

[rclone.vultr.conf.example](ops/deploy/backup/rclone.vultr.conf.example) is the remote: S3 (`provider = Other`), the subscription's
endpoint `https://<location>.vultrobjects.com`, its two keys filled in only in the copy outside the repo. Make the
bucket once, in the console or from the operator's machine (`no_check_bucket` keeps the nodes, and a plain
`rclone mkdir`, from creating one), then `remote = "vultr:BUCKET/oy"`:

```sh
rclone --config ~/.config/oy-deploy/rclone.conf --s3-no-check-bucket=false mkdir vultr:BUCKET   # once
rclone --config ~/.config/oy-deploy/rclone.conf lsd vultr:                                      # it is there
```

The round trip against the real remote (its objects deleted at the end):
`roundtrip.py … TOOLS_BIN vultr:BUCKET/roundtrip-test ~/.config/oy-deploy/rclone.conf`.

The keys a node holds can delete what they wrote (retention needs that). Against a compromised node deleting the
backups, keep a second copy elsewhere, e.g. now and then `rclone copy vultr:BUCKET/oy OTHER:oy` from the operator's
machine.

### Commands

```sh
oy-deploy backup install [NODE ...]    # age, zstd (rclone), the script, the key, the remote, the timer (enabled)
oy-deploy backup now NODE              # one backup now; prints last.json
oy-deploy backup pull [NODE ...]       # remote = "local": the new ones here, checked; retention here
oy-deploy backup status                # each node's last backup (and the newest copy here), the mesh's newest upload off
                                       # site; exit 1 if any is older than 2 h
oy-deploy backup fetch NODE --to DIR   # the latest (or --name FILE; here or from the remote), decrypted: etc/, snapshot/
oy-deploy backup fetch --offsite --to DIR   # the mesh's newest synced state off site (no photos, no envelopes)
oy-deploy restore --backup DIR --ssh root@NEW --id hub-N --zone eu --binary target/release/oy
```

On a node: `systemctl list-timers oy-backup.timer`, `journalctl -u oy-backup`, `cat /var/lib/yo/backup/last.json`.

### Restore: a new first node, through `oy migrate`

`oy-deploy restore` provisions a bare server as `found` does (base, its own `hub.toml` and `murmur.toml`: a **new**
id, no seeds), writes the backup's keys and credentials, uploads the snapshot, then on the server:

```sh
oy backup export /var/lib/yo/restore/snapshot /var/lib/yo/restore/export   # read only: a schema-12 store + blobs/
MURMUR_CONFIG=/etc/yo/murmur.toml oy migrate --from /var/lib/yo/restore/export/yo-hub.sqlite
systemctl start oy
```

**Why `oy migrate` and never the data dir.** A node's data dir is its identity in the mesh (`node.key`, its votes, its
Raft log, the marks the others remember). Murmur's rule: a restored data dir never comes back as that node; a copy of a
lone founder cannot even be detected and would run a second mesh beside the first. A backup therefore holds no
identity at all (no `node.key`, no Raft state, the refusal marker), and the way back is the import every network
started from: `oy migrate` builds a fresh data dir with a new key as the first node of a new mesh, with every account,
device, prekey, group, backup record, waiting envelope and photo of the backup (each device's home is the new node).
Further nodes then join it with `oy-deploy add`. The old nodes, if any still run, are another mesh: stop them and never
start them again; the apps follow the DNS name to the new node.

What a restore carries: every synced table (accounts, devices, names, prekeys, backups, vaults, mailboxes, hub
passwords, groups, help threads, device activity, mesh diagnostics, and the services' table, secrets, state and timers)
except the short-lived tokens (`attest_challenge`, `device_link`, `account_admit`), pending stray cleanups
(`account_cleanup`), per-node state of the old mesh (`node_app`, `node_feature`, `stat_mesh*`, `stat_hist*`, the
services' instances `service_instance`), the day's new-account counts per address bucket (`account_ip_day`), the
services' leases and write check (`service_claim`, `service_guard`) and the retired backfill table
(`mesh_diag_backfill`), and the old mesh's checks (`ops_report`: the new one reports its own); plus the
node's local counters and diagnostics (`local.db`), envelopes waiting (of devices still there) with their ids, and
photos not yet fetched by all recipients (fetches left = recipients less fetches done), each checked against Murmur's
SHA-256 (never `node.key` or the Raft state). Messages to several accounts (`group_send`) that wait are envelopes like the
others there: see below. From the off-site copy (`app.db` alone, no `stray.db` or `local.db`):
the same synced tables (without the one-time prekeys), no envelopes, photos or local counters (`oy backup export` says `"synced_only": true`); a
snapshot with one of `stray.db` and `local.db` but not the other is refused.

**Messages to several accounts in a restore.** The backup holds them as the node does (`group_message`, `group_body`); the
export makes each an ordinary envelope of the same id and time, so a restored node starts with none in those two tables.
- Each that waited in that backup comes once to its device, as the ordinary ones do and with the same limits: what the
  device acknowledged between backup and restore comes **again**, of either kind (the app knows it and drops it), and what
  only another node held is lost, of either kind (Several nodes, below).
- Lost beyond that is only one whose body the backup does not have (a node may hold a row whose body is still on its way to
  it, or was only at another node). It is left out and counted in `skipped`; no fetch waits for it. A body no row names is
  left out as well.
- An app that cannot read them is handed none, from the first fetch on, and one that can gets its own, with the section in
  the new hub.toml or without: the first builds the old mesh was configured with go along (`group_first_build`, the highest
  of each platform).
- With the section, group sending comes on again by itself once every node of the new mesh is up. Without it `oy status`
  says that it is off, not that it never was.
- Restore with an `oy` of this release or later. One of a release before exports no messages to several accounts at all, and
  runs a node that hands them to any app.

**Several nodes.** Each node backs itself up. The synced tables are on every node, so any one node's backup has them
complete. The stray rows (envelopes waiting, photos, reports) are only where Murmur put them (their home and parity
copies, 2 of 3 nodes): a restore from one node's backup loses the stray share only the other nodes held. That is
accepted (a restore is rare; those are mail in transit, and the senders' apps keep theirs): restore from the node with
the newest backup, and nothing merges several. The off-site copy has the synced state only (the leader's); the
local pull (`backup pull`) has the whole backups of the nodes it is told to. The restore test checks what a
restore guarantees: the synced tables, complete and row for row.

### Tested

`dev/backup/roundtrip.py`: a node under load (two senders, Yos, photos, group Yos) backed up three times while
writing and once after, by this script with real `age`, `zstd` and `rclone` (a local remote); retention over 20 days
of earlier backups; decrypt, export, `oy migrate` into a new node; every synced table and every envelope and photo
(file SHA-256 included) compared with the original as it stopped; messages to several accounts among them, one without its
body and one without a row, restored without the section and then with it; the restored node used by Yo main's CLI (waiting
photos arrive, new Yos and photos both ways, a recovery-key sign-in); a node pointed at a snapshot refuses (exit 78);
every backup taken under load restores too.

```sh
cargo build -p oy-hub --bin oy
python3 -I dev/backup/roundtrip.py /tmp/oy-rt target/debug/oy ../yo-main/target/debug/yo murmur.toml \
  ops/deploy/backup/oy-backup DIR_WITH_AGE_AND_RCLONE
```

`dev/backup/restore-test.py`: restores a real backup of one node (run e.g. weekly on the newest pulled or fetched
backup; the synced tables are compared, and the envelopes with what that node held: see Several nodes above) into a
fresh local mesh on `127.0.0.1` (`age` + `zstd` + `tar`, `oy backup export`, `oy migrate` into `hub-1`, then the
other `--nodes` join through a throwaway operator key), waits until every node has caught up, checks that
every table a restore carries is on every node with the snapshot's rows (row by row, every column; the joined nodes
compared with the first once all are stopped), stops the nodes, and deletes the work directory unless `--keep` (it
holds the decrypted data and the hub's keys; only the key files are used: no push, nothing leaves the machine).

```sh
python3 -I dev/backup/restore-test.py BACKUP.tar.zst.age ~/.config/oy-deploy/backup-key.txt \
  target/release/oy ~/oy-restore-test
```

An off-site archive (`oy-synced-…`) restores the same way; `--synced-only` makes one of a whole backup (`oy backup
synced`: every device's signed and last-resort prekeys kept, the one-time ones out) and checks that the new mesh has
every synced row and no envelope or photo. With `--client OY_CLIENT` (the reference client, `-p oy-cli --bin
oy-client`, real libsignal) it also proves the restore works for the apps: on a node of its own made from the same
restore (app `demo` only), alice and bob register and talk; that node's snapshot goes through `oy backup synced` into
one more new node, where alice's device has its signed and last-resort prekeys only; carol, a new account, sends her a
text (a session from those, PQXDH), bob sends on the old session, alice reads both, and at her client's next start
(`oy-client maintain`, what an app runs coming to the foreground) her one-time prekeys are back.

Weekly on the operator's machine, beside the pulls: `oy-restore-test.timer` (Sunday 06:00, `Persistent=true`) restores
the newest pulled backup of one node (`NODE` in the unit, a node `backup pull` copies) with an `oy` of the release
the nodes run (`OY`), into a 3-node test mesh, then once more as the off-site copy has it (`--synced-only`, 2 nodes,
with that release's `oy-client` as `CLIENT` for the session and refill proof);
a backup that does not restore fails the unit, and its result goes to the admin page (below, `REPORT_TO`).

```sh
cp dev/backup/restore-test.py ops/deploy/backup/oy-report-remote ~/.local/share/oy-deploy/   # and that release's oy and oy-client in ~/.local/share/oy-deploy/bin/
cp ops/deploy/backup/oy-restore-test.{service,timer} ~/.config/systemd/user/   # NODE=, REPORT_TO= in the service
systemctl --user daemon-reload && systemctl --user enable --now oy-restore-test.timer
journalctl --user -u oy-restore-test                                # each run's checks and its summary
```

### Checks in the admin page's Problems (`oy report`)

Every backup and restore reports its result to the mesh (the synced `ops_report`: each check's last result and last
success per node, `oy report CHECK ok|fail|skip [REASON] [--node NAME]` through the running hub; `skip` for the
off-site copy of a node that does not lead, which keeps its last success), and the admin page's
Problems show what is wrong in red, counted in the Problems dial: a check that failed (its reason and time), one whose
last success is too old, and a node of the mesh (the environment's nodes) with no backup reported at all. A node removed
from the mesh leaves its rows behind; they count no more. The operator's own checks (`pull`, `restore-test`, as node
`operator`) are retired since backups go off site only: the page expects them no more, and their rows count no more. A report is
bounded (`oy report` gives up after 20 s, the backup's call after 30 s, the operator's SSH after a minute) and never
fails or holds up the run it reports.

| Check | Reported by | Red when |
|---|---|---|
| `backup` | each node's `oy-backup`, every run (ok, or a skip on a node that does not lead when backups go off site only; or the step it failed in) | failed, or no success (or skip) for 2 h; a node of the mesh that never reported one |
| `offsite` | each node's `oy-backup` with `offsite` set (the leader's upload, the others' skip) | one row for the mesh: no upload by any node for 2 h; or a node's failure newer than the mesh's last upload |

The operator's units report over SSH through `oy-report-remote` (their `ExecStopPost`): `REPORT_TO` names a node of the
mesh (e.g. `root@hub-6`, the operator's own SSH config and keys), which runs `oy report` as the hub's user; empty, the
unit reports nothing. A reason is shown as it is: a step's name or systemd's result, never a path, a host or a secret.
A node's report needs this release's `oy`; a hub from before answers nothing and its node shows as never reported.

## Go-live rehearsal: Yo's hub into an Oy mesh

`rehearsal.py` runs the move end to end on one machine, with nothing but the binaries:

1. Today's live hub (`yo-hub` of YoAgain/yo `main`, standalone SQLite, schema 11) with keys made by its own tools,
   filled by Yo `main`'s CLI (`yo`): three accounts, friends, read and waiting Yos, a photo, a group and a group Yo,
   recovery keys (backups), a reserved name (admin API), an attestation verdict. Then stopped.
2. `oy migrate --from yo-hub.sqlite` into a new Murmur data dir (the first node).
3. Row by row, byte for byte: every synced table, every waiting envelope (id, device, bytes, time), every blob file;
   accounts, names, reserved names and groups are the app `yo`.
4. Three Oy nodes on the same keys (server certificate, zk params, OHTTP key; the trust root's public key is
   the one the apps pin): the imported one and two that join with a join authorization
   for their own node key, signed by the rehearsal's operator key.
5. Yo `main`'s CLI, unchanged, against the new nodes, each account on another node: waiting Yos, photo and group Yo
   arrive; both joined nodes hold the migrated photo's blob byte for byte; new Yos, a new photo and a group Yo
   go both ways; a recovery-key sign-in finds its backup; the reserved name is still taken.

```sh
# Yo main: the live hub and the CLI
git clone https://github.com/YoAgain/yo yo-main
(cd yo-main && cargo build -p yo-hub -p yo-cli)
# Oy wip-split: the server
git clone -b wip-split https://github.com/chriopter/Oy oy
(cd oy && cargo build -p oy-hub --bin oy)
python3 -I oy/dev/golive/rehearsal.py /tmp/golive \
  yo-main/target/debug/yo-hub yo-main/target/debug/yo oy/target/debug/oy oy/murmur.toml
```

It prints one line per check and a JSON summary; it stops at the first failed check (exit 1).
