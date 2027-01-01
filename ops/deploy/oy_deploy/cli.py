"""oy-deploy add | remove | rotate | found | update | reboot | apps | services | admin | backup | restore | cloudflare | relay | status. The TUI on a terminal; --plain for scripts, --dry-run prints every command."""

from __future__ import annotations

import argparse
import hashlib
import getpass
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from . import config, local, run, steps

AUTH_KEY_ENV = ("OY_DEPLOY_TS_AUTHKEY", "TS_AUTHKEY")


def auth_key() -> str | None:
    return next((os.environ[k] for k in AUTH_KEY_ENV if os.environ.get(k)), None)


OPERATOR_KEY_ENV = "OY_DEPLOY_OPERATOR_KEY"


def operator_key(s: config.Settings) -> str | None:
    """The operator key (its seed, hex) for signing join authorizations here: `operator_key_command`'s first line
    (a password manager's CLI), else $OY_DEPLOY_OPERATOR_KEY; None: ask. Held in memory only."""
    if s.operator_key_command:
        try:
            r = subprocess.run(s.operator_key_command, capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SystemExit(f"oy-deploy: operator_key_command: {e}") from None
        if r.returncode != 0:
            raise SystemExit(f"oy-deploy: operator_key_command: exit {r.returncode}")
        return (r.stdout.strip().splitlines() or [""])[0].strip()
    return os.environ.get(OPERATOR_KEY_ENV) or None


def new_node(s: config.Settings, ssh: str, ident: str, zone: str) -> config.Node:
    """The node to add: its entry in the config if there is one (a re-run), else a new one from the flags."""
    for n in s.nodes:
        if n.id == ident:
            if n.ssh != ssh:
                raise SystemExit(f"oy-deploy: {ident} already exists in the config with another SSH login")
            return n
    n = config.Node(id=ident, zone=zone, ssh=ssh)
    config.check_numbers(s.nodes + [n])  # a hub-N of the flags takes no number another node of the config has
    return config.fill(s, n, len(s.nodes))


def snippet(n: config.Node, defaults: dict | None = None) -> str:
    if defaults:
        from . import addnode
        return addnode.snippet(n, defaults)
    number = f"number = {n.number}\n" if n.number is not None else ""
    return f'[[node]]\nid = "{n.id}"\n{number}zone = "{n.zone}"\nssh = "{n.ssh}"\nmesh = "{n.mesh}"\n'


def use_tui(a) -> bool:
    if a.plain or a.dry_run or not sys.stdout.isatty():
        return False
    try:
        import textual  # noqa: F401
    except ImportError:
        print("oy-deploy: textual not installed; plain output", file=sys.stderr)
        return False
    return True


def binary(s: config.Settings, a) -> str:
    path = a.binary or s.binary
    if not a.dry_run and not Path(path).is_file():
        raise SystemExit(f"oy-deploy: binary {path}: not found (--binary)")
    return path


def confirm(lines: list[str], question: str, yes: bool) -> None:
    for line in lines:
        print("  " + line)
    if yes:
        return
    if not sys.stdin.isatty():
        raise SystemExit("oy-deploy: not confirmed (no terminal): run again with --yes")
    if input(f"{question} [y/N] ").strip().lower() not in ("y", "yes"):
        raise SystemExit("oy-deploy: not confirmed, nothing done")


def cmd_add_node(s: config.Settings, a) -> int:
    """`add NAME`: the node of the network config, complete (addnode.py)."""
    from . import addnode
    if a.binary:
        s.binary = a.binary
    add = addnode.Add(s, a.name, source=a.source, dry_run=a.dry_run, timeout=a.timeout, rotation=not a.no_rotation)
    print(f"oy-deploy add {a.name}:")
    if not a.dry_run:
        confirm(add.summary(), "Go?", a.yes)
    n = add.run()
    if not a.dry_run:
        print(f"\n{n.id} is in the mesh as a {n.role}. Its entry for the network config:\n\n{addnode.snippet(n, s.node_defaults)}")
    return 0


def cmd_remove(s: config.Settings, a) -> int:
    """`remove NAME`: out of rotation, `oy remove` on a member, its hub off, its server deleted at the provider."""
    from . import addnode
    n = s.node(a.name)
    print(f"oy-deploy remove {a.name}:")
    if not a.dry_run:
        confirm([f"{n.id} ({n.zone}, {n.role}) out of the tunnel's rotation, `oy remove {n.id}` on a member: its key "
                 "never joins again",
                 f"then its server is DELETED at {n.provider}" if n.provider and not a.keep_server else
                 "its server is kept (stopped hub)"], f"Remove {n.id}?", a.yes)
    lost = "" if a.dry_run else addnode.away(s, a.name, a.source, a.timeout)
    if lost:  # its own question: --yes answers only the one above
        print("  " + lost)
        if not sys.stdin.isatty():
            raise SystemExit(f"oy-deploy: {lost}. Not confirmed (no terminal), nothing done; --yes does not answer this")
        if input(f"It never comes back: type {n.id} to remove it all the same: ").strip() != n.id:
            raise SystemExit("oy-deploy: not confirmed, nothing done")
    addnode.removal(s, a.name, a.source, a.dry_run, a.timeout, delete_server=not a.keep_server, accept_loss=bool(lost))
    print(f"{n.id} removed. Take its [[node]] out of the network config.")
    return 0


def cmd_rotate(s: config.Settings, a) -> int:
    from . import addnode
    on = a.state == "on"
    if not a.dry_run and not on:
        confirm([f"{a.name}'s tunnel connector stops (requests under way finish); clients go to the other connectors"],
                f"Take {a.name} out of rotation?", a.yes)
    addnode.rotate(s, a.name, on, a.dry_run, a.timeout)
    return 0


def cmd_promote(s: config.Settings, a) -> int:
    """`promote NODE [--replace OLD]`: NODE a voter (`oy grant`), and OLD's seat to it (OLD a learner) in the same
    change; the hub refuses a change that would leave fewer voters or one zone with the majority."""
    from . import addnode
    n = s.node(a.name)
    old = s.node(a.replace) if a.replace else None
    if old is not None and old.id == n.id:
        raise SystemExit("oy-deploy promote: --replace names the node itself")
    if any(x.provider and x.ssh in ("", "auto") for x in (n, old) if x):
        addnode.resolve(s)
    at = n
    print(f"oy-deploy promote {n.id}" + (f" --replace {old.id}" if old else "") + ":")
    if not a.dry_run:
        confirm([f"{n.id} ({n.zone}) becomes a voter: it takes a free seat, else waits for one",
                 *([f"then {old.id} ({old.zone}) becomes a learner: its seat goes to {n.id} in the same change; it stays "
                    "a member (remove it after, `oy-deploy remove`)"] if old else []),
                 "signed here with the operator key; applied on " + at.id],
                f"Promote {n.id}?", a.yes)
    secrets = {}
    if not a.dry_run:
        local = steps.local_oy(s)
        if not Path(local).is_file():
            raise SystemExit(f"oy-deploy: {local}: no oy here to sign the role change (local_binary)")
        secrets["operator-key"] = operator_key(s) or getpass.getpass("Operator key (from the password manager): ")
    run.Runner(secrets, dry_run=a.dry_run, timeout=a.timeout).run(steps.promote_plan(s, n, old, at))
    if not a.dry_run:
        print(f"\nIn the network config: {n.id} without `role = \"learner\"`"
              + (f", {old.id} with `role = \"learner\"` (or remove it)" if old else "") + ".")
    return 0


def cmd_add(s: config.Settings, a) -> int:
    if a.name:
        return cmd_add_node(s, a)
    if use_tui(a):
        from .tui import AddApp
        return AddApp(s, a, binary(s, a)).run() or 0
    missing = [f for f in ("source", "ssh", "id", "zone") if not getattr(a, f)]
    if missing:
        raise SystemExit("oy-deploy add: missing " + ", ".join("--" + ("from" if f == "source" else f) for f in missing))
    src, n = s.node(a.source), new_node(s, a.ssh, a.id, a.zone)
    if not a.dry_run:
        from . import addnode
        addnode.free_number(s, src, n, print)
    plan = steps.add_plan(s, src, n, binary(s, a))
    secrets = {}
    if not a.dry_run and s.tailscale:
        secrets["tailscale-auth-key"] = auth_key() or getpass.getpass("Tailscale auth key: ")
    if not a.dry_run:
        local = s.local_binary or s.binary
        if not Path(local).is_file():
            raise SystemExit(f"oy-deploy: {local}: no oy here to sign the join authorization (local_binary)")
        secrets["operator-key"] = operator_key(s) or getpass.getpass("Operator key (from the password manager): ")
    run.Runner(secrets, dry_run=a.dry_run, timeout=a.timeout, voters=s.voters).run(plan)
    if not a.dry_run:
        print(f"\n{n.id} is in the mesh. Add it to your oy-deploy config:\n\n{snippet(n, s.node_defaults)}")
    return 0


def cmd_found(s: config.Settings, a) -> int:
    """The first node of a new network from a legacy hub (Yo's single server): provisioned, keys and settings copied
    through memory, an empty data dir; nothing started (the runbook's `oy migrate` comes next)."""
    missing = [f for f in ("legacy", "ssh", "id", "zone") if not getattr(a, f)]
    if missing:
        raise SystemExit("oy-deploy found: missing " + ", ".join("--" + f for f in missing))
    legacy = config.Node(id="legacy", zone="legacy", ssh=a.legacy, etc=a.legacy_etc, run_as="")
    n = new_node(s, a.ssh, a.id, a.zone)
    plan = steps.found_plan(s, legacy, n, binary(s, a))
    secrets = {}
    if not a.dry_run and s.tailscale:
        secrets["tailscale-auth-key"] = auth_key() or getpass.getpass("Tailscale auth key: ")
    run.Runner(secrets, dry_run=a.dry_run, timeout=a.timeout).run(plan)
    if not a.dry_run:
        print(f"\n{n.id} is ready for `oy migrate` (nothing started). Its entry in your oy-deploy config:\n\n"
              f"{snippet(n, s.node_defaults)}")
    return 0


def targets(s: config.Settings, a) -> list[config.Node]:
    if a.all:
        return list(s.nodes)
    if not a.nodes:
        raise SystemExit("oy-deploy update: name nodes or --all")
    return [s.node(x) for x in a.nodes]


def cmd_update(s: config.Settings, a) -> int:
    """One node, in place (`steps.update_plan`): never `--all`, never several in one run, so no run can take more than
    one hub away at a time; the operator starts the next once this one is healthy and caught up."""
    if len(a.nodes) != 1:
        raise SystemExit("oy-deploy update: one node at a time: oy-deploy update NODE --binary OY")
    resolve_ssh(s)
    n, path = s.node(a.nodes[0]), binary(s, a)
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest() if Path(path).is_file() else "0" * 64
    if s.binary_sha256 and digest != s.binary_sha256 and not a.dry_run:
        raise SystemExit(f"oy-deploy update: {path}: sha256 {digest}, the config pins {s.binary_sha256} "
                         "(update binary_sha256 for a new release)")
    around = steps.around_restart(s, n, run.connector_stays(s, n, a.force, a.dry_run))
    plan = steps.update_plan(n, path, digest, alone=len(s.nodes) == 1, removed_stopped=a.removed_stopped, around=around,
                             services=bool(s.services), mesh=[m for m in s.nodes if not m.planned])
    if use_tui(a):
        from .tui import RunApp
        return RunApp(s, plan, f"update {n.id}").run() or 0
    run.Runner(dry_run=a.dry_run, timeout=a.timeout).run(plan)
    return 0


def resolve_ssh(s: config.Settings) -> None:
    """A provider's nodes with `ssh = "auto"`: their addresses now (the rotation check probes the other nodes)."""
    if any(n.provider and n.ssh in ("", "auto") and not n.planned for n in s.nodes):
        from . import addnode
        addnode.resolve(s)


def cmd_murmur(s: config.Settings, a) -> int:
    """One node's murmur.toml as this config renders it, and a restart (`steps.murmur_plan`): never several in one
    run; the operator starts the next once this one is healthy and caught up."""
    if len(a.nodes) != 1:
        raise SystemExit("oy-deploy murmur: one node at a time: oy-deploy murmur NODE")
    resolve_ssh(s)
    n = s.node(a.nodes[0])
    around = steps.around_restart(s, n, run.connector_stays(s, n, a.force, a.dry_run))
    plan = steps.murmur_plan(s, n, removed_stopped=a.removed_stopped, around=around)
    if use_tui(a):
        from .tui import RunApp
        return RunApp(s, plan, f"murmur {a.nodes[0]}").run() or 0
    run.Runner(dry_run=a.dry_run, timeout=a.timeout).run(plan)
    return 0


def cmd_grant_apply(s: config.Settings, a) -> int:
    """A node's own authorization (FILE, signed with `oy grant` for its key, name and role) applied on that node, then
    a restart (`steps.grant_apply_plan`): before [murmur] verify = "enforce", once per node that joined before."""
    resolve_ssh(s)
    n = s.node(a.node)
    text = Path(a.file).read_text()
    around = steps.around_restart(s, n, run.connector_stays(s, n, a.force, a.dry_run))
    plan = steps.grant_apply_plan(s, n, text, removed_stopped=a.removed_stopped, around=around)
    run.Runner(dry_run=a.dry_run, timeout=a.timeout).run(plan)
    return 0


def cmd_apps(s: config.Settings, a) -> int:
    """`apps push`: every node, one after the other, gets the apps' sections and keys and reloads."""
    if not s.apps:
        raise SystemExit("oy-deploy apps: no [[app]] in the config")
    nodes = targets(s, a) if (a.all or a.nodes) else list(s.nodes)
    runner = run.Runner(dry_run=a.dry_run, timeout=a.timeout)
    for n in nodes:  # rolling: the next node only once this one reloaded and answers
        runner.run(steps.apps_plan(s, n))
    return 0


def cmd_services(s: config.Settings, a) -> int:
    """`services push`: every node, one after the other, gets [services] again: the executor release, the checkout's
    commit, the pins file and the runner's unit. Oy reads the pins again while it runs."""
    if not s.services:
        raise SystemExit("oy-deploy services: no [services] in the config")
    nodes = targets(s, a) if (a.all or a.nodes) else list(s.nodes)
    runner = run.Runner(dry_run=a.dry_run, timeout=a.timeout)
    for n in nodes:
        runner.run(steps.service_files(s, n))
    return 0


def admin_envs(s: config.Settings, a, ident: str) -> list:
    """The admin's environments on node `ident`: this config's service (the default), then each --with service, each
    by its node on that same server (the same id, or the same ssh)."""
    n = s.node(ident)
    envs = [steps.Env(s, n)]
    for path in a.with_ or []:
        other = config.load(path)
        m = next((m for m in other.nodes if m.id == n.id or (m.ssh == n.ssh and m.ssh not in ("auto", "local"))), None)
        if m is None:
            raise SystemExit(f"oy-deploy admin: {path} has no node on {n.id} ({n.ssh})")
        envs.append(steps.Env(other, m))
    return envs


def admin_nodes(s: config.Settings, a) -> list[str]:
    """The nodes to put the page on: those named, or with --all every member of this config's service; the node the
    others pass the page's port to before ([ingress] forward_to) last, so its address for them goes only once each
    serves its own."""
    if getattr(a, "all", False):
        names = [m.id for m in s.nodes if m.mesh and not m.planned and "<" not in m.ssh]
    else:
        names = list(a.nodes or [])
    if not names:
        raise SystemExit("oy-deploy admin: name the node(s), or --all")
    to = s.ingress.forward_to if s.ingress and s.ingress.forward_to else ""
    return sorted(dict.fromkeys(names), key=lambda n: n == to)


def cmd_admin(s: config.Settings, a) -> int:
    """The admin page on the named nodes (--all: on every node, each serving its own; the figures, incidents and
    histories come from the mesh), showing this config's service and each --with service as environments; the Mesh
    card's node stats on every member of each service with [admin] node_stats or node_stats_port (oy-node-stats,
    read only, nothing else restarted), once."""
    derive = bool(getattr(a, "stats_key", False))
    source = s.node(a.secrets_from) if getattr(a, "secrets_from", None) else None
    for i, ident in enumerate(admin_nodes(s, a)):
        envs = admin_envs(s, a, ident)
        secrets = {}
        if derive and not a.dry_run and i == 0:
            from . import stats_key
            try:  # one read of each environment's service seed; only the derived key goes to the nodes
                for e in envs:
                    if e.stats_port:
                        key, second = stats_key.keys(stats_key.seed(e.s.service_seed_command), e.s.admin)
                        secrets[steps.stats_key_secret(e)] = key
                        secrets[steps.stats_key_next_secret(e)] = second
            except stats_key.Failed as e:
                raise SystemExit(f"oy-deploy admin --stats-key: {e}") from None
        runner = run.Runner(secrets, dry_run=a.dry_run, timeout=a.timeout)
        runner.run(steps.admin_plan(envs, getattr(a, "levels_from", None) if i == 0 else None, derive,
                                    node_stats=i == 0, secrets_from=source))
    return 0


def cmd_backup(s: config.Settings, a) -> int:
    """`backup install|now|status|fetch|pull`: the hourly backup of every node (OPERATING.md, Backups)."""
    if s.backup is None:
        raise SystemExit("oy-deploy backup: no [backup] in the config")
    if a.action == "fetch":
        return backup_fetch(s, a)
    nodes = [s.node(x) for x in a.nodes] if a.nodes else list(s.nodes)
    if not nodes:
        raise SystemExit("oy-deploy backup: no nodes")
    if a.action == "status":
        return backup_status(s, nodes, a)
    if a.action == "pull":
        return backup_pull(s, nodes, a.dry_run)
    secrets = {}
    if a.action == "install" and s.backup.offsite and not a.dry_run:
        from . import offsite
        try:
            secrets[steps.OFFSITE_CONF] = offsite.conf(s.backup)  # in memory, to the node over SSH stdin
        except offsite.Failed as e:
            raise SystemExit(f"oy-deploy backup install: {e}") from None
    runner = run.Runner(secrets, dry_run=a.dry_run, timeout=a.timeout)
    for n in nodes:
        runner.run(steps.backup_plan(s, n) if a.action == "install" else steps.backup_now(n))
    return 0


def backup_pull(s: config.Settings, nodes: list[config.Node], dry_run: bool = False) -> int:
    """remote = "local": every node's newest backups copied here, each checked (it decrypts), then retention here."""
    from . import pull
    if not s.backup.local:
        raise SystemExit('oy-deploy backup pull: only with [backup] remote = "local"')
    ok = True
    for n in nodes:
        try:
            pull.pull_node(s.backup, n, dry_run=dry_run)
        except pull.Failed as e:
            print(f"oy-deploy backup pull: {e}", file=sys.stderr)
            ok = False
    return 0 if ok else 1


def backup_status(s: config.Settings, nodes: list[config.Node], a) -> int:
    """Per node its last backup (from the node's last.json) and how old it is; with remote = "local" also the newest
    checked copy on this machine, which then decides: exit 1 if any is missing or older than --max-age hours. With
    `offsite`: each node's run decided (uploaded as the leader, or skipped), and the mesh's newest upload (whichever
    node made it) no older than --max-age hours."""
    import datetime
    import subprocess

    def last_of(n):
        try:
            r = subprocess.run(run.argv(n, steps.backup_status_script(n)), capture_output=True, text=True, timeout=30,
                               check=False)
            return json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 else {}
        except (subprocess.TimeoutExpired, json.JSONDecodeError, IndexError):
            return {}

    rows, ok, uploads = [], True, []
    # The mesh's off-site uploads come from every node, also those not asked about (the leader may be another one).
    for n in (m for m in s.nodes if s.backup.offsite and m not in nodes and not m.planned):
        uploads += offsite_uploads(last_of(n).get("offsite"))
    for n in nodes:
        last = last_of(n)
        age = None
        if last.get("at"):
            at = datetime.datetime.strptime(last["at"], "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.UTC)
            age = (datetime.datetime.now(datetime.UTC) - at).total_seconds() / 3600
        here = None
        if s.backup.local:
            from . import pull
            here = pull.local_state(s.backup, n)
        newest = here["hours_ago"] if here else age
        stale = newest is None or newest > a.max_age
        off = last.get("offsite")
        if s.backup.offsite:  # each run decides the off-site copy (the leader's upload, or a skip): none is stale
            stale = stale or not isinstance(off, dict) or age is None or age > a.max_age
            uploads += offsite_uploads(off)
        ok &= not stale
        rows.append({"id": n.id, "last": last.get("name"), "hours_ago": None if age is None else round(age, 1),
                     "bytes": last.get("bytes"), "remote": last.get("remote"), "stale": stale,
                     "snapshot": last.get("snapshot"), "local": here, "offsite": off})
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            when = "never" if r["hours_ago"] is None else f"{r['hours_ago']} h ago"
            print(f"{r['id']}  {'STALE' if r['stale'] else 'ok':5}  node: {when:>12}  {r['bytes'] or '-':>12}  "
                  f"{r['last'] or '-'}  {r['remote'] or ''}")
            if isinstance(r["offsite"], dict):
                o = r["offsite"]
                what = (f"skipped ({o['skipped']})" if o.get("skipped") else
                        f"{o.get('name') or o.get('db')} {o.get('bytes') or o.get('db_bytes')} bytes")
                print(f"{'':<{len(r['id'])}}  {'':5}  off site: {what} in {o.get('remote')}")
            if r["local"] is not None:
                h = r["local"]
                age = "none" if h["hours_ago"] is None else f"{h['hours_ago']} h ago"
                print(f"{'':<{len(r['id'])}}  {'':5}  here: {age:>12}  {h['bytes']:>12}  {h['newest'] or '-'}  "
                      f"({h['copies']} copies in {h['dir']})")
    if s.backup.offsite:
        newest = max(uploads, default=None)
        hours = None if newest is None else (datetime.datetime.now(datetime.UTC) - newest).total_seconds() / 3600
        mesh_stale = hours is None or hours > a.max_age
        ok &= not mesh_stale
        if not a.json:  # --json: each row's offsite says it
            when = "never" if hours is None else f"{round(hours, 1)} h ago"
            print(f"off site (the mesh's synced state)  {'STALE' if mesh_stale else 'ok'}  newest upload: {when}")
    return 0 if ok else 1


def offsite_uploads(off) -> list:
    """The upload times a node's last.json `offsite` names: this run's (as the leader) and its last one before."""
    import datetime
    if not isinstance(off, dict):
        return []
    out = []
    for name in (off.get("name"), (off.get("last_upload") or {}).get("name")):
        t = re.search(r"\d{8}T\d{6}Z", name or "")
        if t:
            out.append(datetime.datetime.strptime(t.group(), "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.UTC))
    return out


def backup_fetch(s: config.Settings, a) -> int:
    if getattr(a, "offsite", False):
        return backup_fetch_offsite(s, a)
    return backup_fetch_here(s, a)


def backup_fetch_offsite(s: config.Settings, a) -> int:
    """`backup fetch --offsite --to DIR`: the mesh's newest (or --name) synced-state archive off site, decrypted here
    into DIR/etc and DIR/snapshot (app.db only: no photos, no envelopes): what `oy-deploy restore --backup DIR` takes."""
    import shutil

    from . import offsite
    b = s.backup
    if not b.offsite:
        raise SystemExit("oy-deploy backup fetch --offsite: no [backup] offsite")
    if a.nodes or not a.to:
        raise SystemExit("oy-deploy backup fetch --offsite: --to DIR, no node id (the mesh's newest, whoever led)")
    for tool in ("rclone", "age", "zstd", "tar"):
        if not shutil.which(tool):
            raise SystemExit(f"oy-deploy backup fetch: {tool}: not installed here")
    dest = Path(a.to).expanduser()
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"oy-deploy backup fetch: {dest}: not empty")
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        offsite.fetch(b, dest, a.name)
    except offsite.Failed as e:
        print(f"oy-deploy backup fetch: {e}", file=sys.stderr)
        return 1
    print((dest / "snapshot" / "manifest.json").read_text())
    return 0


def backup_fetch_here(s: config.Settings, a) -> int:
    """A node's backup (the latest, or --name) from the remote, decrypted here with the operator's key into --to:
    `etc/` and `snapshot/`, for `oy-deploy restore --backup DIR`. Needs rclone, age and zstd on this machine."""
    import shutil
    import subprocess
    b = s.backup
    if not a.nodes or len(a.nodes) != 1 or not a.to:
        raise SystemExit("oy-deploy backup fetch: one node id and --to DIR")
    if b.none:
        raise SystemExit('oy-deploy backup fetch: [backup] remote = "none" keeps no archive per node: --offsite --to DIR')
    if not b.identity:
        raise SystemExit("oy-deploy backup fetch: [backup] identity (the age private key file) not set")
    for tool in ("age", "zstd", "tar") + (() if b.local else ("rclone",)):
        if not shutil.which(tool):
            raise SystemExit(f"oy-deploy backup fetch: {tool}: not installed here")
    dest = Path(a.to).expanduser()
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"oy-deploy backup fetch: {dest}: not empty")
    dest.mkdir(parents=True, exist_ok=True)
    name = a.name
    if b.local:  # the pulled copies here (`backup pull`), already checked
        from . import pull
        here = b.pulled(s.node(a.nodes[0]))
        have = sorted(p.name for p in here.iterdir() if pull.when(p.name)) if here.is_dir() else []
        if not have and not name:
            raise SystemExit(f"oy-deploy backup fetch: no pulled backup in {here} (oy-deploy backup pull)")
        name = name or have[-1]
        shutil.copyfile(here / name, dest / name)
    env = {**os.environ, **({"RCLONE_CONFIG": str(Path(b.rclone_conf).expanduser())} if b.rclone_conf else {})}
    remote = f"{b.remote.rstrip('/')}/{a.nodes[0]}"
    if not name:
        listing = subprocess.run(["rclone", "lsf", "--files-only", "--include", f"oy-{a.nodes[0]}-*.tar.zst.age",
                                  remote], env=env, capture_output=True, text=True, check=True).stdout.split()
        if not listing:
            raise SystemExit(f"oy-deploy backup fetch: no backup in {remote}")
        name = max(listing)
    if not b.local:
        subprocess.run(["rclone", "copyto", f"{remote}/{name}", str(dest / name)], env=env, check=True)
    identity = str(Path(b.identity).expanduser())
    with subprocess.Popen(["age", "-d", "-i", identity, str(dest / name)], stdout=subprocess.PIPE) as dec, \
            subprocess.Popen(["zstd", "-d", "-q"], stdin=dec.stdout, stdout=subprocess.PIPE) as unz:
        dec.stdout.close()
        subprocess.run(["tar", "-x", "-C", str(dest)], stdin=unz.stdout, check=True)
    if dec.returncode or unz.returncode:
        raise SystemExit(f"oy-deploy backup fetch: {name}: could not decrypt (age {dec.returncode}, zstd {unz.returncode})")
    print(f"{name} -> {dest}/etc, {dest}/snapshot")
    print((dest / "snapshot" / "manifest.json").read_text())
    return 0


def cmd_restore(s: config.Settings, a) -> int:
    """A new first node from a fetched backup: provisioned, the backup's keys, `oy backup export` + `oy migrate` into an
    empty data dir (a NEW node.key, a NEW mesh), started; backups on if [backup] is set."""
    import subprocess
    import tempfile
    missing = [f for f in ("backup", "ssh", "id", "zone") if not getattr(a, f)]
    if missing:
        raise SystemExit("oy-deploy restore: missing " + ", ".join("--" + f for f in missing))
    src = Path(a.backup).expanduser()
    n = new_node(s, a.ssh, a.id, a.zone)
    with tempfile.TemporaryDirectory() as tmp:
        tar = str(Path(tmp) / "snapshot.tar")
        if not a.dry_run:
            subprocess.run(["tar", "-cf", tar, "-C", str(src), "snapshot"], check=True)
        plan = steps.restore_plan(s, n, src, tar, binary(s, a))
        secrets = {}
        if not a.dry_run and s.tailscale:
            secrets["tailscale-auth-key"] = auth_key() or getpass.getpass("Tailscale auth key: ")
        run.Runner(secrets, dry_run=a.dry_run, timeout=a.timeout, voters=s.voters).run(plan)
    if not a.dry_run:
        print(f"\n{n.id} serves the restored data as the first node of a new mesh. Its entry in your config:\n\n"
              f"{snippet(n, s.node_defaults)}")
    return 0


def cmd_status(s: config.Settings, a) -> int:
    if not s.nodes:
        raise SystemExit("oy-deploy: no nodes in the config")
    if any(n.provider for n in s.nodes):
        from . import addnode
        addnode.resolve(s)
    s.nodes = [n for n in s.nodes if not n.planned and n.ssh]
    if a.watch and use_tui(a):
        from .tui import RunApp
        return RunApp(s, [], "status").run() or 0
    price = monthly(s)
    rows = [run.row(n, s.ingress.unit if n.ingress and s.ingress else "", price.get(n.plan) if n.provider else None)
            for n in s.nodes]
    print(json.dumps(rows, indent=2) if a.json else run.table(rows))
    return 0 if all(r["reachable"] and r["healthy"] for r in rows) else 1


def monthly(s: config.Settings) -> dict[str, float]:
    """Each plan's monthly price at the provider (Vultr's public plan list: one call, nothing cached); {} without a
    provider's node, or when the call fails (a note on stderr: the table shows "-")."""
    if not any(n.provider == "vultr" for n in s.nodes):
        return {}
    from . import api, provider
    try:
        return provider.prices()
    except (api.Failed, KeyError, ValueError) as e:
        print(f"oy-deploy status: no prices from vultr: {e}", file=sys.stderr)
        return {}


def cmd_reboot(s: config.Settings, a) -> int:
    """`reboot [NODE ...]`: the nodes that need it, one at a time, the leader last (reboot.py)."""
    from . import reboot
    resolve_ssh(s)
    names = a.nodes or [n.id for n in s.nodes if not n.planned]
    print("oy-deploy reboot:")
    if not a.dry_run:
        confirm([f"{', '.join(names)}: each that needs a reboot" + (" (--force: each)" if a.force else "")
                 + ", one at a time, the followers first, the leader last (after a handover); the mesh healthy "
                 "(lag 0, every node reachable) before each"], "Reboot?", a.yes)
    done = reboot.reboot(s, a.nodes, a.force, run.Runner(dry_run=a.dry_run, timeout=a.timeout),
                         force_rotation=a.force_rotation)
    if not a.dry_run:
        print(f"rebooted: {', '.join(done) or 'none'}")
    return 0


def cmd_cloudflare(s: config.Settings, a) -> int:
    """`cloudflare`: the tunnel's routes, DNS and Access as [cloudflare] says (what add, remove and rotate do too)."""
    if s.cloudflare is None:
        raise SystemExit("oy-deploy cloudflare: no [cloudflare] in the config")
    from . import addnode
    left = addnode.cloudflare_sync(s, print, a.dry_run)
    return 1 if left else 0


def cmd_relay(s: config.Settings, a) -> int:
    """`relay [NAME...]`: each ingress node's own tunnel and host name (Oy spec 4.1 Relay), its connector, oy.env's
    YO_RELAY_DOMAIN, and the cache rule over the relay hosts."""
    from . import addnode
    if s.relay is None:
        raise SystemExit("oy-deploy relay: no [relay] in the config")
    if a.off:
        if not a.names:
            raise SystemExit("oy-deploy relay --off: name the nodes")
        print(f"oy-deploy relay --off {' '.join(a.names)}:")
        if not a.dry_run:
            confirm([f"{x}: {s.relay.unit} off, YO_RELAY_DOMAIN out of oy.env (its hub's next start names none), then "
                     f"{s.relay.host(s.node(x))} and tunnel {s.relay.tunnel_name(s, s.node(x))} gone at Cloudflare"
                     for x in a.names], "Go?", a.yes)
        addnode.relay_off(s, a.names, a.dry_run, a.timeout)
        return 0
    names = a.names or [n.id for n in s.nodes if n.ingress and not n.planned]
    print(f"oy-deploy relay {' '.join(names)}:")
    if not a.dry_run:
        confirm([f"{x}: tunnel {s.relay.tunnel_name(s, s.node(x))} and {s.relay.host(s.node(x))} at Cloudflare, its "
                 f"connector {s.relay.unit} beside {s.ingress.unit}, YO_RELAY_DOMAIN in oy.env" for x in names]
                + ["the cache rule over the relay hosts", "each hub takes it at its next start (oy-deploy update)"],
                "Go?", a.yes)
    addnode.relay(s, a.names, a.dry_run, a.timeout)
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="oy-deploy", description="Provision, update and watch Oy servers.")
    p.add_argument("--config", help="local config (default: $OY_DEPLOY_CONFIG, ./oy-deploy.toml, "
                                    "~/.config/oy-deploy/config.toml)")
    sub = p.add_subparsers(dest="command", required=True)

    def common(q):
        q.add_argument("--dry-run", action="store_true", help="print every command, run nothing")
        q.add_argument("--plain", action="store_true", help="no TUI: lines on stdout")
        q.add_argument("--timeout", type=float, default=3600, help="seconds per step or wait (default 3600)")

    add = sub.add_parser("add", help="add a node of the network config, complete (or a bare server by flags)")
    add.add_argument("name", nargs="?", help="the node's id in the network config ([[node]]): create or adopt its "
                                            "server, upgrade, tailnet, join, backups, ingress, final check")
    add.add_argument("--yes", action="store_true", help="no confirmation")
    add.add_argument("--no-rotation", action="store_true",
                     help="ingress set up but the connector kept out of rotation (until `rotate NAME on`)")
    add.add_argument("--from", dest="source", help="an existing node: its id or SSH login from the config")
    add.add_argument("--ssh", help="SSH login of the new server, e.g. root@192.0.2.10")
    add.add_argument("--id", help="node id of the new server, hub-0 to hub-1023 (another name: its [[node]] with number)")
    add.add_argument("--zone", help="failure zone of the new server, e.g. eu")
    add.add_argument("--binary", help="the oy binary to install")
    common(add)

    rm = sub.add_parser("remove", help="a node out: rotation, oy remove, hub off, its server deleted at the provider")
    rm.add_argument("name", help="the node's id")
    rm.add_argument("--from", dest="source", help="the member that removes it (default: the first voter)")
    rm.add_argument("--keep-server", action="store_true", help="do not delete the server at the provider")
    rm.add_argument("--yes", action="store_true", help="no confirmation (one that does not answer is asked for all the same)")
    common(rm)

    ro = sub.add_parser("rotate", help="a node's tunnel connector into (after its health check) or out of rotation")
    ro.add_argument("name", help="the node's id")
    ro.add_argument("state", choices=["on", "off"])
    ro.add_argument("--yes", action="store_true", help="no confirmation")
    common(ro)

    pr = sub.add_parser("promote", help="a member a voter (oy grant), optionally taking another's seat (that one a "
                        "learner): never fewer voters, zones kept apart")
    pr.add_argument("name", help="the node's id")
    pr.add_argument("--replace", help="the voter whose seat it takes (made a learner; it stays a member)")
    pr.add_argument("--yes", action="store_true", help="no confirmation")
    common(pr)

    fo = sub.add_parser("found", help="the first node of a new network, keys and settings from a legacy Yo hub")
    fo.add_argument("--legacy", help="SSH login of the legacy hub (read only: keys from its /etc/yo)")
    fo.add_argument("--legacy-etc", default="/etc/yo", help="its key directory (default /etc/yo)")
    fo.add_argument("--ssh", help="SSH login of the new server")
    fo.add_argument("--id", help="node id of the new server, hub-0 to hub-1023 (another name: its [[node]] with number)")
    fo.add_argument("--zone", help="failure zone of the new server")
    fo.add_argument("--binary", help="the oy binary to install")
    common(fo)

    up = sub.add_parser("update", help="rolling update: leave, replace binary, restart, wait healthy")
    up.add_argument("nodes", nargs="*", help="the one node to update")
    up.add_argument("--binary", help="the oy binary to install")
    up.add_argument("--force", action="store_true",
                    help="restart even as the only connector in rotation (it stays in: 502s for the restart's seconds)")
    up.add_argument("--removed-stopped", action="store_true",
                    help="the members removed within Murmur's 23 hours are stopped after their handover: their removals alone do not hold the update (any other reason still does)")
    common(up)

    mu = sub.add_parser("murmur", help="a node's murmur.toml as the config renders it ([murmur] redundancy, parity), "
                        "then a restart; one node per run")
    mu.add_argument("nodes", nargs="*", help="the one node")
    mu.add_argument("--force", action="store_true",
                    help="restart even as the only connector in rotation (it stays in: 502s for the restart's seconds)")
    mu.add_argument("--removed-stopped", action="store_true",
                    help="as for update: removed members stopped after their handover do not hold it")
    common(mu)

    ga = sub.add_parser("grant-apply", help="a node's own authorization (oy grant for its key, name and role) applied "
                        "on that node, then a restart: for [murmur] verify; one node per run")
    ga.add_argument("node", help="the node")
    ga.add_argument("file", help="its authorization (oy grant ... --out FILE)")
    ga.add_argument("--force", action="store_true",
                    help="restart even as the only connector in rotation (it stays in: 502s for the restart's seconds)")
    ga.add_argument("--removed-stopped", action="store_true",
                    help="as for update: removed members stopped after their handover do not hold it")
    common(ga)

    ap = sub.add_parser("apps", help="the apps' sections and keys onto the nodes, then oy reload, one by one")
    ap.add_argument("action", choices=["push"])
    ap.add_argument("nodes", nargs="*", help="node ids (default: every node, in config order)")
    ap.add_argument("--all", action="store_true", help="every node in the config")
    common(ap)

    sv = sub.add_parser("services", help="[services] onto the nodes again (executor, checkout, pins, the runner's unit), "
                        "one by one")
    sv.add_argument("action", choices=["push"])
    sv.add_argument("nodes", nargs="*", help="node ids (default: every node, in config order)")
    sv.add_argument("--all", action="store_true", help="every node in the config")
    common(sv)

    ad = sub.add_parser("admin", help="the admin page on a node, its environments this config's service and each --with "
                        "service (needs /etc/yo/admin.env there)")
    ad.add_argument("nodes", nargs="*", help="node ids")
    ad.add_argument("--all", action="store_true", help="every node of the service, each serving its own page")
    ad.add_argument("--secrets-from", metavar="NODE",
                    help="copy NODE's /etc/yo/admin.env (login, session key, Access) to the others first: one "
                         "session for every node's page (read and written on the nodes, kept in memory only)")
    ad.add_argument("--with", dest="with_", action="append", metavar="CONFIG",
                    help="another service's TOML shown as an environment too (its node on the same server)")
    ad.add_argument("--levels-from", metavar="NODE",
                    help="keep NODE's hourly levels (the page's histories; counts only) for the page: when the admin "
                         "moves to another node")
    ad.add_argument("--stats-key", action="store_true",
                    help="derive oy-node-stats' read key from each environment's service seed (service_seed_command, "
                         "one password manager read each) and write it on every member: the first time, to rotate "
                         "it ([admin] stats_key_version), and to start or end a change ([admin] stats_key_before)")
    common(ad)

    bk = sub.add_parser("backup", help="hourly encrypted backups: install, now, status, fetch, pull")
    bk.add_argument("action", choices=["install", "now", "status", "fetch", "pull"])
    bk.add_argument("nodes", nargs="*", help="node ids (default: every node; fetch: exactly one, none with --offsite)")
    bk.add_argument("--to", help="fetch: an empty local directory for the decrypted backup")
    bk.add_argument("--name", help="fetch: this backup file instead of the latest")
    bk.add_argument("--offsite", action="store_true", help="fetch: from the off-site copy (the mesh's synced state, no node id)")
    bk.add_argument("--json", action="store_true", help="status: JSON")
    bk.add_argument("--max-age", type=float, default=2.0, help="status: hours after which a backup is stale (2)")
    common(bk)

    rs = sub.add_parser("restore", help="a NEW first node (new key, new mesh) from a fetched backup")
    rs.add_argument("--backup", help="the directory `backup fetch` wrote (etc/ and snapshot/)")
    rs.add_argument("--ssh", help="SSH login of the new server")
    rs.add_argument("--id", help="node id of the new server: a new one, never the old node's")
    rs.add_argument("--zone", help="failure zone of the new server")
    rs.add_argument("--binary", help="the oy binary to install")
    common(rs)

    rb = sub.add_parser("reboot", help="the nodes that need a reboot, one at a time: followers first, the leader last "
                        "after a handover, the mesh healthy (lag 0) between them")
    rb.add_argument("nodes", nargs="*", help="node ids (default: every node)")
    rb.add_argument("--force", action="store_true", help="reboot each named node, needed or not")
    rb.add_argument("--force-rotation", action="store_true",
                    help="reboot a node even as the only connector in rotation (it stays in: 502s while it reboots)")
    rb.add_argument("--yes", action="store_true", help="no confirmation")
    common(rb)

    cf = sub.add_parser("cloudflare", help="the tunnel's routes, DNS and Access as [cloudflare] says (add, remove and "
                        "rotate do it too)")
    common(cf)

    rl = sub.add_parser("relay", help="each ingress node's own tunnel and host name (Oy spec 4.1 Relay) at Cloudflare, "
                        "its connector beside the main one, YO_RELAY_DOMAIN; the hubs take it at their next start")
    rl.add_argument("names", nargs="*", help="the nodes (default: every ingress node)")
    rl.add_argument("--off", action="store_true", help="the way back for the nodes named: connector, oy.env line, "
                    "host name and tunnel gone")
    rl.add_argument("--yes", action="store_true", help="no confirmation")
    common(rl)

    st = sub.add_parser("status", help="table of nodes: reachable, ping, Raft role, sync lag, oy version, rotation, "
                        "monthly price")
    st.add_argument("--json", action="store_true")
    st.add_argument("--watch", action="store_true", help="refresh in the TUI")
    st.add_argument("--plain", action="store_true", help=argparse.SUPPRESS)
    st.set_defaults(dry_run=False)

    local.add_parser(sub)
    return p


# Tools oy-deploy brings along when the system has none (age for `backup pull`/`fetch`): first on PATH, as the
# oy-backup-pull unit has it.
BUNDLED = Path.home() / ".local/share/oy-deploy/bin"


def bundled_path(env: dict) -> None:
    if BUNDLED.is_dir() and str(BUNDLED) not in env.get("PATH", "").split(os.pathsep):
        env["PATH"] = str(BUNDLED) + os.pathsep + env.get("PATH", "")


def main(argv: list[str] | None = None) -> int:
    bundled_path(os.environ)
    a = parser().parse_args(argv)
    if a.command == "local":  # this machine only: no network config
        return local.main(a)
    s = config.load(a.config)
    try:
        return {"add": cmd_add, "remove": cmd_remove, "rotate": cmd_rotate, "promote": cmd_promote, "found": cmd_found,
                "update": cmd_update, "murmur": cmd_murmur, "grant-apply": cmd_grant_apply, "apps": cmd_apps, "services": cmd_services,
                "admin": cmd_admin, "backup": cmd_backup, "restore": cmd_restore, "status": cmd_status,
                "reboot": cmd_reboot, "cloudflare": cmd_cloudflare, "relay": cmd_relay}[a.command](s, a)
    except run.Failed as e:
        print(f"oy-deploy: failed: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
