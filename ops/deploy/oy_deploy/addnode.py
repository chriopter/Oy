"""`oy-deploy add NAME`: one node of the network config, complete, from nothing (or from a server reached by SSH).

1. preflight here: the binary and its checksum, the operator key, the Tailscale auth key, the tunnel token, the
   operator's SSH keys (all held in memory; nothing secret written on this machine)
2. the server: created at the provider with cloud-init (found again by its label on a re-run), or adopted by SSH
3. stage 1 on it: base, everything upgraded (a reboot if asked for), Tailscale; then its mesh address is known
4. stage 2: the learner guard, the hub's files and keys from the source node, the join, sync, media, backups, ingress
   (the connector only after the health check), the final check

Every step is idempotent: after a failure, fix the cause and run the same command again.
"""

from __future__ import annotations

import dataclasses
import getpass
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

from . import config, provider, run, steps

AUTH_KEY_ENV = ("OY_DEPLOY_TS_AUTHKEY", "TS_AUTHKEY")


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def first_line(command: list, what: str) -> str:
    r = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise SystemExit(f"oy-deploy: {what}: {command[0]} exit {r.returncode}")
    return (r.stdout.strip().splitlines() or [""])[0].strip()


def tunnel_token(ig: config.Ingress) -> str:
    """The tunnel's connector token from `token_command` (e.g. a 1Password environment: NAME=VALUE lines)."""
    import base64
    r = subprocess.run(ig.token_command, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise SystemExit(f"oy-deploy: [ingress] token_command: exit {r.returncode}")
    value = r.stdout.strip()
    if ig.token_var:
        found = [line.split("=", 1)[1] for line in r.stdout.splitlines() if line.startswith(ig.token_var + "=")]
        if not found:
            raise SystemExit(f"oy-deploy: [ingress] token_command prints no {ig.token_var}")
        value = found[0].strip().strip('"').strip("'")
    if ig.token_base64:
        value = base64.b64decode(value).decode().strip()
    if len(value) < 40:
        raise SystemExit("oy-deploy: [ingress] the tunnel token looks wrong (too short)")
    return value


def source_of(s: config.Settings, n: config.Node, name: str | None) -> config.Node:
    if name:
        return s.node(name)
    for p in s.nodes:
        if p.id != n.id and not p.planned and p.role == "voter":
            return p
    raise SystemExit("oy-deploy add: no existing voter to join through (--from)")


class Add:
    """The add of one node; `log` and `observer` are the CLI's printer or the TUI's."""

    def __init__(self, s: config.Settings, name: str, source: str | None = None, binary: str | None = None,
                 dry_run: bool = False, timeout: float = 3600, observer=None, log=print, rotation: bool = True):
        self.s, self.dry_run, self.timeout, self.log = s, dry_run, timeout, log
        self.rotation = rotation
        self.n = s.node(name)
        if not self.n.provider and self.n.ssh in ("", "auto"):
            raise SystemExit(f"oy-deploy add: {name}: neither a provider's server nor an SSH login")
        self.src = source_of(s, self.n, source)
        self.binary = binary or s.binary
        self.observer = observer
        self.secrets: dict[str, str] = {}
        self.server: provider.Server | None = None

    # --- what it will do, for the confirmation ---
    def summary(self) -> list[str]:
        n, s = self.n, self.s
        where = (f"a new {n.plan} server at {n.provider} {n.region} (label {s.providers[n.provider].label_prefix}{n.id}, "
                 f"tags {', '.join(s.providers[n.provider].tags)})" if n.provider else f"the server at {n.ssh} (adopted)")
        out = [f"{n.id} ({n.zone}) as a {n.role}, through {self.src.id}, on {where}",
               f"oy: {self.binary}" + (f" (sha256 {s.binary_sha256[:12]}…)" if s.binary_sha256 else " (no pinned checksum)"),
               "tailnet: " + ("yes" + (f", tags {s.tailscale_tags}" if s.tailscale_tags else "") if s.tailscale else "no (public mesh addresses)"),
               f"backups: {('off site only, ' + s.backup.offsite) if s.backup and s.backup.none else ('to ' + s.backup.remote) if s.backup else 'none'}"]
        if s.services:
            names = ", ".join(s.services.services) or "none"
            out.append(f"services: {names} ({s.services.head[:7]})")
        if n.ingress and s.ingress:
            ig = s.ingress
            out.append(f"ingress: {ig.mode} tunnel connector ({ig.unit}) after the health check"
                       + (f"; ports {', '.join(map(str, ig.forward))} passed to {ig.forward_to}" if ig.forward else "")
                       + ("" if self.rotation else "; OUT of rotation until `rotate " + n.id + " on`"))
            if s.cloudflare and ig.mode == "token":
                out.append(f"cloudflare: tunnel {s.cloudflare.tunnel}'s routes, DNS and Access as configured")
        return out

    # --- 1. preflight: everything from the operator's side before anything is created ---
    def preflight(self) -> None:
        s, n = self.s, self.n
        if not self.dry_run and not Path(self.binary).is_file():
            raise SystemExit(f"oy-deploy add: binary {self.binary}: not found")
        if not self.dry_run and s.binary_sha256:
            got = sha256(self.binary)
            if got != s.binary_sha256:
                raise SystemExit(f"oy-deploy add: {self.binary}: sha256 {got}, the config pins {s.binary_sha256}")
            self.log(f"binary: sha256 ok ({got[:12]}…)")
        if self.dry_run:
            return
        self.number_free()
        local = s.local_binary or s.binary
        if not Path(local).is_file():
            raise SystemExit(f"oy-deploy: {local}: no oy here to sign the join authorization (local_binary)")
        from .cli import operator_key
        self.secrets["operator-key"] = operator_key(s) or getpass.getpass("Operator key (from the password manager): ")
        self.log("operator key: read (in memory)")
        if s.tailscale:
            key = next((os.environ[k] for k in AUTH_KEY_ENV if os.environ.get(k)), None)
            if not key and s.tailscale_auth_key_command:
                key = first_line(s.tailscale_auth_key_command, "tailscale_auth_key_command")
            self.secrets["tailscale-auth-key"] = key or getpass.getpass("Tailscale auth key (pre-approved): ")
            self.log("tailscale auth key: read (in memory)")
        if s.backup and s.backup.offsite:  # the off-site remote's rclone.conf, as `backup install` reads it
            from . import offsite
            try:
                self.secrets[steps.OFFSITE_CONF] = offsite.conf(s.backup)
            except offsite.Failed as e:
                raise SystemExit(f"oy-deploy add: {e}") from None
            self.log("off-site backup credentials: read (in memory)")
        if n.ingress and s.ingress and s.ingress.mode == "token":
            self.secrets["tunnel-token"] = tunnel_token(s.ingress)
            self.log("tunnel token: read (in memory)")

    def number_free(self) -> None:
        free_number(self.s, self.src, self.n, self.log)

    # --- 2. the server ---
    def provision(self) -> None:
        n, s = self.n, self.s
        if not n.provider:
            return
        p = s.providers[n.provider]
        keys = [] if self.dry_run else [k for k in subprocess.run(
            s.ssh_keys_command, capture_output=True, text=True, timeout=30).stdout.splitlines() if k.strip()]
        if not keys and not self.dry_run:
            raise SystemExit("oy-deploy add: no SSH public keys from ssh_keys_command (the agent)")
        api = provider.Vultr(p, log=self.log, dry_run=self.dry_run)
        self.server = api.create(n.id, n.region, n.plan, provider.cloud_init(keys, s.swap_mb))
        self.log(f"{self.server.label}: {self.server.ip} {self.server.ipv6} ({self.server.status})")
        if n.ssh in ("", "auto"):
            n.ssh = f"root@{self.server.ip}"

    def runner(self) -> run.Runner:
        return run.Runner(self.secrets, dry_run=self.dry_run, timeout=self.timeout, voters=self.s.voters,
                          observer=self.observer, out=self.log)

    # --- 3, 4 ---
    def stage1(self) -> list[steps.Step]:
        s, n = self.s, self.n
        wait_ssh = [] if self.dry_run or not n.provider else [steps.Step("base", "SSH answers", n, wait="ssh")]
        return wait_ssh + steps.base(s, n) + steps.os_upgrade(n) + steps.tailscale(s, n) + steps.tailscale_ip(s, n)

    def mesh_address(self, r: run.Runner) -> None:
        s, n = self.s, self.n
        if s.tailscale:
            host = r.values.get("tailscale-ip", "<tailnet address>")
        elif self.server:
            host = self.server.ip
        else:
            host = n.ssh.split("@", 1)[-1]
        n.mesh = f"{host}:{s.mesh_port}"
        n.mesh_listen = n.mesh

    def stage2(self) -> list[steps.Step]:
        s, n, src = self.s, self.n, self.src
        peers = [p for p in s.nodes if p.id != n.id and not p.planned] + [n]
        plan: list[steps.Step] = []
        plan += steps.node_files_from(s, src, n, peers, self.binary)
        plan += steps.keys(src, n) + steps.app_keys(s, src, n) + steps.server_files(s, src, n)
        if not s.tailscale:
            host = steps.q(n.mesh.rsplit(":", 1)[0])
            plan += [steps.Step("join", f"firewall on {p.id}: mesh port from {n.id}", p,
                                f"if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow proto tcp "
                                f"from {host} to any port {s.mesh_port}; fi\n")
                     for p in s.nodes if p.id != n.id and not p.planned]
        join = steps.join(s, src, n)
        # the role is checked as soon as the node is online, before it syncs and before any traffic reaches it
        at = next(i for i, st in enumerate(join) if st.wait == "online") + 1
        plan += join[:at] + [steps.role_check(n)] + join[at:]
        plan += steps.backup_plan(s, n) if s.backup else []
        if n.ingress and s.ingress:
            to = s.node(s.ingress.forward_to) if s.ingress.forward_to else None
            plan += steps.ingress_plan(s, n, to, rotate=self.rotation)
        plan.append(steps.final_check(s, n))
        return steps.copies_no_data_dir(plan, n)

    def run(self) -> config.Node:
        self.preflight()
        r = self.runner()
        self.provision()
        r.run(self.stage1())
        self.mesh_address(r)
        self.log(f"{self.n.id}: mesh address {self.n.mesh}")
        r.run(self.stage2())
        if self.s.cloudflare and self.n.ingress and self.s.ingress and self.s.ingress.mode == "token":
            left = cloudflare_sync(self.s, self.log, self.dry_run)
            if left:
                raise run.Failed(f"{self.n.id} is in the mesh; left: " + "; ".join(left)
                                 + f". Repeat `oy-deploy add {self.n.id}` (every step is idempotent)")
        if self.s.relay and self.n.ingress:  # its own tunnel and host name (Oy spec 4.1 Relay), the hub's at its next start
            try:
                relay(self.s, [self.n.id], self.dry_run, self.timeout, self.log)
            except run.Failed as e:
                raise run.Failed(f"{self.n.id} is in the mesh; its relay left ({e}): `oy-deploy relay {self.n.id}`")
        return self.n


def free_number(s: config.Settings, src: config.Node, n: config.Node, log=print) -> None:
    """The new node's number is none the mesh gave out before (`oy status` `numbers` at the node it joins through,
    Oy 0.7.6 on): a number is a node's for good."""
    named = not config.HUB_N.fullmatch(n.id)
    if src.planned:
        if named:
            raise SystemExit(f"oy-deploy add: {n.id}: through {src.id}, a node not there yet: a node of a free name "
                             "joins through a running member, whose numbers are checked first")
        return
    try:
        r = subprocess.run(run.argv(src, steps.mesh_cmd(src, "status", "--json") + "\n"), capture_output=True,
                           text=True, timeout=60, check=False)
        status = json.loads(r.stdout) if r.returncode == 0 else {}
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        status = {}
    numbers = status.get("numbers") if isinstance(status, dict) else None
    if not isinstance(numbers, list):
        if named:  # a free name needs a mesh that takes it (Oy 0.7.6 on every member) and a checked number
            raise SystemExit(f"oy-deploy add: {n.id}: no numbers from {src.id} (`oy status`: an Oy before 0.7.6, "
                             "or no answer): a node of a free name joins only a mesh of 0.7.6 or later")
        log(f"number {n.tag}: not checked ({src.id} names no numbers: an Oy before 0.7.6, or no answer)")
        return
    if named and not status.get("members"):
        raise SystemExit(f"oy-deploy add: {n.id}: no members from {src.id} (`oy status`): not checked, not added")
    members = {m.get("id"): m.get("member_id") for m in status.get("members", []) if not m.get("retired")}
    claimed = {x.get("member") for x in numbers}
    older = sorted(name for name, member in members.items() if member not in claimed and name != n.id)
    if named and older:  # its services would name a message of it hub-<number> there (Oy before 0.7.6)
        raise SystemExit(f"oy-deploy add: {n.id}: {', '.join(older)} claimed no number (an Oy before 0.7.6): "
                         "update every member first, then add a node of a free name")
    held = next((x for x in numbers if x.get("number") == n.tag), None)
    if held is not None:
        # Its own again (an add repeated after the join): the same name, as the member that holds it now.
        if not (held.get("node") == n.id and held.get("member") and members.get(n.id) == held.get("member")):
            raise SystemExit(f"oy-deploy add: number {n.tag} is {held.get('node')}'s in the mesh (for good): give "
                             f"{n.id} another, e.g. number = "
                             f"{config.next_number([x['number'] for x in numbers] + [m.tag for m in s.nodes])}")
    log(f"number {n.tag}: free in the mesh")



def snippet(n: config.Node, defaults: dict | None = None) -> str:
    defaults = defaults or {}
    keys = ["id", "number", "zone", "role", "provider", "region", "plan", "ssh", "mesh", "mesh_listen", "ingress"]
    out = ["[[node]]"]
    for k in dict.fromkeys([*keys, *defaults]):
        v = getattr(n, k)
        if k in defaults:
            if v == defaults[k]:
                continue
        elif (k != "number" and v in ("", False)) or v is None or (k == "role" and v == "voter"):
            continue
        out.append(f"{k} = {config.toml_value(v)}")
    return "\n".join(out) + "\n"


LEAD_POLL = 2  # between two looks for who leads


def leader_of(s: config.Settings, n: config.Node, name: str | None, r: run.Runner) -> config.Node:
    """Who removes `n`: `name` (--from), else the voter that leads, whose own connection `n` hands over by (its `oy` refuses
    at another); none found (it does not answer, or says nothing of it): the first voter, whose `oy` says what is wrong."""
    if not name:
        for p in s.nodes:
            if p.id != n.id and not p.planned and p.role == "voter":
                try:
                    r.run([steps.leads(p)])
                except run.Failed:
                    continue
                if r.values["leads"] == "leader":
                    return p
    return source_of(s, n, name)


def look(s: config.Settings, n: config.Node, source: str | None, reachable: bool, r: run.Runner) -> config.Node:
    """`leader_of`, once `n` itself, if it leads, handed that on."""
    if reachable:
        try:
            r.run([steps.hands_over_the_lead(n)])
        except run.Failed:  # it does not answer: it does not lead for long
            pass
    return leader_of(s, n, source, r)


def by_the_leader(s: config.Settings, n: config.Node, st: steps.Step, source: str | None, reachable: bool,
                  accept_loss: bool, r: run.Runner) -> None:
    """The remove `st`; where another leads by then, at that one: looked for again, 5 times in all."""
    for again in range(5):
        try:
            return r.run([st])
        except run.Failed as e:
            if source or "leads the mesh" not in str(e) or again == 4:
                raise
        time.sleep(LEAD_POLL)
        st = steps.member_out(look(s, n, source, reachable, r), n, accept_loss)


def away(s: config.Settings, name: str, source: str | None, timeout: float, observer=None) -> str:
    """What the operator is asked before `name` goes: "" while its hub answers the others; or, no member any more, answers
    or has said that it handed over."""
    n = s.node(name)
    r = run.Runner(timeout=timeout, observer=observer)
    r.run([steps.member_away(leader_of(s, n, source, r), n)])
    if r.values["away"] != "gone":
        return steps.away_sentence(n) if r.values["away"] else ""
    if n.provider and n.ssh in ("", "auto"):
        found = provider.Vultr(s.providers[n.provider], log=lambda _: None).find(n.id)
        if not found:
            return ""  # no server, nothing to stop or to lose
        n = dataclasses.replace(n, ssh=f"root@{found.ip}")
    try:
        r.run([steps.is_through(n)])
    except run.Failed:  # the server does not answer
        return steps.not_through_sentence(n, "its server does not answer")
    return steps.not_through_sentence(n, r.values["through"]) if r.values["through"] else ""


def server_silent(n: config.Node, r: run.Runner) -> bool:
    """Whether nothing on `n`'s server answers, asked anew: a wait that broke off does not say so."""
    try:
        r.run([steps.is_through(n)])
    except run.Failed:
        return True
    return False


def removal(s: config.Settings, name: str, source: str | None, dry_run: bool, timeout: float, log=print,
            observer=None, delete_server: bool = True, accept_loss: bool = False) -> None:
    """Every step safe to repeat; a failed one does not stop the others, except the member removal: without it the
    server is not deleted (a member that vanishes costs the mesh a vote). `accept_loss`: the operator said that what
    only a node that does not answer holds may be lost (`away`). Raises `run.Failed` naming what is left; a
    re-run of `remove` finishes it."""
    n = s.node(name)
    src = source_of(s, n, source)
    reachable, found = True, None
    if n.provider and n.ssh in ("", "auto"):
        found = provider.Vultr(s.providers[n.provider], log=log, dry_run=dry_run).find(n.id)
        if found:
            n.ssh = f"root@{found.ip}"
        else:
            reachable = False
            log(f"{n.id}: no server at {n.provider} any more: nothing to stop on it")
    connector = s.cloudflare is not None and n.ingress and s.ingress is not None and s.ingress.mode == "token"
    who = node_connector(s, n, found, dry_run) if connector and reachable else None  # before its connector stops
    r = run.Runner(dry_run=dry_run, timeout=timeout, observer=observer, out=log)
    if not dry_run:
        src = look(s, n, source, reachable, r)
    member = steps.member_out(src, n).title
    voter = steps.voter_gone(src, n).title
    handed = steps.handed_over(n).title
    stop_on = (member, voter, handed)
    left: list[str] = []
    handing_over = False
    for st in steps.remove_plan(s, src, n, reachable=reachable, accept_loss=accept_loss):
        try:
            if st.title == member:
                by_the_leader(s, n, st, source, reachable, accept_loss, r)
            else:
                r.run([st])
        except run.Failed as e:
            left.append(f"{st.title} ({st.node.id}): {e}" if st.title in stop_on else f"{st.title} ({st.node.id})")
            # Only where its server does not answer, as the operator said, there is nothing to wait for.
            silent = st.title == handed and accept_loss and "refused: " not in str(e) and server_silent(n, r)
            if st.title in stop_on and not silent:
                handing_over = st.title == handed
                break
    member_left = bool(left) and left[-1].startswith(member)
    voter_left = bool(left) and left[-1].startswith(voter)
    connector_left = None
    if connector:
        left += cloudflare_sync(s, log, dry_run)
        connector_left = connector_cleanup(s, n, who, log, dry_run) if who else None
        left += [connector_left] if connector_left else []
    if s.relay and n.ingress:
        relay_left = relay_gone(s, n, log, dry_run)
        left += [relay_left] if relay_left else []
        connector_left = connector_left or relay_left
    if delete_server and n.provider:
        api = provider.Vultr(s.providers[n.provider], log=log, dry_run=dry_run)
        gone = f"server {api.label(n.id)} deleted at {n.provider}"
        if member_left:
            left.append(gone + " (once it is no member)")
        elif voter_left:
            left.append(gone + " (once it is no voter any more)")
        elif handing_over:
            left.append(gone + " (once it has handed over)")
        elif connector_left:  # kept: a re-run reads its connector there again
            left.append(gone + " (once its connector is cleaned up)")
        else:
            try:
                log(f"{api.label(n.id)}: " + ("deleted" if api.delete(n.id) else "no such server"))
            except (Exception, SystemExit) as e:  # the API refused (token, IP list): the rest is done
                log(f"{api.label(n.id)}: not deleted: {e}")
                left.append(gone)
            else:
                if s.tailscale:  # the server's device goes with it (an adopted or kept server keeps its own)
                    from . import tailnet
                    try:
                        tailnet.remove_device(s, n, log=log, dry_run=dry_run)
                    except tailnet.api.Failed as e:
                        log(f"{n.id}: device not deleted from the tailnet: {e}")
                        left.append(f"{n.id}'s device deleted from the tailnet")
    if left:
        raise run.Failed(f"{n.id} not removed completely; left: " + "; ".join(left)
                         + f". Repeat `oy-deploy remove {n.id}`: it continues where this stopped.")


def rotate(s: config.Settings, name: str, on: bool, dry_run: bool, timeout: float, log=print, observer=None) -> None:
    """A node's tunnel connector into rotation (after its health check) or out of it (the operator's marker); then
    Cloudflare's side as the config says, and out of rotation its connector's connections there gone."""
    n = s.node(name)
    if not (n.ingress and s.ingress):
        raise SystemExit(f"oy-deploy rotate: {name} has no ingress")
    if n.provider and n.ssh in ("", "auto"):
        resolve(s)
    cloudflare = s.cloudflare is not None and s.ingress.mode == "token"
    who = node_connector(s, n, None, dry_run) if cloudflare and not on else None  # before it stops
    run.Runner(dry_run=dry_run, timeout=timeout, observer=observer, out=log).run(
        [steps.rotation(s, n, on), steps.final_check(s, n)])
    if cloudflare:
        left = cloudflare_sync(s, log, dry_run)
        cleanup = connector_cleanup(s, n, who, log, dry_run) if who else None
        left += [cleanup] if cleanup else []
        if left:
            raise run.Failed(f"{n.id} is {'in' if on else 'out of'} rotation; left: " + "; ".join(left))


def connector_script(unit: str) -> str:
    """On the node: its connector's id (the last cloudflared start's, from the journal) on the first line, then its
    global addresses (those it reaches Cloudflare from), one per line."""
    return (f"journalctl -u {steps.q(unit)} -o cat --no-pager 2>/dev/null"
            " | sed -n 's/.*Generated Connector ID: \\([0-9a-f-]*\\).*/\\1/p' | tail -1 | grep . || echo -\n"
            "ip -o addr show scope global | awk '{print $4}' | cut -d/ -f1\n")


def node_connector(s: config.Settings, n: config.Node, server: provider.Server | None,
                   dry_run: bool) -> tuple[str, set[str]]:
    """The node's connector at Cloudflare: its id (read on the node; "" if unknown) and the addresses it may connect
    from (its SSH host if that is an address, its server's at the provider, and what the node has). Not read in a dry
    run."""
    import ipaddress
    addresses = {a for a in (server.ip, server.ipv6) if a} if server else set()
    host = n.ssh.rsplit("@", 1)[-1].strip("[]")
    try:
        ipaddress.ip_address(host)
        addresses.add(host)
    except ValueError:
        pass
    connector = ""
    if not dry_run and n.ssh not in ("", "auto"):
        try:
            r = subprocess.run(run.argv(n, connector_script(s.ingress.unit)), capture_output=True, text=True,
                               timeout=30)
            lines = [line.strip() for line in r.stdout.splitlines() if line.strip()] if r.returncode == 0 else []
        except subprocess.TimeoutExpired:
            lines = []
        if lines:
            connector = "" if lines[0] == "-" else lines[0]
            addresses |= set(lines[1:])
    return connector, addresses


def cloudflare_sync(s: config.Settings, log, dry_run: bool) -> list[str]:
    """Cloudflare's side (cloudflare.py): Access, the routes and DNS as the config says. What failed, for the caller's
    "left" (the node's own steps are done)."""
    from . import api, cloudflare
    try:
        cloudflare.Client(s.cloudflare, log=log, dry_run=dry_run).sync()
    except api.Failed as e:
        log(f"cloudflare: {e}")
        return ["Cloudflare's Access, routes and DNS"]
    return []


def connector_cleanup(s: config.Settings, n: config.Node, who: tuple[str, set[str]], log, dry_run: bool) -> str | None:
    """The node's connector cleaned up at Cloudflare (its connector stopped on the node first); what is left, or None."""
    from . import api, cloudflare
    try:
        cloudflare.Client(s.cloudflare, log=log, dry_run=dry_run).connector_gone(n.id, *who)
    except api.Failed as e:
        log(f"cloudflare: {e}")
        return f"{n.id}'s connector cleaned up at Cloudflare"
    return None


def relay_hosts(s: config.Settings, without: str | None = None) -> list[str]:
    """The relay host of every ingress node of the config (not planned; `without` left out): the cache rule's."""
    return [s.relay.host(n) for n in s.nodes if n.ingress and not n.planned and n.id != without]


def relay(s: config.Settings, names: list[str], dry_run: bool, timeout: float, log=print, observer=None) -> None:
    """`oy-deploy relay [NAME...]` (Oy spec 4.1 Relay): for each ingress node named (default all), its own tunnel,
    route and host name at Cloudflare, then on the node its connector (with the main one) and `YO_RELAY_DOMAIN` in
    oy.env; last the cache rule over every relay host. The hubs take the domain at their next start (oy-deploy update)
    and name a node's host only once it answers as that node: safe before, during and after. Safe to repeat."""
    from . import api, cloudflare
    if s.relay is None:
        raise SystemExit("oy-deploy relay: no [relay] in the config")
    nodes = [s.node(x) for x in names] if names else [n for n in s.nodes if n.ingress and not n.planned]
    for n in nodes:
        if not n.ingress:
            raise SystemExit(f"oy-deploy relay: {n.id} has no ingress")
    if any(n.provider and n.ssh in ("", "auto") for n in nodes):
        resolve(s)
    client = cloudflare.Client(s.cloudflare, log=log, dry_run=dry_run)
    runner = run.Runner(dry_run=dry_run, timeout=timeout, observer=observer, out=log)
    for n in nodes:
        host, tunnel = s.relay.host(n), s.relay.tunnel_name(s, n)
        try:
            token = client.relay(tunnel, host, f"http://{n.listen}")
        except api.Failed as e:
            raise run.Failed(f"{n.id}: its relay at Cloudflare: {e}") from None
        runner.secrets["relay-token"] = token or "<the tunnel's token, once made>"
        runner.run(steps.relay_plan(s, n))
    try:
        # Every ingress node's host, and those just made (a node `add` brings in while still planned).
        client.relay_cache(list(dict.fromkeys(relay_hosts(s) + [s.relay.host(n) for n in nodes])))
    except api.Failed as e:
        raise run.Failed(f"the relay hosts' cache rule (the token needs Zone Cache Rules Edit): {e}") from None


def relay_off(s: config.Settings, names: list[str], dry_run: bool, timeout: float, log=print, observer=None) -> None:
    """`oy-deploy relay --off NODE...`: the way back, node by node. On the node its relay connector, token and oy.env
    line off (the hub names none from its next start; the others stop naming it within a minute, once its host no
    longer answers); then at Cloudflare its host name and tunnel gone, and its host out of the cache rule."""
    if s.relay is None:
        raise SystemExit("oy-deploy relay: no [relay] in the config")
    if not names:
        raise SystemExit("oy-deploy relay --off: name the nodes")
    nodes = [s.node(x) for x in names]
    if any(n.provider and n.ssh in ("", "auto") for n in nodes):
        resolve(s)
    runner = run.Runner(dry_run=dry_run, timeout=timeout, observer=observer, out=log)
    left = []
    for n in nodes:
        runner.run([steps.relay_off(s, n)])
        gone = relay_gone(s, n, log, dry_run)
        left += [gone] if gone else []
    if left:
        raise run.Failed("left: " + "; ".join(left) + ". Repeat `oy-deploy relay --off`: it continues from there.")


def relay_gone(s: config.Settings, n: config.Node, log, dry_run: bool) -> str | None:
    """The node's relay at Cloudflare gone (its connector stopped on the node first, remove_plan): its host name, its
    tunnel, its host out of the cache rule. What is left, or None."""
    from . import api, cloudflare
    client = cloudflare.Client(s.cloudflare, log=log, dry_run=dry_run)
    try:
        client.relay_gone(s.relay.tunnel_name(s, n), s.relay.host(n))
        # The others' hosts stay in the cache rule; this one's goes (a node turned off, or removed).
        client.relay_cache([h for h in relay_hosts(s) if h != s.relay.host(n)])
    except api.Failed as e:
        log(f"cloudflare: {e}")
        return f"{n.id}'s relay tunnel and host name gone at Cloudflare"
    return None


def resolve(s: config.Settings) -> None:
    """`ssh = "auto"` of a provider's node: root at the address the provider gives it now (one API call per provider)."""
    for n in s.nodes:
        if n.provider and n.ssh in ("", "auto") and not n.planned:
            found = provider.Vultr(s.providers[n.provider]).find(n.id)
            n.ssh = f"root@{found.ip}" if found else ""
