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

import getpass
import hashlib
import os
import subprocess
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
               f"backups: {'to ' + s.backup.remote if s.backup else 'none'}"]
        if s.services:
            names = ", ".join(p.name for p in s.services.loaded) or "none"
            out.append(f"services: {names} ({s.services.head[:7]})")
        if n.ingress and s.ingress:
            ig = s.ingress
            out.append(f"ingress: {ig.mode} tunnel connector ({ig.unit}) after the health check"
                       + (f"; ports {', '.join(map(str, ig.forward))} passed to {ig.forward_to}" if ig.forward else "")
                       + ("" if self.rotation else "; OUT of rotation until `rotate " + n.id + " on`"))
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
        return self.n


def snippet(n: config.Node) -> str:
    keys = ["id", "zone", "role", "provider", "region", "plan", "ssh", "mesh", "reboot", "ingress"]
    out = ["[[node]]"]
    for k in keys:
        v = getattr(n, k)
        if v in ("", False, None) or (k == "role" and v == "voter"):
            continue
        out.append(f"{k} = {config.toml_value(v)}")
    return "\n".join(out) + "\n"


def removal(s: config.Settings, name: str, source: str | None, dry_run: bool, timeout: float, log=print,
            observer=None, delete_server: bool = True) -> None:
    """Every step safe to repeat; a failed one does not stop the others, except the member removal: without it the
    server is not deleted (a member that vanishes costs the mesh a vote). Raises `run.Failed` naming what is left; a
    re-run of `remove` finishes it."""
    n = s.node(name)
    src = source_of(s, n, source)
    reachable = True
    if n.provider and n.ssh in ("", "auto"):
        found = provider.Vultr(s.providers[n.provider], log=log, dry_run=dry_run).find(n.id)
        if found:
            n.ssh = f"root@{found.ip}"
        else:
            reachable = False
            log(f"{n.id}: no server at {n.provider} any more: nothing to stop on it")
    r = run.Runner(dry_run=dry_run, timeout=timeout, observer=observer, out=log)
    member = steps.member_out(src, n).title
    left: list[str] = []
    for st in steps.remove_plan(s, src, n, reachable=reachable):
        try:
            r.run([st])
        except run.Failed:
            left.append(f"{st.title} ({st.node.id})")
            if st.title == member:
                break
    if delete_server and n.provider:
        api = provider.Vultr(s.providers[n.provider], log=log, dry_run=dry_run)
        gone = f"server {api.label(n.id)} deleted at {n.provider}"
        if left and left[-1].startswith(member):
            left.append(gone + " (once it is no member)")
        else:
            try:
                log(f"{api.label(n.id)}: " + ("deleted" if api.delete(n.id) else "no such server"))
            except (Exception, SystemExit) as e:  # the API refused (token, IP list): the rest is done
                log(f"{api.label(n.id)}: not deleted: {e}")
                left.append(gone)
    if left:
        raise run.Failed(f"{n.id} not removed completely; left: " + "; ".join(left)
                         + f". Repeat `oy-deploy remove {n.id}`: it continues where this stopped.")


def rotate(s: config.Settings, name: str, on: bool, dry_run: bool, timeout: float, log=print, observer=None) -> None:
    """A node's tunnel connector into rotation (after its health check) or out of it (the operator's marker)."""
    n = s.node(name)
    if not (n.ingress and s.ingress):
        raise SystemExit(f"oy-deploy rotate: {name} has no ingress")
    if n.provider and n.ssh in ("", "auto"):
        resolve(s)
    run.Runner(dry_run=dry_run, timeout=timeout, observer=observer, out=log).run(
        [steps.rotation(s, n, on), steps.final_check(s, n)])


def resolve(s: config.Settings) -> None:
    """`ssh = "auto"` of a provider's node: root at the address the provider gives it now (one API call per provider)."""
    for n in s.nodes:
        if n.provider and n.ssh in ("", "auto") and not n.planned:
            found = provider.Vultr(s.providers[n.provider]).find(n.id)
            n.ssh = f"root@{found.ip}" if found else ""
