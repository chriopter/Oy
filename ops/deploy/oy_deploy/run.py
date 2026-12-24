"""Runs a plan: each step over SSH (or locally for the dev cluster), or printed with --dry-run."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import time
import urllib.request
from pathlib import Path

from .config import Node
from .steps import Step, status_script

SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
       "-o", "ControlMaster=auto", "-o", "ControlPath=~/.ssh/oy-deploy-%C", "-o", "ControlPersist=120"]
# A rehearsal's own SSH config (its known_hosts apart from the operator's): $OY_DEPLOY_SSH_CONFIG.
if os.environ.get("OY_DEPLOY_SSH_CONFIG"):
    SSH[1:1] = ["-F", os.environ["OY_DEPLOY_SSH_CONFIG"]]


class Failed(Exception):
    pass


# A node that was online may give no answer this long while it catches up; then the run stops.
SILENT_S = 300.0


def git_archive(spec: str) -> bytes:
    """`CHECKOUT@COMMIT`: that commit of the checkout as a tar archive (`git archive`), for `tar -x -C DEST` on a
    node. Exactly the commit the pins name: nothing of the working tree (changes, untracked or ignored files)."""
    checkout, _, commit = spec.rpartition("@")
    r = subprocess.run(["git", "-C", checkout, "archive", "--format=tar", commit], capture_output=True, timeout=300)
    if r.returncode != 0:
        raise Failed(f"git archive {commit} in {checkout}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


# A download (a services executor): at most this large, this long.
DOWNLOAD_MAX = 256 * 1024 * 1024
DOWNLOAD_TIMEOUT = 300


def download(url: str, sha256: str) -> bytes:
    """`url` (https), its body only if its SHA-256 is `sha256`: nothing else goes to a node."""
    if not url.startswith("https://"):
        raise Failed(f"download {url}: https only")
    try:
        with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT) as r:
            body = r.read(DOWNLOAD_MAX + 1)
    except OSError as e:
        raise Failed(f"download {url}: {e}") from None
    if len(body) > DOWNLOAD_MAX:
        raise Failed(f"download {url}: larger than {DOWNLOAD_MAX} bytes")
    got = hashlib.sha256(body).hexdigest()
    if got != sha256:
        raise Failed(f"download {url}: sha256 {got}, the config pins {sha256}")
    return body


def argv(n: Node, script: str) -> list[str]:
    if n.ssh == "local":
        return ["bash", "-c", "set -eu\n" + script]
    remote = ("sudo -n " if n.sudo else "") + "bash -c " + shlex.quote("set -eu\n" + script)
    return SSH + [n.ssh, remote]


class Printer:
    """The plain observer: lines on stdout (also the TUI's fallback without a terminal)."""

    def step(self, step: Step, state: str) -> None:
        if state != "run":
            print(f"[{state:>4}] {step.phase}: {step.title} ({step.node.id})", flush=True)

    def log(self, text: str) -> None:
        print("       " + text, flush=True)

    def progress(self, kind: str, done: int, total: int) -> None:
        print(f"       {kind}: {done}/{total}", flush=True)

    def countdown(self, seconds: int) -> None:
        print(f"       media distribution in {seconds} s", flush=True)


class Runner:
    def __init__(self, secrets: dict[str, str] | None = None, dry_run: bool = False, observer=None,
                 poll: float = 2.0, timeout: float = 3600.0, out=print, voters: int | None = None):
        self.secrets = secrets or {}
        self.values: dict[str, str] = {}
        self.dry_run = dry_run
        self.obs = observer or Printer()
        self.poll = poll
        self.timeout = timeout
        self.silent = SILENT_S
        self.out = out
        self.voters = voters
        # Downloads, once per run for all nodes: (url, sha256) -> body.
        self.downloads: dict[tuple[str, str], bytes] = {}

    def run(self, steps: list[Step]) -> None:
        for step in steps:
            if self.dry_run:
                self.show(step)
                continue
            self.obs.step(step, "run")
            try:
                if step.wait:
                    self.wait(step)
                else:
                    self.execute(step)
            except Failed as e:
                self.obs.step(step, "fail")
                self.obs.log(str(e))
                raise
            self.obs.step(step, "ok")

    # --- dry run ---

    def show(self, step: Step) -> None:
        n = step.node
        where = "locally" if n.ssh == "local" else f"ssh {n.ssh}" + (" (sudo)" if n.sudo else "")
        self.out(f"# [{step.phase}] {step.title} -- {n.id}, {where}")
        if step.wait:
            self.out(f"# wait until {step.wait}: every {self.poll:g} s, at most {self.timeout:g} s, poll:")
            script = status_script(n)
        else:
            script = step.script
        self.out(script.rstrip("\n"))
        if step.stdin:
            kind, value = step.stdin
            if kind == "text":
                self.out("# stdin:\n" + "\n".join("#   " + line for line in value.splitlines()))
            else:
                for kind, value in (value if kind == "lines" else [(kind, value)]):
                    if kind == "text":
                        self.out("# stdin:\n" + "\n".join("#   " + line for line in value.splitlines()))
                        continue
                    if kind == "url":
                        self.out(f"# stdin: {value[0]} (downloaded here, sha256 {value[1]} checked)")
                        continue
                    what = {"file": "local file", "tar": "a commit of a local checkout (git archive)",
                            "secret": "secret from the operator, not shown",
                            "value": "from an earlier step, not shown"}[kind]
                    self.out(f"# stdin: {value} ({what})")
        if step.capture:
            self.out(f"# output kept in memory as {step.capture}")
            self.values[step.capture] = f"<{step.capture}>"
        self.out("")

    # --- real run ---

    def stdin(self, step: Step) -> bytes | None:
        if not step.stdin:
            return None
        kind, value = step.stdin
        if kind == "lines":
            return b"".join(self.stdin(Step(step.phase, step.title, step.node, stdin=part)) + b"\n" for part in value)
        if kind == "text":
            return value.encode()
        if kind == "file":
            return Path(value).read_bytes()
        if kind == "tar":
            return git_archive(value)
        if kind == "url":
            if tuple(value) not in self.downloads:
                self.downloads[tuple(value)] = download(*value)
            return self.downloads[tuple(value)]
        source = self.secrets if kind == "secret" else self.values
        if value not in source:
            raise Failed(f"missing {kind} {value}")
        return source[value].encode()

    def execute(self, step: Step) -> str:
        try:
            r = subprocess.run(argv(step.node, step.script), input=self.stdin(step), capture_output=True,
                               timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise Failed(f"{step.node.id}: timed out") from None
        out = r.stdout.decode(errors="replace")
        if r.returncode != 0:
            tail = r.stderr.decode(errors="replace").strip().splitlines()[-5:]
            raise Failed(f"{step.node.id}: exit {r.returncode}: " + " | ".join(tail))
        if step.capture:
            self.values[step.capture] = out.strip()  # tokens and keys: never logged
        else:
            lines = out.strip().splitlines()
            for line in lines if step.phase == "check" else lines[-3:]:  # the final check: every line
                self.obs.log(line)
        return out

    def wait(self, step: Step) -> None:
        began = heard = time.monotonic()
        end = began + self.timeout
        if step.wait == "ssh":
            return self.wait_ssh(step.node, end)
        while True:
            st = probe(step.node)
            if done(step.wait, st, self.obs, self.voters, learner=step.node.role == "learner"):
                return
            now = time.monotonic()
            if st.get("status"):
                heard = now
            # Before it is online it may take its time to start: the step's own timeout alone.
            if now > end or (step.wait != "online" and now - heard > self.silent):
                if heard == now:
                    why = st["status"].get("stale_reason")
                    raise Failed(f"{step.node.id}: not {step.wait} after {self.timeout:g} s" + (f": {why}" if why else ""))
                raise Failed(f"{step.node.id}: this node does not answer ({now - heard:.0f} s), so it is not {step.wait}: "
                             "stopped here, no further node touched. Look at its hub, then run the same command again")
            time.sleep(self.poll)

    def wait_ssh(self, n: Node, end: float) -> None:
        """Until the node answers over SSH again (after a reboot: the shared connection is gone; a new one is made)."""
        if n.ssh == "local":
            return
        time.sleep(5)  # a reboot scheduled 2 s after the step that asked for it
        subprocess.run(SSH + ["-O", "exit", n.ssh], capture_output=True, timeout=15)
        while True:
            try:
                r = subprocess.run(argv(n, "systemctl is-system-running --wait >/dev/null 2>&1 || true; uptime -p\n"),
                                   capture_output=True, text=True, timeout=120)
                if r.returncode == 0:
                    self.obs.log(f"{n.id}: up ({r.stdout.strip()})")
                    return
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() > end:
                raise Failed(f"{n.id}: no SSH after {self.timeout:g} s")
            time.sleep(self.poll * 2)


def done(kind: str, st: dict, obs, voters: int | None = None, learner: bool = False) -> bool:
    """Whether a wait is over, given a probe; reports progress on the way. Never for a node whose `oy status` does not
    answer."""
    hub = st.get("status") or {}
    if not hub:
        return False
    if kind == "online":
        # A new member is a learner until Murmur makes it a voter; one beyond the mesh's `voters` stays a learner
        # (the first `voters` members vote): online as such once there are more members than voters. A node signed
        # as a learner (its role in the authorization) stays one whatever the seats: online as a learner at once.
        role = hub.get("role", "follower")
        beyond = voters is not None and len(hub.get("members", [])) > voters
        return bool(st.get("healthy")) and (role in ("leader", "follower") or (role == "learner" and (beyond or learner)))
    if kind == "sync":
        if hub.get("serving") is False:  # the leader not heard (yet): nobody knows how far behind it is
            return False
        sync = hub.get("sync")
        if sync is None:  # a hub without the counters: its lag is all there is
            return hub.get("lag", 0) == 0
        obs.progress("sync", sync.get("done", 0), sync.get("total", 0))
        return sync.get("done", 0) >= sync.get("total", 0)
    if kind == "media":
        media = hub.get("media")
        if media is None:
            return True
        if media.get("starts_in", 0) > 0:
            obs.countdown(int(media["starts_in"]))
            return False
        obs.progress("media", media.get("done", 0), media.get("total", 0))
        return media.get("done", 0) >= media.get("total", 0)
    raise ValueError(kind)


def probe(n: Node, ingress_unit: str = "") -> dict:
    """The node's status line; {"reachable": False} when SSH or the script fails."""
    try:
        r = subprocess.run(argv(n, status_script(n, ingress_unit)), capture_output=True, timeout=20)
        st = json.loads(r.stdout.decode().strip().splitlines()[-1]) if r.returncode == 0 else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError, IndexError):
        st = None
    return {"reachable": False} if st is None else {"reachable": True, **st}


def serves(st: dict) -> bool:
    """Whether a probed node takes clients: its hub answers, and says nothing against it."""
    hub = st.get("status") or {}
    return bool(st.get("healthy") and hub) and hub.get("serving") is not False


def connector_stays(s, n: Node, force: bool, dry_run: bool, log=print, probe=probe) -> bool:
    """Whether `n`'s connector stays in rotation through its restart (no steps around it): it has none, or no other
    connector is in rotation at a hub that serves (refused unless `force`: taking out the last one stops the service).
    A node out of rotation already gets the steps (they leave it as the operator set it). A dry run asks no node: it
    shows the steps."""
    from .steps import connector
    if not connector(s, n) or dry_run:
        return not connector(s, n)
    if not s.ingress.hostname:
        if force:
            log(f"{n.id}: no [ingress] hostname to check the edge with: it stays in (--force); 502s for the restart's seconds")
            return True
        raise SystemExit("oy-deploy: no [ingress] hostname: the edge cannot be checked without the node's connector; set "
                         "it, or --force restarts it in rotation")
    unit = s.ingress.unit
    if probe(n, unit).get("rotation") != "on":
        return False
    probed = ((m.id, probe(m, unit)) for m in s.nodes if m.id != n.id and not m.planned and connector(s, m))
    others = [name for name, st in probed if st.get("rotation") == "on" and serves(st)]
    if others:
        log(f"{n.id}: out of rotation for the restart ({', '.join(others)} serve meanwhile)")
        return False
    if force:
        log(f"{n.id}: the only connector in rotation: it stays in (--force); the restart's seconds may answer 502")
        return True
    raise SystemExit(f"oy-deploy: {n.id} is the only connector in rotation: out of it nothing serves; --force restarts "
                     "it in rotation (502s for the restart's seconds), or bring another one in first")


def ping(n: Node) -> float | None:
    """Round trip in ms from here to the node's mesh address, or None."""
    host = "127.0.0.1" if n.ssh == "local" else n.mesh.rsplit(":", 1)[0]
    try:
        r = subprocess.run(["ping", "-c1", "-W1", host], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"time=([0-9.]+)", r.stdout)
    return float(m.group(1)) if m else None


def version(text: str) -> str:
    """`oy --version`'s release and commit, e.g. "0.6.3 (abc1234)" of "oy 0.6.3 (oy abc1234…) murmur … wire 2"."""
    m = re.match(r"oy (\S+) \(oy (\S+)\)", text or "")
    return f"{m.group(1)} ({m.group(2)[:7]})" if m else (text or "").removeprefix("oy ").split(" ")[0]


def row(n: Node, ingress_unit: str = "", monthly: float | None = None) -> dict:
    """One line of the node table; `ingress_unit` (an ingress node's connector) adds its rotation, `monthly` its
    server's price."""
    st = probe(n, ingress_unit)
    hub = st.get("status") or {}
    sync = hub.get("sync") or {}
    return {
        "id": n.id,
        "zone": n.zone,
        "ping": ping(n),
        "reachable": st["reachable"],
        "healthy": st.get("healthy", False),
        "role": hub.get("role", "?"),
        "lag": hub.get("lag", "?"),
        "sync": f"{sync['done']}/{sync['total']}" if "total" in sync else "",
        "version": version(st.get("version", "")),
        "rotation": st.get("rotation", "") if ingress_unit else "",
        "monthly": monthly,
    }


def table(rows: list[dict]) -> str:
    head = ["node", "zone", "ping", "reach", "health", "role", "lag", "sync", "oy", "rotation", "$/month"]
    lines = [[r["id"], r["zone"], f"{r['ping']:.1f} ms" if r["ping"] is not None else "-",
              "yes" if r["reachable"] else "NO", "ok" if r["healthy"] else "down", str(r["role"]), str(r["lag"]),
              r["sync"], r.get("version") or "?", r.get("rotation") or "-",
              f"{r['monthly']:.2f}" if r.get("monthly") is not None else "-"] for r in rows]
    costs = [r["monthly"] for r in rows if r.get("monthly") is not None]
    if costs:
        lines.append(["total"] + [""] * 9 + [f"{sum(costs):.2f}"])
    widths = [max(len(x) for x in col) for col in zip(head, *lines)]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(line, widths)).rstrip() for line in [head, *lines])
