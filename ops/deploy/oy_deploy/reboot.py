"""`oy-deploy reboot [NODE ...]`: the nodes that need a reboot (an update's marker; `--force` each one named), one at a
time: the followers first, the leader last, which hands leadership over before it goes. Before the first and after
each, the whole mesh healthy again: every node reachable, its hub healthy, lag 0. Unattended upgrades never reboot a
node by itself (steps.UNATTENDED, written on every node of the mesh first, named or not): this is the one way nodes
reboot.
"""

from __future__ import annotations

import subprocess
import time

from . import run, steps
from .config import Node, Settings

ROLES = ("leader", "follower", "learner")


def problems(nodes: list[Node], probe=run.probe) -> tuple[list[str], str | None]:
    """What keeps the mesh from being healthy (none: it is), and its leader's id."""
    out, leader = [], None
    for n in nodes:
        st = probe(n)
        hub = st.get("status") or {}
        if not st.get("reachable"):
            out.append(f"{n.id}: unreachable")
        elif not st.get("healthy"):
            out.append(f"{n.id}: hub down")
        elif hub.get("role") not in ROLES:
            out.append(f"{n.id}: role {hub.get('role')}")
        elif hub.get("lag", 0) != 0:
            out.append(f"{n.id}: lag {hub.get('lag')}")
        elif hub.get("serving") is False:
            out.append(f"{n.id}: not serving ({hub.get('stale_reason')})")
        if hub.get("role") == "leader":
            leader = n.id
    return out, leader


def wait_mesh(nodes: list[Node], timeout: float, poll: float, log, probe=run.probe) -> str | None:
    """Until every node is reachable and healthy with lag 0; the leader's id."""
    end, said = time.monotonic() + timeout, None
    while True:
        bad, leader = problems(nodes, probe)
        if not bad:
            log(f"mesh healthy: {len(nodes)} nodes, lag 0, leader {leader or '?'}")
            return leader
        if bad != said:
            log("waiting for the mesh: " + "; ".join(bad))
            said = bad
        if time.monotonic() > end:
            raise run.Failed(f"mesh not healthy after {timeout:g} s: " + "; ".join(bad))
        time.sleep(poll)


def order(nodes: list[Node], leader: str | None) -> list[Node]:
    """The followers (and learners) in config order, the leader last."""
    return [n for n in nodes if n.id != leader] + [n for n in nodes if n.id == leader]


def wait_boot(n: Node, old: str, timeout: float, poll: float, log) -> None:
    """Until the node answers over SSH with a boot id other than `old` (it rebooted; a reply from before the reboot
    never counts)."""
    end = time.monotonic() + timeout
    time.sleep(5)
    if n.ssh != "local":
        subprocess.run(run.SSH + ["-O", "exit", n.ssh], capture_output=True, timeout=15)
    while True:
        try:
            r = subprocess.run(run.argv(n, steps.BOOT_ID), capture_output=True, text=True, timeout=60)
            now = r.stdout.strip() if r.returncode == 0 else ""
            if now and now != old:
                log(f"{n.id}: up again (boot {now[:8]})")
                return
        except subprocess.TimeoutExpired:
            pass
        if time.monotonic() > end:
            raise run.Failed(f"{n.id}: not back after {timeout:g} s")
        time.sleep(poll)


def reboot(s: Settings, names: list[str], force: bool, runner: run.Runner, log=print, poll: float = 5.0,
           probe=run.probe, booted=wait_boot, force_rotation: bool = False) -> list[str]:
    """The reboots; the ids rebooted (in a dry run: every one named, in config order, the plan printed)."""
    mesh = [n for n in s.nodes if not n.planned]
    targets = [s.node(x) for x in names] if names else list(mesh)
    if runner.dry_run:
        log("# first: the mesh healthy (every node reachable and healthy, lag 0); then node by node, the followers "
            "first, the leader last (from `oy status` at run time), each only if it needs a reboot"
            + (" (--force: each)" if force else "") + "\n")
        runner.run([steps.unattended(n) for n in mesh])
        for n in targets:
            out, back = steps.around_restart(s, n)
            runner.run([steps.reboot_needed(n), *steps.reboot_plan(n, out)])
            log(f"# wait until {n.id} is back (another boot id), healthy and caught up"
                + ("" if back else "; then the mesh healthy") + "\n")
            if back:
                runner.run(back)
                log("# then the mesh healthy\n")
        return [n.id for n in targets]
    leader = wait_mesh(mesh, runner.timeout, poll, log, probe)
    runner.run([steps.unattended(n) for n in mesh])  # no node of the mesh reboots by itself meanwhile
    done = []
    for n in order(targets, leader):
        runner.run([steps.reboot_needed(n)])
        needed, _, boot = runner.values.get(f"reboot-{n.id}", "").partition("\n")
        if needed.strip() != "yes" and not force:
            log(f"{n.id}: no reboot required")
            continue
        out, back = steps.around_restart(s, n, run.connector_stays(s, n, force_rotation, False, log, probe))
        runner.run(steps.reboot_plan(n, out))
        booted(n, boot.strip(), runner.timeout, poll, log)
        runner.run([steps.Step("online", "wait healthy", n, wait="online"),
                    steps.Step("sync", "catch up", n, wait="sync"), *back])
        wait_mesh(mesh, runner.timeout, poll, log, probe)
        done.append(n.id)
    return done
