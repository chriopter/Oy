"""Release gate of Oy 0.7.0 (#37): a thousand services on one node. They are added in steps (1, 10, 100, 1000, up to
OY_GATE_SERVICES); after each step, once every service runs and the node is idle a while, the memory of everything
the node runs for them (Oy, its runner, every service process: PSS, so shared pages count once) is measured. Gate: the
same as with one service, within OY_GATE_SERVICES_MB (10 MB); a Yo to a service never used before (cold) is answered
within OY_GATE_COLD_MS (1000 ms; the echo script takes no time). The ramp stops at the first step that is red, so a
node that runs a process per service is not made to run a thousand.

Heavy: skipped unless OY_GATE_HEAVY=1. Local, after `cargo build -p oy-hub --bin oy -p oy-cli --bin oy-client`:
    cd ops/deploy && OY_GATE_HEAVY=1 uv run --extra test python -m pytest -q -s tests/test_gates_services.py
(OY_GATE_SERVICES=100 for a shorter ramp, OY_SERVICE_SANDBOX=none for plain children, OY_GATE_OUT for JSON lines.)"""

import json
import os
import shutil
import time
from pathlib import Path

import pytest

from oy_deploy import local
from test_services_local import CLIENT, COMMIT, OY, PINS, Mesh

HEAVY = os.environ.get("OY_GATE_HEAVY") == "1"
SERVICES = int(os.environ.get("OY_GATE_SERVICES", "1000"))
BUDGET_KIB = int(os.environ.get("OY_GATE_SERVICES_MB", "10")) * 1024
COLD_MS = int(os.environ.get("OY_GATE_COLD_MS", "1000"))


def name(i: int) -> str:
    return f"svc{i:04d}"


def pss_kib(pid: int) -> int:
    """A process's PSS; one gone meanwhile counts nothing, one that cannot be read fails the gate (else it would
    count nothing and hide what it uses)."""
    try:
        text = Path(f"/proc/{pid}/smaps_rollup").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return 0
    for line in text.splitlines():
        if line.startswith("Pss:"):
            return int(line.split()[1])
    raise AssertionError(f"no PSS of process {pid}")


def node_processes(root: Path, oy_pid: int) -> set[int]:
    """Oy and everything it runs for its services: its descendants, the services' units (`oy-svc-*`, a cgroup of
    their own under a systemd), and any process whose program or folder is in the mesh's directory."""
    assert oy_pid, "the node is not running"
    root = root.resolve()  # /proc shows resolved paths
    own = str(root).encode()
    parents: dict[int, int] = {}
    found: set[int] = {oy_pid}
    mine = os.getuid()
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat = (entry / "stat").read_text()
            parents[pid] = int(stat.rsplit(")", 1)[1].split()[1])
            if entry.stat().st_uid != mine:
                continue  # not ours: no node of this test runs as another user
            cgroup = (entry / "cgroup").read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue  # gone meanwhile
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            continue
        # Its command line names the mesh's directory: this node's, whatever else cannot be read.
        if own in cmdline:
            found.add(pid)
            continue
        try:
            # A service's unit of this mesh: its environment names the directory (another mesh's units are not
            # this node's). A unit of ours that cannot be read fails the gate (what it uses would not count).
            if "oy-svc-" in cgroup and own in (entry / "environ").read_bytes():
                found.add(pid)
                continue
        except (FileNotFoundError, ProcessLookupError):
            continue
        try:
            if any(str(root) in os.readlink(entry / link) for link in ("exe", "cwd")):
                found.add(pid)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue  # a process of ours that is no node's (not dumpable: an agent, a keyring)
    grew = True
    while grew:
        grew = False
        for pid, parent in parents.items():
            if parent in found and pid not in found:
                found.add(pid)
                grew = True
    return found


class Services(Mesh):
    def __init__(self, tmp: Path):
        super().__init__(tmp)
        self.added: list[str] = []

    def grow(self, k: int) -> None:
        """Services up to `k`: accounts made, pinned, the node started again (pins are read at start), added."""
        checkout = self.root / "services"
        if not self.added:
            self.local.up()
            # A thousand accounts from one address within minutes: the app's rates lifted (a test node's).
            self.local.down(purge=False)
            config = self.local.dir(self.node(1)) / "oy.toml"
            limits = ("accounts_per_ip_per_day", "anonymous_per_ip_minute", "expensive_per_ip_hour",
                      "signed_per_device_minute")
            config.write_text(config.read_text() + "\n[apps.demo.limits]\n" +
                              "".join(f"{k} = 4000000000\n" for k in limits))
            self.local.up()
            (checkout / "bin").mkdir(parents=True)
            (checkout / "COMMIT").write_text(COMMIT + "\n")
            shutil.copy2(CLIENT, checkout / "bin" / "oy-client")
            (checkout / "bin" / "bin.toml").write_text('names = ["BIN"]\nabout = "a"\ntriggers = ["yo"]\n')
            self.client("--node", 1, "gateuser", "register")
        new = [name(i) for i in range(len(self.added), k)]
        for n in new:
            first = self.local.dir(self.node(1)) / "services" / n / "client"
            self.client("--state", first, "--node", 1, "register", n)
        names = self.added + new
        pins = PINS.replace('{ bot = "bin" }', "{ " + ", ".join(f'{n} = "bin"' for n in names) + " }")
        self.local.down(purge=False)
        (self.local.dir(self.node(1)) / "services.toml").write_text(pins)
        self.local.up()
        for n in new:
            assert f"ok: {n} added" in self.oy(1, "service", "add", n, "demo")
        self.added = names

    def running(self) -> int:
        listed = json.loads(self.oy(1, "service", "list"))["services"]
        self.listed = listed
        # Plain children: `here.running`; units of a systemd: `here.status.running`.
        def up(here: dict) -> bool:
            return bool(here.get("running") or (here.get("status") or {}).get("running"))
        return sum(1 for s in listed if up(s.get("here") or {}))

    def memory_kib(self) -> tuple[int, int]:
        pids = node_processes(self.root, self.local.pid(self.node(1)))
        return sum(pss_kib(p) for p in pids), len(pids)

    def cold_ms(self, service: str, tag: str) -> float:
        started = time.monotonic()
        self.client("--node", 1, "gateuser", "send", service, tag)
        self.wait_for("gateuser", f"echo: {tag}", 60)
        return (time.monotonic() - started) * 1000


@pytest.mark.skipif(not HEAVY, reason="heavy gate: OY_GATE_HEAVY=1 (dev/tests/GATES.md)")
@pytest.mark.skipif(not (OY and CLIENT), reason="needs oy and oy-client built (cargo build)")
def test_a_thousand_services_cost_one_and_a_cold_one_answers_at_once(tmp_path):
    m = Services(tmp_path)
    steps = [s for s in (1, 10, 100, 1000) if s < SERVICES] + [SERVICES]
    results, bad, base = [], [], None
    try:
        for k in steps:
            m.grow(k)
            deadline = time.monotonic() + 120 + k
            while (up := m.running()) < k and time.monotonic() < deadline:
                time.sleep(2)
            time.sleep(15)  # idle: every service started, linked, waiting
            kib, processes = m.memory_kib()
            up = min(up, m.running())  # none died while idle (its memory would be missing)
            base = kib if base is None else base
            cold = m.cold_ms(name(k - 1), f"cold{k}")
            r = {"services": k, "running": up, "pss_kib": kib, "processes": processes,
                 "over_one_kib": kib - base, "cold_ms": round(cold)}
            results.append(r)
            print(f"GATE-RESULT {json.dumps(r)}", flush=True)
            if up < k:
                bad.append(f"{k}: only {up} running: {json.dumps(m.listed)[:1500]}")
            if kib - base > BUDGET_KIB:
                bad.append(f"{k}: {kib - base} KiB more than with one service (budget {BUDGET_KIB} KiB)")
            if cold > COLD_MS:
                bad.append(f"{k}: a cold service answered in {cold:.0f} ms (≤ {COLD_MS})")
            if bad:
                break  # red: no bigger step on a node that already pays per service
        if out := os.environ.get("OY_GATE_OUT"):
            with open(out, "a") as f:
                f.writelines(json.dumps(r) + "\n" for r in results)
        assert not bad, "gate red:\n" + "\n".join(bad)
    finally:
        m.finish()