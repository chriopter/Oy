"""`oy-deploy local`: a mesh of Oy nodes on this machine, for trying Oy. No network config, no SSH, no root.

Everything lives in one directory (`--dir`, else $OY_LOCAL, else $XDG_DATA_HOME/oy-local): the test network's trust
root and operator key (a real network keeps both in a password manager), `state.json` (the nodes and their ports),
`hub` (the first node's URL, which `oy-client` uses when it is given no hub) and one directory per node with its keys,
`oy.toml`, `murmur.toml`, data, log and pid. The nodes are `oy` processes in the background on 127.0.0.1.

Every step is one of `oy`'s own commands, as on a server: `trust-root`, `ohttp`, `zk`, `operator-key`, `node-key`,
`authorize`, a start with YO_MURMUR_NEW_MESH or YO_MURMUR_JOIN, `status --json`.

    up       the first node, or every node again after `down` (keeps their data)
    add      one more node: its own key, authorized by the operator key, joined through the first node
    status   each node: running, URL, role, the members it sees
    down     stop every node, keep the data; --purge deletes the directory too
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from . import config

MESH = "local"
APP = "demo"
HTTP_PORT, MESH_PORT = 8080, 7400
STATE = "state.json"
OHTTP_KEY = "ohttp-pq.key"


class Error(Exception):
    pass


def default_dir() -> Path:
    if os.environ.get("OY_LOCAL"):
        return Path(os.environ["OY_LOCAL"])
    xdg = os.environ.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg.startswith("/") else Path.home() / ".local/share"
    return base / "oy-local"


def find_oy(arg: str | None) -> str:
    oy = arg or os.environ.get("OY_BIN") or shutil.which("oy")
    if not oy or not Path(oy).exists():
        raise Error("no oy binary: install it (cargo install --locked --path server), put it on PATH, or --bin PATH")
    return str(Path(oy).resolve())


def free_port(start: int, taken: set[int]) -> int:
    """The first port from `start` that no node of this mesh has and nothing on 127.0.0.1 holds."""
    port = start
    while True:
        if port not in taken:
            with socket.socket() as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # as oy binds: TIME_WAIT is no obstacle
                try:
                    s.bind(("127.0.0.1", port))
                    return port
                except OSError:
                    pass
        port += 1


def murmur_toml(node_id: str, mesh_port: int, pin: str) -> str:
    """This node's [node] and [cluster]: the operator's part only (Oy's tables are built into oy)."""
    return (f'[node]\nid = "{node_id}"\nzone = "local"\nlisten = "127.0.0.1:{mesh_port}"\n'
            f'data_dir = "murmur-data"\nkey = "node.key"\n\n'
            f'[cluster]\nmesh = "{MESH}"\noperator_keys = ["{pin}"]\nseeds = []\nredundancy = 3\n')


def sandbox() -> str:
    """How the local nodes start services (Oy spec 4.5): as units of this user's own systemd when it has one (an
    unprivileged sandbox), else as plain children. `OY_SERVICE_SANDBOX` decides, if set."""
    chosen = os.environ.get("OY_SERVICE_SANDBOX")
    if chosen:
        return chosen
    try:
        ok = subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    return "user" if ok else "none"


def runtime(root: Path, node_id: str) -> Path:
    """A node's service sockets: in a short directory of their own (a socket's path has at most 107 bytes), one per
    local mesh, removed with it."""
    return Path(tempfile.gettempdir()) / f"oy-local-{hashlib.sha256(str(root.resolve()).encode()).hexdigest()[:8]}" / node_id


def oy_toml(http_port: int, runtime_dir: Path | None = None) -> str:
    """The node's hub: its port, the app (several devices per account, as services need), and where services run from
    (Oy spec 4.5): the checkout `services` of the local directory, each instance's state in the node's `services`. A
    service runs on a node once `services.toml` in the node's directory pins it."""
    out = (f'listen = "127.0.0.1:{http_port}"\nservice_checkout = "../services"\nservice_state = "services"\n'
           f'service_sandbox = "{sandbox()}"\n')
    if runtime_dir:
        out += f'service_runtime = "{runtime_dir}"\n'
    return out + f'\n[mail]\nenabled = true\n\n[apps.{APP}]\nlink = true\n'


class Local:
    def __init__(self, root: Path, oy: str, out=print):
        self.root, self.oy, self.out = root, oy, out

    # --- state ---------------------------------------------------------------------------------------------------

    def nodes(self) -> list[dict]:
        p = self.root / STATE
        return json.loads(p.read_text())["nodes"] if p.exists() else []

    def save(self, nodes: list[dict]) -> None:
        (self.root / STATE).write_text(json.dumps({"nodes": nodes}, indent=1) + "\n")

    def dir(self, n: dict) -> Path:
        return self.root / n["id"]

    def url(self, n: dict) -> str:
        return f"http://127.0.0.1:{n['http']}"

    def run(self, args: list[str], cwd: Path, stdin: str | None = None) -> str:
        r = subprocess.run([self.oy, *args], cwd=cwd, input=stdin, capture_output=True, text=True,
                           env={**os.environ, "MURMUR_CONFIG": "", "YO_CONFIG": ""})
        if r.returncode != 0:
            raise Error(f"oy {args[0]}: {(r.stderr or r.stdout).strip()}")
        return r.stdout.strip()

    def pid(self, n: dict) -> int | None:
        try:
            pid = int((self.dir(n) / "oy.pid").read_text())
            os.kill(pid, 0)
            return pid
        except (FileNotFoundError, ValueError, ProcessLookupError, PermissionError):
            return None

    def status(self, n: dict) -> dict:
        try:
            return json.loads(self.run(["status", "--json", "--config", "oy.toml"], self.dir(n)))
        except (Error, json.JSONDecodeError):
            return {}

    # --- processes -----------------------------------------------------------------------------------------------

    def spawn(self, n: dict, env: dict[str, str]) -> subprocess.Popen:
        d = self.dir(n)
        env = {"YO_OHTTP_PQ_KEY_FILE": OHTTP_KEY, **env}
        with open(d / "oy.log", "ab") as log:
            p = subprocess.Popen([self.oy, "--config", "oy.toml"], cwd=d, stdout=log, stderr=log,
                                 stdin=subprocess.DEVNULL, start_new_session=True,
                                 env={**os.environ, "MURMUR_CONFIG": "", "YO_CONFIG": "", **env})
        (d / "oy.pid").write_text(f"{p.pid}\n")
        return p

    def wait(self, started: list[tuple[dict, subprocess.Popen]], timeout: float = 60) -> None:
        """Until every started node answers and has a role in the mesh (a restarted mesh needs its majority back,
        so all its nodes are started before any is waited for)."""
        deadline = time.monotonic() + timeout
        waiting = list(started)
        while waiting and time.monotonic() < deadline:
            for n, p in list(waiting):
                if p.poll() is not None:
                    tail = (self.dir(n) / "oy.log").read_text(errors="replace").strip().splitlines()[-5:]
                    raise Error(f"{n['id']} stopped at start (exit {p.returncode}):\n  " + "\n  ".join(tail))
                if self.answers(n) and self.status(n).get("role") in ("leader", "follower", "learner"):
                    waiting.remove((n, p))
            time.sleep(0.3)
        if waiting:
            raise Error(f"{waiting[0][0]['id']} did not come up within {timeout:.0f} s; see its oy.log")

    def start(self, n: dict, env: dict[str, str]) -> None:
        self.wait([(n, self.spawn(n, env))])

    def answers(self, n: dict) -> bool:
        try:
            with urllib.request.urlopen(self.url(n) + "/", timeout=1) as r:
                return r.status == 200
        except OSError:
            return False

    def stop(self, n: dict, timeout: float = 15) -> bool:
        pid = self.pid(n)
        if pid is None:
            return False
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.pid(n) is not None:
            time.sleep(0.2)
        if self.pid(n) is not None:
            os.kill(pid, signal.SIGKILL)
        (self.dir(n) / "oy.pid").unlink(missing_ok=True)
        return True

    def ohttp_key(self, nodes: list[dict]) -> None:
        """The mesh's one OHTTP key, on every node of it (a mesh made before nodes had one gets it here)."""
        key = self.dir(nodes[0]) / OHTTP_KEY
        if not key.exists():
            self.run(["ohttp", "new", OHTTP_KEY, "3"], self.dir(nodes[0]))
        for n in nodes[1:]:
            shutil.copy2(key, self.dir(n) / OHTTP_KEY)

    # --- commands ------------------------------------------------------------------------------------------------

    def up(self) -> None:
        nodes = self.nodes()
        if nodes:
            self.ohttp_key(nodes)
            started = [(n, self.spawn(n, {})) for n in nodes if not self.pid(n)]
            self.wait(started)
            for n in nodes:
                self.out(f"{n['id']}: " + ("started" if any(n is m for m, _ in started) else "running") + f", {self.url(n)}")
            return
        if self.root.exists() and any(self.root.iterdir()):
            raise Error(f"{self.root} is not empty but holds no local mesh: remove it, or --dir another")
        self.root.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)
        (self.root / "root.pub").write_text(self.run(["trust-root", "new", "root.key"], self.root) + "\n")
        pin = self.run(["operator-key", "new", "operator.key"], self.root)
        (self.root / "pin").write_text(pin + "\n")
        n = {"id": "hub-1", "http": free_port(HTTP_PORT, set()), "mesh": free_port(MESH_PORT, set())}
        d = self.dir(n)
        (d / APP).mkdir(parents=True)
        self.run(["hub-key", "new", "hub.key"], d)
        self.run(["trust-root", "server", "../root.key", "1", f"{APP}/server.cert"], d)
        self.run(["zk", "new", f"{APP}/zk.params"], d)
        (d / "murmur.toml").write_text(murmur_toml(n["id"], n["mesh"], pin))
        (d / "oy.toml").write_text(oy_toml(n["http"], runtime(self.root, n["id"])))
        self.ohttp_key([n])
        self.save([n])
        self.start(n, {"YO_MURMUR_NEW_MESH": "1"})
        (self.root / "hub").write_text(self.url(n) + "\n")
        self.out(f"{n['id']}: up, {self.url(n)} (app {APP}); data in {self.root}")

    def add(self) -> None:
        nodes = self.nodes()
        if not nodes:
            raise Error("no local mesh: oy-deploy local up")
        first = nodes[0]
        if not self.pid(first):
            raise Error(f"{first['id']} is not running: oy-deploy local up")
        number = max(int(n["id"].split("-")[1]) for n in nodes) + 1
        n = {"id": f"hub-{number}", "http": free_port(HTTP_PORT, {m["http"] for m in nodes}),
             "mesh": free_port(MESH_PORT, {m["mesh"] for m in nodes})}
        d, src = self.dir(n), self.dir(first)
        if d.exists():
            raise Error(f"{d} exists already")
        # The network's keys, as oy-deploy copies them from an existing node; the node key is the new node's own.
        shutil.copytree(src / APP, d / APP)
        shutil.copy2(src / "hub.key", d / "hub.key")
        shutil.copy2(src / OHTTP_KEY, d / OHTTP_KEY)
        pin = (self.root / "pin").read_text().strip()
        (d / "murmur.toml").write_text(murmur_toml(n["id"], n["mesh"], pin))
        (d / "oy.toml").write_text(oy_toml(n["http"], runtime(self.root, n["id"])))
        key = self.run(["node-key", "new", "--config", "oy.toml"], d)
        via = f"127.0.0.1:{first['mesh']}=" + self.run(["node-key", "public", "--config", "oy.toml"], src)
        token = self.run(["authorize", "--operator-key", "../operator.key", "--node-pub", key, "--name", n["id"],
                          "--mesh", MESH, "--via", via], d)
        self.save(nodes + [n])
        self.start(n, {"YO_MURMUR_JOIN": token})
        self.out(f"{n['id']}: joined, {self.url(n)}")

    def report(self, as_json: bool) -> None:
        rows = []
        for n in self.nodes():
            st = self.status(n) if self.pid(n) else {}
            members = sorted(m["id"] for m in st.get("members", []))
            rows.append({"id": n["id"], "url": self.url(n), "running": bool(self.pid(n)), "role": st.get("role"),
                         "members": members})
        if as_json:
            self.out(json.dumps(rows))
            return
        if not rows:
            self.out("no local mesh: oy-deploy local up")
        for r in rows:
            state = r["role"] or ("running" if r["running"] else "stopped")
            self.out(f"{r['id']}  {r['url']}  {state:<8}  members: {', '.join(r['members']) or '-'}")

    def down(self, purge: bool) -> None:
        for n in self.nodes():
            self.out(f"{n['id']}: " + ("stopped" if self.stop(n) else "not running"))
        if purge and self.root.exists():
            if not (self.root / STATE).exists():
                raise Error(f"{self.root} holds no local mesh; not deleting it")
            shutil.rmtree(runtime(self.root, "x").parent, ignore_errors=True)
            shutil.rmtree(self.root)
            self.out(f"deleted {self.root}")


def add_parser(sub) -> None:
    lo = sub.add_parser("local", help="a mesh of Oy nodes on this machine, for trying Oy: up, add, status, down")
    lo.add_argument("action", choices=["up", "add", "status", "down"])
    lo.add_argument("--dir", help="its directory (default: $OY_LOCAL, else $XDG_DATA_HOME/oy-local)")
    lo.add_argument("--bin", help="the oy binary (default: $OY_BIN, else oy on PATH)")
    lo.add_argument("--purge", action="store_true", help="down: delete the directory too")
    lo.add_argument("--json", action="store_true", help="status: JSON")


def main(a) -> int:
    root = Path(a.dir) if a.dir else default_dir()
    try:
        if a.action == "status":
            Local(root, find_oy(a.bin) if (root / STATE).exists() else "oy").report(a.json)
        elif a.action == "down":
            Local(root, a.bin or "oy").down(a.purge)
        else:
            local = Local(root, find_oy(a.bin))
            if a.action == "up":
                local.up()
            else:
                local.add()
        return 0
    except Error as e:
        print(f"oy-deploy local: {e}", file=sys.stderr)
        return 1
