"""The admin page on every node of a local mesh of three, with the real binaries: each node's oy-node-stats writes its
figures into the mesh, each node's page shows every node's alike; the incidents kept before go into the mesh once and
every page lists them, a mark on one page is on the others; the collector's slow figures come from one node; with a
node stopped the other two pages answer as before. The services' API host lists the services at every node. Skipped
without the binaries, as test_local.py's mesh test (CI builds them)."""

import hashlib
import hmac
import base64
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from oy_deploy import local

REPO = Path(__file__).resolve().parents[3]
ADMIN = REPO / "ops" / "admin"
OY = os.environ.get("OY_BIN") or str(Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target")) / "debug" / "oy")
SESSION_KEY = "11" * 32
API_HOST = "api.services.test"
# The page as admin.py's main() runs it, Cloudflare Access left out (the test is its own Access): what the tunnel
# hands on is taken as the operator.
RUN_PAGE = """import sys
sys.path.insert(0, sys.argv[1])
import admin
admin.access_user = lambda token: "test@localhost"
admin.main()
"""


def cookie() -> str:
    expires = int(time.time()) + 3600
    mac = base64.urlsafe_b64encode(hmac.new(bytes.fromhex(SESSION_KEY), f"test@localhost|{expires}".encode(),
                                            "sha256").digest()).decode()
    return f"__Host-yo_admin={expires}.{mac}"


class Mesh:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        # The mesh and the sockets in a short directory (a socket's path has at most 107 bytes; Murmur's own
        # admin.sock is in each node's data dir).
        self.socks = Path(tempfile.mkdtemp(prefix="oyadm-"))
        self.root = self.socks / "m"
        self.mesh = local.Local(self.root, OY, out=lambda *a: None)
        self.pages: dict[str, tuple[subprocess.Popen, int]] = {}

    def node(self, i: int) -> dict:
        return self.mesh.nodes()[i - 1]

    def sock(self, n: dict) -> str:
        return str(self.socks / f"{n['id']}.sock")

    def up(self) -> None:
        """Three nodes, then each started again with its admin socket (YO_ADMIN_SOCKET) and the services' API host."""
        self.mesh.up()
        self.mesh.add()
        self.mesh.add()
        services = self.root / "services" / "yo" / "ping"
        services.mkdir(parents=True)
        (services / "ping.toml").write_text('names = ["PING"]\nabout = "answers"\ntriggers = ["yo"]\n')
        (services / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\nlogo")
        (self.root / "services" / "COMMIT").write_text("abcdef1234567890\n")
        self.mesh.down(purge=False)
        for n in self.mesh.nodes():
            cfg = self.mesh.dir(n) / "oy.toml"
            cfg.write_text(f'service_api_host = "{API_HOST}"\n' + cfg.read_text())
        self.mesh.wait([(n, self.mesh.spawn(n, {"YO_ADMIN_SOCKET": self.sock(n)})) for n in self.mesh.nodes()])

    def config(self, n: dict) -> Path:
        d = self.tmp / f"page-{n['id']}"
        (d / "state").mkdir(parents=True, exist_ok=True)
        (d / "run").mkdir(exist_ok=True)
        nodes = ", ".join(f'{{ id = "{m["id"]}", zone = "z{i}" }}' for i, m in enumerate(self.mesh.nodes(), 1))
        (d / "admin.toml").write_text(f"""tunnel_unit = "none.service"
[[environment]]
name = "live"
node = "{n['id']}"
hub_url = "{self.mesh.url(n)}"
admin_socket = "{self.sock(n)}"
data = "{self.mesh.dir(n) / 'murmur-data'}"
status_dir = "{d / 'status'}"
node_stats = "{d / 'stats' / 'node.json'}"
nodes = [{nodes}]
""")
        return d

    def env(self, n: dict, port: int = 0) -> dict:
        d = self.config(n)
        return {**os.environ, "ADMIN_CONFIG": str(d / "admin.toml"), "STATE_DIRECTORY": str(d / "state"),
                "ADMIN_USERS_FILE": str(d / "run" / "users.json"), "ADMIN_REQUEST_FILE": str(d / "run" / "want"),
                "ADMIN_LEVELS_DIR": str(d / "state"), "ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused",
                "ADMIN_SESSION_KEY": SESSION_KEY, "ACCESS_TEAM": "invalid", "ACCESS_AUD": "test",
                "ADMIN_LISTEN": "127.0.0.1", "ADMIN_PORT": str(port), "ADMIN_UPDATES_APT_COMMAND": "true",
                "ADMIN_UPDATES_UNAME_COMMAND": "true", "ADMIN_UPDATES_UPGRADE_TIMER_COMMAND": "true"}

    def node_stats(self, n: dict, data: Path | None = None) -> None:
        """One round of the node's oy-node-stats: its figures into the mesh through its hub's admin socket. With
        `data` (live_sized), of that data dir and its kept events and hours instead of the node's own."""
        d = self.config(n) / "stats"
        d.mkdir(exist_ok=True)
        peers = " ".join(f"{m['id']}=127.0.0.1:{m['mesh']}" for m in self.mesh.nodes())
        r = subprocess.run([sys.executable, "-I", str(ADMIN / "oy_node_stats.py"), "--once", str(d)], capture_output=True,
                           text=True, timeout=120, cwd=self.mesh.dir(n),
                           env={**os.environ, "OY_BIN": OY, "OY_HUB_CONFIG": str(self.mesh.dir(n) / "oy.toml"),
                                "OY_DATA": str(data or self.mesh.dir(n) / "murmur-data"), "OY_ADMIN_SOCKET": self.sock(n),
                                "OY_NODE_PEERS": peers, "OY_NODE_UNITS": "oy.service" if data else "",
                                "OY_JOURNALCTL": "true", "OY_APT_LIST": "true",
                                "STATE_DIRECTORY": str(d), "MURMUR_CONFIG": "", "YO_CONFIG": ""})
        assert r.returncode == 0, r.stderr[-2000:]
        assert "not into the mesh" not in r.stderr and "too large" not in r.stderr, r.stderr[-2000:]

    def collect(self, n: dict) -> None:
        r = subprocess.run([sys.executable, "-I", str(ADMIN / "users.py")], capture_output=True, text=True, timeout=120,
                           env=self.env(n))
        assert r.returncode == 0, r.stderr[-2000:]

    def page(self, n: dict) -> int:
        port = local.free_port(18300 + int(n["id"].split("-")[1]) * 7, set())
        p = subprocess.Popen([sys.executable, "-c", RUN_PAGE, str(ADMIN)], env=self.env(n, port),
                             stdout=open(self.tmp / f"page-{n['id']}.log", "ab"), stderr=subprocess.STDOUT)
        self.pages[n["id"]] = (p, port)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                self.get(n, "/stats.json?nodes=0")
                return port
            except OSError:
                time.sleep(0.3)
        raise AssertionError(f"{n['id']}'s page did not answer: " + (self.tmp / f"page-{n['id']}.log").read_text()[-2000:])

    def get(self, n: dict, path: str, method: str = "GET", body: dict | None = None):
        _, port = self.pages[n["id"]]
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Cf-Access-Jwt-Assertion": "x", "Cookie": cookie()})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read()
            return json.loads(data) if data else None

    def api(self, n: dict, path: str):
        req = urllib.request.Request(self.mesh.url(n) + path, headers={"host": API_HOST})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(), r.headers

    def finish(self) -> None:
        for p, _ in self.pages.values():
            p.terminate()
        for p, _ in self.pages.values():
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.mesh.down(purge=False)
        for n in self.mesh.nodes():
            try:
                print(f"--- {n['id']} ---\n" + (self.mesh.dir(n) / "oy.log").read_text(errors="replace")[-2000:])
                print((self.tmp / f"page-{n['id']}.log").read_text(errors="replace")[-2000:])
            except OSError:
                pass
        import shutil
        shutil.rmtree(self.socks, ignore_errors=True)


def wait_until(fn, timeout: float, what: str):
    deadline = time.monotonic() + timeout
    while True:
        got = fn()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"not within {timeout:.0f} s: {what}")
        time.sleep(1)


def incidents_db(path: Path) -> None:
    """The incidents the one admin node kept before (incidents.py's table): one seen, one not."""
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE incident (id INTEGER PRIMARY KEY, env TEXT NOT NULL, source TEXT NOT NULL,
        key TEXT NOT NULL, kind TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER, last INTEGER NOT NULL,
        nodes TEXT NOT NULL, cause TEXT NOT NULL, planned INTEGER NOT NULL, seen INTEGER NOT NULL DEFAULT 0)""")
    now = int(time.time() * 1000)
    db.executemany("INSERT INTO incident VALUES (?, 'live', 'journal', '', ?, ?, ?, ?, ?, ?, 0, ?)",
                   [(7, "hub", now - 3_600_000, now - 3_500_000, now - 3_500_000, '["hub-2"]',
                     "The hub on hub-2 failed (exit-code); systemd started it again", 1),
                    (8, "mesh", now - 7_200_000, now - 7_100_000, now - 7_100_000, '["hub-1"]', "No majority answered", 0)])
    db.commit()
    db.close()


@pytest.mark.skipif(not Path(OY).is_file(), reason="needs oy built (cargo build)")
def test_every_nodes_page_shows_the_same_and_two_go_on_without_the_third(tmp_path):
    m = Mesh(tmp_path)
    try:
        m.up()
        nodes = m.mesh.nodes()
        # The one node that kept the incidents before.
        m.config(nodes[0])
        incidents_db(tmp_path / f"page-{nodes[0]['id']}" / "state" / "incidents.db")
        for n in nodes:
            m.node_stats(n)
        for n in nodes:
            m.page(n)
        # Every page: every node's figures, each node's the same (they come from the mesh).
        def figures(n):
            got = m.get(n, "/stats.json?hub=live").get("nodes") or []
            return {x["id"]: (x.get("at_ms"), x.get("role"), x.get("unreachable")) for x in got}
        seen = {}

        def three(n):
            seen[n["id"]] = f = figures(n)
            return f if len(f) == 3 and not any(v[2] for v in f.values()) else None
        try:
            views = [wait_until(lambda n=n: three(n), 60, f"{n['id']}'s page shows the three nodes") for n in nodes]
        except AssertionError:
            raise AssertionError(f"{seen}; {m.get(nodes[0], '/stats.json?hub=live').get('nodes')}") from None
        assert views[0] == views[1] == views[2], views
        # The incidents kept before: in the mesh once, on every page; the file renamed.
        lists = [wait_until(lambda n=n: m.get(n, "/incidents.json?hub=live"), 30, "incidents") for n in nodes]
        ids = [sorted((i["id"], i["seen"]) for i in got) for got in lists]
        assert ids[0] == ids[1] == ids[2] == [(7, True), (8, False)], ids
        assert (tmp_path / f"page-{nodes[0]['id']}" / "state" / "incidents.db.migrated").exists()
        # Marked seen on one page: seen on the others.
        m.get(nodes[1], "/incidents/seen", "POST", {"hub": "live", "id": 8, "seen": True})
        for n in nodes:
            assert sorted((i["id"], i["seen"]) for i in m.get(n, "/incidents.json?hub=live")) == [(7, True), (8, True)]
        # A feedback marked done on one page: done on the others.
        _, port = m.pages[nodes[2]["id"]]
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/feedback/done", data=b"hub=live&id=12&done=1",
                                                      headers={"Cf-Access-Jwt-Assertion": "x", "Cookie": cookie()}), timeout=10)
        for n in nodes:
            wait_until(lambda n=n: "live:12" in m.get(n, "/done.json"), 30, f"{n['id']} has the mark")
        # The collector: the writer (the first page by name) computes the slow figures, the others take them.
        for n in nodes:
            m.collect(n)
        totals = [m.get(n, "/users.json")["live"] for n in nodes]
        for key in ("total", "retention", "signup_days", "diagnostics"):
            assert totals[0].get(key) == totals[1].get(key) == totals[2].get(key), key
        slow = sqlite3.connect(f"file:{m.mesh.dir(nodes[1]) / 'murmur-data' / 'app.db'}?mode=ro", uri=True)
        assert slow.execute("SELECT count(*) FROM ops_row WHERE kind = 'snapshot' AND key = 'meta'").fetchone()[0] == 1
        slow.close()
        # The services' API host at every node: the list, the logo, and nothing of the hub.
        for n in nodes:
            status, body, headers = m.api(n, "/services")
            assert status == 200 and headers.get("access-control-allow-origin") == "*"
            assert [(s["name"], s["group"]) for s in json.loads(body)] == [("PING", "yo")]
            logo = json.loads(body)[0]["logo"]
            assert m.api(n, logo)[1] == b"\x89PNG\r\n\x1a\nlogo"
        # hub-3 stops (its hub and its page): the other two pages answer, their figures and incidents as before.
        third = nodes[2]
        m.mesh.stop(third)
        p, _ = m.pages.pop(third["id"])
        p.terminate()
        for n in nodes[:2]:
            assert len(m.get(n, "/stats.json?hub=live")["nodes"]) == 3
            assert len(m.get(n, "/incidents.json?hub=live")) == 2
            m.node_stats(n)
            m.collect(n)
            assert m.get(n, "/users.json")["live"].get("total") is not None
        m.get(nodes[0], "/incidents/seen", "POST", {"hub": "live", "id": 7, "seen": False})
        assert [i["seen"] for i in m.get(nodes[1], "/incidents.json?hub=live") if i["id"] == 7] == [False]
    finally:
        m.finish()


def live_sized(m: Mesh, n: dict, renamed: bool) -> Path:
    """A data dir with the stray rows of a live node (15 Dec: 47,000 envelopes of 1,000 devices, 4,200 of them and
    6,700 photos of a node that left), its week of events and its 30 days of hours, for oy-node-stats. `renamed`:
    every row of nodes that are gone (the nodes got other names)."""
    import random
    import shutil
    rnd = random.Random(n["id"])
    d = m.tmp / f"live-{n['id']}"
    d.mkdir()
    shutil.copy2(m.mesh.dir(n) / "murmur-data" / "local.db", d / "local.db")
    names = [x["id"] for x in m.mesh.nodes()]
    now = int(time.time() * 1000)
    devices = [rnd.randbytes(16).hex() for _ in range(1000)]
    db = sqlite3.connect(d / "stray.db")
    db.executescript("""CREATE TABLE message (id TEXT, from_node TEXT, to_node TEXT, device TEXT, received_at INTEGER,
            envelope TEXT);
        CREATE TABLE message_blob (id TEXT, from_node TEXT, hash_node TEXT, user_id TEXT, recipients INTEGER, size INTEGER,
            created_at INTEGER);
        CREATE TABLE support_report (id TEXT, reporter TEXT, reported_id TEXT, reason INTEGER, created_at INTEGER);""")
    gone = lambda i, k: renamed or i < k  # noqa: E731
    db.executemany("INSERT INTO message VALUES (?, ?, ?, ?, ?, '')", [
        (rnd.randbytes(16).hex(), *(("old-1", "old-1") if gone(i, 4200) else (n["id"], rnd.choice(names))),
         rnd.choice(devices), now - rnd.randint(0, 30 * 86_400_000)) for i in range(47_000)])
    db.executemany("INSERT INTO message_blob VALUES (?, ?, ?, '00', 1, 1000, ?)", [
        (rnd.randbytes(16).hex(), *(("old-1", "old-1") if gone(i, 6700) else (n["id"], n["id"])), now) for i in range(9000)])
    db.executemany("INSERT INTO support_report VALUES (?, ?, ?, 1, ?)", [
        (rnd.randbytes(16).hex(), rnd.randbytes(16).hex(), rnd.randbytes(16).hex(), now - i) for i in range(30)])
    db.commit()
    db.close()
    stats = m.config(n) / "stats"
    stats.mkdir(exist_ok=True)
    events = [[now - rnd.randint(0, 7 * 86_400_000), rnd.choice(("leader", "noread")), rnd.choice(names)] for _ in range(500)]
    (stats / "events.json").write_text(json.dumps({"events": [[*e, e[0]] for e in sorted(events)], "until": now, "boot": "b",
                                                   "services": {}, "members": {"1": names[0]}}))
    (stats / "stray-hours.json").write_text(json.dumps(
        {str(now // 3_600_000 - h): [rnd.randint(0, 50_000) for _ in range(16)] for h in range(1, 720)}))
    return d


def live_levels(path: Path) -> None:
    """90 days of hourly levels as the admin node kept them (levels-ENV.db): 60 builds and 80 other levels an hour."""
    import random
    rnd = random.Random(3)
    hour = int(time.time()) // 3600
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE stat (metric TEXT, key TEXT, hour INTEGER, value INTEGER, PRIMARY KEY (metric, key, hour))")
    db.executemany("INSERT INTO stat VALUES (?, '', ?, ?)", [
        (metric, h, rnd.randint(1, 5000)) for h in range(hour - 90 * 24, hour)
        for metric in [f"build:ios/2026{i // 28 + 1:02d}{i % 28 + 1:02d}1200" for i in range(60)]
        + [f"source:s{i}" for i in range(75)] + ["active-24h", "active-48h", "queue-envelopes", "open-errors", "attested"]])
    db.commit()
    db.close()


@pytest.mark.skipif(not Path(OY).is_file(), reason="needs oy built (cargo build)")
def test_a_live_nodes_figures_go_into_the_mesh_through_the_hubs_own_limit(tmp_path):
    """15 Dec, live: a node's stray rows alone were 112 KB, the hub takes 65 KB a request (413): nothing went in. The
    same sizes through the same route: every part of every node, the levels, the slow figures, the incidents."""
    sys.path.insert(0, str(ADMIN))
    import rows
    m = Mesh(tmp_path)
    try:
        m.up()
        nodes = m.mesh.nodes()
        first = nodes[0]
        for i, n in enumerate(nodes):
            m.node_stats(n, live_sized(m, n, renamed=i == 1))  # (asserts nothing was refused)
        hub = rows.Hub(m.sock(first))
        parts = rows.node_parts(hub.rows(("node",))["rows"])
        for n in nodes:
            assert {"now", "probe", "events", "stray", "stray-hours"} <= set(parts[n["id"]]), (n["id"], list(parts[n["id"]]))
        size = {k: len(json.dumps(b)) for _, k, _, _, b in hub.rows(("node",))["rows"]}
        print("node rows:", size)
        assert sum(v for k, v in size.items() if k.startswith(first["id"] + "/")) < 60_000, "a node's rows stay small"
        # The incidents the admin node kept, one of them found by another page already (it started first): not twice.
        state = m.config(first) / "state"
        incidents_db(state / "incidents.db")
        now = int(time.time() * 1000)
        hub.change(put=[{"kind": "incident", "key": "4242", "body": {"v": {
            "source": "journal", "key": "", "kind": "hub", "start": now - 3_600_000, "end": now - 3_500_000,
            "last": now - 3_500_000, "nodes": ["hub-2"], "cause": "found by another page", "planned": False}}}])
        live_levels(state / "levels-live.db")
        for n in nodes:
            m.page(n)
        wait_until(lambda: (state / "incidents.db.migrated").exists(), 60, "the incidents of before taken in")
        listed = [i["id"] for i in m.get(nodes[1], "/incidents.json?hub=live")]  # (others: of the made-up events)
        assert 4242 not in listed and listed.count(7) == 1, "the kept one in its place"
        assert ["incident", "8"] in [r[:2] for r in hub.rows(("incident",))["rows"]]
        for n in nodes:
            r = subprocess.run([sys.executable, "-I", str(ADMIN / "users.py")], capture_output=True, text=True, timeout=300,
                               env=m.env(n))
            assert r.returncode == 0 and "levels:" not in r.stderr, r.stderr[-1000:]
        seen = [m.get(n, "/users.json")["live"] for n in nodes]
        assert not any("mesh" in (s.get("errors") or {}) for s in seen), [s.get("errors") for s in seen]
        assert len(json.dumps(seen[0]["build_levels"])) > 300_000, "as large as live"
        assert seen[0]["build_levels"] == seen[1]["build_levels"] == seen[2]["build_levels"], "one node's, on every page"
        assert len(hub.rows(("level",))["rows"]) == 48
    finally:
        m.finish()
