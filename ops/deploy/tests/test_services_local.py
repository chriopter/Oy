"""Oy's services (spec 4.5) on a local mesh of three nodes, with the real binaries: `oy-client serve` as the service,
pinned on every node, linking itself through its node. A message is answered once; a claim held by a node that dies
is taken over; a timer set by a node that dies fires once elsewhere; a web call goes to any node that is up; two nodes
writing one state row: one wins; a removed state row goes from every node a while later, and a writer holding an old
version stays refused. Skipped without the binaries, as test_local.py's mesh test (CI builds them)."""

import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from oy_deploy import local

REPO = Path(__file__).resolve().parents[3]


def binary(var: str, name: str) -> str | None:
    p = os.environ.get(var) or str(REPO / "target" / "debug" / name)
    return p if Path(p).is_file() else None


OY, CLIENT = binary("OY_BIN", "oy"), binary("OY_CLIENT_BIN", "oy-client")
COMMIT = "abcdef1234567890"
# The pins file as oy-deploy writes it (spec 4.5): one service, its folder, how every service starts.
PINS = (f'app = "demo"\ncommit = "{COMMIT[:7]}"\nservices = {{ bot = "bin" }}\n'
        '[process.main]\nprogram = "{dir}/oy-client"\nargv = ["serve"]\n')
API_HOST = "api.services.test"
EPOCH_50US = 1_767_225_600 * 20_000


def inbox_id(node: int, ms: int) -> int:
    """An inbox id as node `hub-N` gives one at `ms` (Oy's db/inbox.rs)."""
    return (((ms * 20 - EPOCH_50US) << 4) << 10) | node


class Mesh:
    def __init__(self, tmp: Path):
        self.root = tmp / "oy-local"
        self.lines: list[str] = []
        self.local = local.Local(self.root, OY, out=self.lines.append)
        self.env = {**os.environ, "XDG_DATA_HOME": str(tmp), "OY_LOCAL": str(self.root)}
        for var in ("OY_HUB", "OY_STATE"):
            self.env.pop(var, None)
        self.seen: dict[str, list[str]] = {}

    def node(self, i: int) -> dict:
        return self.local.nodes()[i - 1]

    def client(self, *args, check: bool = True) -> dict:
        r = subprocess.run([CLIENT, *map(str, args)], capture_output=True, text=True, env=self.env, timeout=90)
        out = json.loads(r.stdout or "{}")
        assert not check or out.get("ok"), (args, r.stdout, r.stderr)
        return out

    def oy(self, i: int, *args) -> str:
        return self.local.run([*args, "--config", "oy.toml"], self.local.dir(self.node(i)))

    def socket(self, i: int, method: str, path: str, body=None) -> tuple[int, dict | None]:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(30)
        s.connect(str(local.runtime(self.root, self.node(i)["id"]) / "bot" / "oy.sock"))
        data = json.dumps(body) if body is not None else ""
        s.sendall((f"{method} {path} HTTP/1.1\r\nhost: oy\r\nconnection: close\r\ncontent-type: application/json\r\n"
                   f"content-length: {len(data)}\r\n\r\n{data}").encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
        s.close()
        head, _, rest = out.partition(b"\r\n\r\n")
        return int(head.split()[1]), (json.loads(rest) if rest.strip() else None)

    def kill(self, i: int) -> None:
        """The node dies at once (its service child with it)."""
        n = self.node(i)
        os.kill(self.local.pid(n), signal.SIGKILL)
        (self.local.dir(n) / "oy.pid").unlink(missing_ok=True)

    def alive(self) -> int:
        return next(i for i in (1, 2, 3) if self.local.pid(self.node(i)))

    def texts(self, user: str) -> list[str]:
        """What `user` received so far, all of it: synced at a node that is up."""
        answer = self.client("--node", self.alive(), user, "sync", "2", check=False)
        if not answer.get("ok"):  # a node just killed, its long poll still counted: a moment later
            time.sleep(1)
            return self.seen.setdefault(user, [])
        got = answer["events"]
        self.seen.setdefault(user, []).extend(
            ev["content"]["text"] for ev in got if ev.get("event") == "message" and ev["content"].get("kind") == "text")
        return self.seen[user]

    def wait_for(self, user: str, start: str, timeout: float) -> list[str]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            hits = [t for t in self.texts(user) if t.startswith(start)]
            if hits:
                return hits
        raise AssertionError(f"no {start!r} for {user} within {timeout:.0f} s; got {self.seen.get(user)}")

    def log(self, i: int) -> str:
        return (self.local.dir(self.node(i)) / "oy.log").read_text(errors="replace")

    def start_bot(self, nodes: int = 3, names: tuple[str, ...] = ("bot",)) -> None:
        """Three nodes, the service `bot` pinned on each and added; its first account made by hand on hub-1."""
        self.local.up()
        for _ in range(nodes - 1):
            self.local.add()
        # The services checkout: its commit and the program; the pin on every node.
        checkout = self.root / "services"
        (checkout / "bin").mkdir(parents=True)
        (checkout / "COMMIT").write_text(COMMIT + "\n")
        shutil.copy2(CLIENT, checkout / "bin" / "oy-client")  # inside the checkout: Oy refuses a link out of it
        # Its definition: it has an address from outside (`external`); without it its web calls are `404`.
        (checkout / "bin" / "bin.toml").write_text('names = ["BIN"]\nabout = "a"\ntriggers = ["yo"]\nexternal = true\n')
        pins = PINS.replace('{ bot = "bin" }', "{ " + ", ".join(f'{n} = "bin"' for n in names) + " }")
        for i in range(1, nodes + 1):
            (self.local.dir(self.node(i)) / "services.toml").write_text(pins)
        # The first instance's account, made by hand on hub-1; the others link themselves.
        for name in names:
            first = self.local.dir(self.node(1)) / "services" / name / "client"
            self.client("--state", first, "--node", 1, "register", name)
        self.local.down(purge=False)
        # The services' API host: `/NAME/…` there is that service's web call (spec 4.5). A top-level key, first.
        for i in range(1, nodes + 1):
            config = self.local.dir(self.node(i)) / "oy.toml"
            config.write_text(f'service_api_host = "{API_HOST}"\n' + config.read_text())
        self.local.up()  # pins are read at start
        for name in names:
            assert f"ok: {name} added" in self.oy(1, "service", "add", name, "demo")

    def rows(self, i: int, sql: str, *args) -> list[tuple]:
        """What node `i`'s copy of the synced tables holds (read only)."""
        path = self.local.dir(self.node(i)) / "murmur-data" / "app.db"
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
        try:
            return db.execute(sql, args).fetchall()
        finally:
            db.close()

    def finish(self) -> None:
        self.local.down(purge=False)
        if local.sandbox() == "user":  # units of a node that was killed and not started again
            subprocess.run(["systemctl", "--user", "stop", "oy-svc-hub-*"], capture_output=True)
        for i in (1, 2, 3):
            try:
                print(f"--- hub-{i} ---\n" + self.log(i)[-3000:])
            except (FileNotFoundError, IndexError):
                pass


@pytest.mark.skipif(not (OY and CLIENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy and oy-client built (cargo build)")
def test_a_service_answers_once_from_a_mesh_and_survives_its_nodes(tmp_path):
    m = Mesh(tmp_path)
    try:
        m.start_bot()

        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            listed = json.loads(m.oy(1, "service", "list"))["services"][0]
            linked = [x for x in listed["instances"] if x["device"] is not None]
            if len(linked) == 3:
                break
            time.sleep(1)
        assert len(linked) == 3, listed
        assert listed["sandbox"] == local.sandbox(), listed
        assert len({x["device"] for x in linked}) == 3, "a device each"

        # A message: every instance gets it, one answers.
        m.client("--node", 2, "alice", "register")
        m.client("--node", 2, "alice", "send", "bot", "hi")
        m.wait_for("alice", "echo: hi", 40)
        time.sleep(6)
        assert len([t for t in m.texts("alice") if t.startswith("echo: hi")]) == 1, m.seen

        # State: compare and set through the claims, one after another.
        for _ in range(3):
            m.client("--node", 3, "alice", "send", "bot", "count")
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline and len([t for t in m.texts("alice") if t.startswith("count:")]) < 3:
            pass
        counts = sorted(t.split()[1] for t in m.texts("alice") if t.startswith("count:"))
        assert counts == ["1", "2", "3"], m.seen

        # Two nodes write one state row at the version both read: one wins, the other is told the current one.
        assert m.socket(1, "PUT", "/state/race", {"value": "a", "version": 0}) == (200, {"version": 1})
        status, answer = m.socket(2, "PUT", "/state/race", {"value": "b", "version": 0})
        assert (status, answer["version"], answer["value"]) == (409, 1, "a")
        assert m.socket(3, "GET", "/state/race")[1]["value"] == "a"

        # The claim rule: a message that came in at hub-1 is hub-1's at once, another node's only 3 s later.
        now = int(time.time() * 1000)
        claim = {"id": "ab" * 16, "inbox": inbox_id(1, now)}
        status, answer = m.socket(2, "POST", "/claim", claim)
        assert status == 202 and answer["retry_ms"] > 0, answer
        status, held = m.socket(1, "POST", "/claim", claim)
        assert status == 200 and held["round"] == 1, held
        assert m.socket(3, "POST", "/claim", claim)[0] == 202, "held by hub-1"
        assert m.socket(1, "POST", "/claim/done", {"id": claim["id"], "round": 1})[0] == 204
        assert m.socket(2, "POST", "/claim", claim)[0] == 409, "done by another"
        old = {"id": "cd" * 16, "inbox": inbox_id(1, now - 11 * 60_000)}
        assert m.socket(2, "POST", "/claim", old)[0] == 410, "too old"

        # A claim held by a node that dies: taken over once its lease runs out, answered once.
        m.client("--node", 1, "alice", "send", "bot", "slow", "8")
        deadline = time.monotonic() + 30
        holder = None
        while holder is None and time.monotonic() < deadline:
            holder = next((i for i in (1, 2, 3) if (m.local.dir(m.node(i)) / "services" / "bot" / "holding").exists()),
                          None)
            time.sleep(0.5)
        assert holder, "nobody claimed the slow one"
        m.kill(holder)
        done = m.wait_for("alice", "slow: done", 90)
        assert len(done) == 1 and f"(hub-{holder})" not in done[0], done
        m.local.up()  # it comes back
        time.sleep(5)
        assert len([t for t in m.texts("alice") if t.startswith("slow: done")]) == 1, m.seen

        # A timer set by a node that dies: it fires once, at another node.
        m.client("--node", 2, "alice", "send", "bot", "remind", "10", "hello")
        setter = int(m.wait_for("alice", "ok, in 10 s", 30)[0].rsplit("hub-", 1)[1].rstrip(")"))
        m.kill(setter)
        fired = m.wait_for("alice", "reminder: hello", 60)
        assert f"(hub-{setter})" not in fired[0], fired
        m.local.up()
        time.sleep(8)
        assert len([t for t in m.texts("alice") if t.startswith("reminder: hello")]) == 1, m.seen

        # A web call while a node is down: the caller's retry reaches another node; answered once.
        m.client("--node", 3, "alice", "send", "bot", "hookme")
        m.wait_for("alice", "hook ready", 30)
        m.kill(1)
        try:
            urllib.request.urlopen(urllib.request.Request(m.local.url(m.node(1)) + "/v1/svc/bot/hook/t", b"x"), timeout=5)
            raise AssertionError("a dead node answered")
        except (urllib.error.URLError, ConnectionError, OSError):
            pass
        # As a webhook sender does: again on 503 (the mesh elects a new leader for a moment, nothing was handled).
        deadline = time.monotonic() + 60
        while True:
            request = urllib.request.Request(m.local.url(m.node(3)) + "/v1/svc/bot/hook/tok?a=1", data=b"ping1",
                                             method="POST")
            try:
                with urllib.request.urlopen(request, timeout=30) as answer:
                    assert answer.status == 200 and json.loads(answer.read())["ok"] is True
                    assert answer.headers["cache-control"] == "no-store"
                    break
            except urllib.error.HTTPError as refused:
                assert refused.code == 503 and time.monotonic() < deadline, refused
                time.sleep(1)
        m.wait_for("alice", "hook: ping1", 30)
        time.sleep(4)
        assert len([t for t in m.texts("alice") if t.startswith("hook: ping1")]) == 1, m.seen
        # The same call through the API host, at another node: `/bot/…` there is `/v1/svc/bot/hook/…`.
        deadline = time.monotonic() + 60
        while True:
            request = urllib.request.Request(m.local.url(m.node(2)) + "/bot/tok?a=1", data=b"ping2", method="POST",
                                             headers={"host": API_HOST})
            try:
                with urllib.request.urlopen(request, timeout=30) as answer:
                    assert answer.status == 200 and json.loads(answer.read())["ok"] is True
                    break
            except urllib.error.HTTPError as refused:
                assert refused.code == 503 and time.monotonic() < deadline, refused
                time.sleep(1)
        m.wait_for("alice", "hook: ping2", 30)
        # Not pinned, or the hub's own routes on the API host: `404`, nothing of them told.
        for url, host in [("/v1/svc/nobody/hook/x", None), ("/nobody/x", API_HOST), ("/", API_HOST),
                          ("/v1/hub-key", API_HOST)]:
            with pytest.raises(urllib.error.HTTPError) as unknown:
                headers = {"host": host} if host else {}
                urllib.request.urlopen(urllib.request.Request(m.local.url(m.node(3)) + url, headers=headers), timeout=5)
            assert unknown.value.code == 404, url
        m.local.up()

        # Secrets: names only in the list; the instances restart with them.
        r = subprocess.run([OY, "service", "secret", "set", "bot", "API_KEY", "--config", "oy.toml"], input="s3cret\n",
                           capture_output=True, text=True, cwd=m.local.dir(m.node(2)),
                           env={**os.environ, "MURMUR_CONFIG": "", "YO_CONFIG": ""})
        assert r.returncode == 0, r.stderr
        listed = m.oy(1, "service", "list")
        assert "API_KEY" in listed and "s3cret" not in listed
    finally:
        m.finish()


@pytest.mark.skipif(not (OY and CLIENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy and oy-client built (cargo build)")
@pytest.mark.skipif(local.sandbox() != "user", reason="needs a systemd of this user (the runner is its unit)")
def test_every_service_runs_again_after_the_runner_started_anew(tmp_path):
    """The runner stopped and started again (a crash, an OOM, by hand, a new unit): its status files of before still
    say the services run. Oy starts every service of the node again, not just the first; none waits for ever."""
    m = Mesh(tmp_path)
    names = ("bot", "bot2")

    def here() -> dict:
        listed = json.loads(m.oy(1, "service", "list"))["services"]
        return {s["name"]: s["here"] or {} for s in listed}

    def pid_alive(pid) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except (TypeError, ProcessLookupError):
            return False
        except PermissionError:
            return True

    def running(seen: dict, before: dict) -> dict:
        """The main pid of each service the runner runs now, alive and not one of `before`."""
        out = {}
        for name in names:
            status = seen.get(name, {}).get("status") or {}
            pid = ((status.get("processes") or {}).get("main") or {}).get("pid")
            if status.get("running") and pid_alive(pid) and pid != before.get(name):
                out[name] = pid
        return out

    try:
        m.start_bot(nodes=1, names=names)
        deadline = time.monotonic() + 90
        while len(first := running(here(), {})) < len(names):
            assert time.monotonic() < deadline, here()
            time.sleep(1)
        unit = here()["bot"]["runner"][0]

        # Stopped as a crash or an operator would, a while, then started again.
        subprocess.run(["systemctl", "--user", "stop", unit], check=True, capture_output=True)
        time.sleep(4)
        subprocess.run(["systemctl", "--user", "start", unit], check=True, capture_output=True)

        deadline = time.monotonic() + 60
        while len(again := running(here(), first)) < len(names):
            assert time.monotonic() < deadline, (first, here(), m.log(1)[-3000:])
            time.sleep(1)
        assert set(again) == set(names), again
    finally:
        m.finish()


@pytest.mark.skipif(not (OY and CLIENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy and oy-client built (cargo build)")
def test_a_removed_state_row_goes_from_every_node_and_a_stale_writer_is_refused(tmp_path, monkeypatch):
    """A removed key keeps its row (its key, value null, its version) a while, then every node drops it, through the
    mesh like any write; a writer still holding an old version is refused at any node, nothing written back."""
    monkeypatch.setenv("YO_TEST_SVC_GONE_MS", "8000")  # a day on a hub
    monkeypatch.setenv("YO_TEST_SVC_SWEEP_MS", "1000")  # an hour on a hub
    m = Mesh(tmp_path)
    try:
        m.start_bot()
        def answers(i: int) -> bool:  # a socket file alone may be an earlier run's
            try:
                return m.socket(i, "GET", "/state/kept:alice")[0] == 404
            except OSError:
                return False

        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and not all(answers(i) for i in (1, 2, 3)):
            time.sleep(0.5)
        assert all(answers(i) for i in (1, 2, 3)), "an instance on every node"
        rows = ("SELECT key, value, version, gone_at IS NOT NULL FROM service_state "
                "WHERE service='bot' AND key='kept:alice'")

        def everywhere(sql: str, want, timeout: float = 10) -> None:
            deadline = time.monotonic() + timeout
            while True:
                got = [m.rows(i, sql) for i in (1, 2, 3)]
                if all(g == want for g in got):
                    return
                assert time.monotonic() < deadline, (want, got)
                time.sleep(0.2)

        assert m.socket(1, "PUT", "/state/kept:alice", {"value": "[1]", "version": 0}) == (200, {"version": 1})
        everywhere(rows, [("kept:alice", "[1]", 1, 0)])
        # Removed at hub-2: a tombstone on every node, its key and version kept, then gone from every node.
        assert m.socket(2, "PUT", "/state/kept:alice", {"value": None, "version": 1}) == (200, {"version": 2})
        everywhere(rows, [("kept:alice", None, 2, 1)], timeout=5)
        assert m.socket(3, "GET", "/state/kept:alice") == (404, {"version": 2})
        everywhere(rows, [], timeout=30)
        everywhere("SELECT version FROM service_state_floor WHERE service='bot'", [(2,)])
        for i in (1, 2, 3):
            assert m.socket(i, "GET", "/state/kept:alice") == (404, {"version": 2}), f"hub-{i}"
        # A stale writer, at any node: refused with the current version, nothing written back.
        for i, stale in ((1, 1), (3, 0), (2, 1)):
            assert m.socket(i, "PUT", "/state/kept:alice", {"value": "[9]", "version": stale}) == (
                409, {"value": None, "version": 2}), (i, stale)
        status, answer = m.socket(1, "PUT", "/state/never", {"value": "x", "version": 0})
        assert (status, answer["version"]) == (409, 2), "a key read absent before any went"
        time.sleep(1)
        everywhere(rows, [])
        # The current version holds.
        assert m.socket(3, "PUT", "/state/kept:alice", {"value": "[2]", "version": 2}) == (200, {"version": 3})
        everywhere(rows, [("kept:alice", "[2]", 3, 0)])
    finally:
        m.finish()

