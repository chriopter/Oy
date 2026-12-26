"""Oy's services (spec 4.5) on a local mesh of three nodes, with the real binaries: `oy-client serve` as the service,
pinned on every node, linking itself through its node. A message is answered once; a claim held by a node that dies
is taken over; a timer set by a node that dies fires once elsewhere; a web call goes to any node that is up; two nodes
writing one state row: one wins; a removed state row goes from every node a while later, and a writer holding an old
version stays refused. Skipped without the binaries, as test_local.py's mesh test (CI builds them)."""

import json
import re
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

    def here(self, i: int) -> dict:
        return json.loads(self.oy(i, "service", "list"))["services"][0].get("here") or {}

    def pin(self, i: int, there: bool) -> None:
        """Node `i`'s pin names the program, or one that is not there: its instance stops and does not start again."""
        pins = self.local.dir(self.node(i)) / "services.toml"
        program, gone = 'program = "{dir}/oy-client"', 'program = "{dir}/gone"'
        pins.write_text(pins.read_text().replace(*((gone, program) if there else (program, gone))))

    def wait_stopped(self, *nodes: int) -> None:
        """Until the instances there run no more as their hubs see it (`here.running`): what a hub goes by when it takes a
        web call. The runner says so earlier (`here.status.running`); in between the hub still takes one, its claim,
        which none then answers: a `504`, rightly (15 Dec, CI)."""
        deadline = time.monotonic() + 90
        for i in nodes:
            while self.here(i).get("running"):
                assert time.monotonic() < deadline, f"hub-{i}'s instance still runs"
                time.sleep(0.5)

    def wait_running(self, *nodes: int) -> None:
        deadline = time.monotonic() + 120
        for i in nodes:
            while not ((here := self.here(i)).get("running") and ("pid" in here or (here.get("status") or {}).get("running"))):
                assert time.monotonic() < deadline, f"hub-{i}'s instance does not run"
                time.sleep(0.5)

    def hook(self, i: int, body: str) -> int:
        """A web call for the bot to node `i`: its answer's status."""
        request = urllib.request.Request(self.local.url(self.node(i)) + "/v1/svc/bot/hook/tok", data=body.encode(), method="POST")
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                return answer.status
        except urllib.error.HTTPError as refused:
            return refused.code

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
                          ("/v1/inbox", API_HOST)]:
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
        # Another node than the one it was set at lists what its own copy has, which may be a moment behind.
        deadline = time.monotonic() + 30
        while "API_KEY" not in (listed := m.oy(1, "service", "list")) and time.monotonic() < deadline:
            time.sleep(0.2)
        assert "API_KEY" in listed and "s3cret" not in listed
    finally:
        m.finish()


@pytest.mark.skipif(not (OY and CLIENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy and oy-client built (cargo build)")
def test_a_web_call_where_no_instance_runs_is_answered_by_another_node(tmp_path):
    """A web call at a node whose instance does not run (its program gone, a runner down): handed to the mesh, taken
    by a node whose instance runs, answered once, through the node it came to; nothing of it left in the mesh."""
    m = Mesh(tmp_path)
    try:
        m.start_bot()
        deadline = time.monotonic() + 120
        while len([x for x in json.loads(m.oy(1, "service", "list"))["services"][0]["instances"] if x["device"]]) < 3:
            assert time.monotonic() < deadline
            time.sleep(1)
        m.client("--node", 2, "alice", "register")
        m.client("--node", 2, "alice", "send", "bot", "hookme")
        m.wait_for("alice", "hook ready", 30)
        m.pin(3, False)
        m.wait_stopped(3)
        deadline = time.monotonic() + 60
        while True:
            request = urllib.request.Request(m.local.url(m.node(3)) + "/v1/svc/bot/hook/tok", data=b"handed", method="POST")
            try:
                with urllib.request.urlopen(request, timeout=30) as answer:
                    assert answer.status == 200 and json.loads(answer.read())["ok"] is True
                    assert answer.headers["cache-control"] == "no-store"
                    break
            except urllib.error.HTTPError as refused:
                assert refused.code == 503 and time.monotonic() < deadline, refused
                time.sleep(1)
        got = m.wait_for("alice", "hook: handed", 30)
        assert "(hub-3)" not in got[0], got
        time.sleep(4)
        assert len([t for t in m.texts("alice") if t.startswith("hook: handed")]) == 1, m.seen
        assert m.rows(1, "SELECT count(*) FROM service_hook") == [(0,)], "gone once answered"

        # While the others stop: one of them may take it and not answer any more. Whose claim it is decides what the
        # caller hears: this node's, try again (503: nobody ran it, nor will); another's, 504 (perhaps done).
        claims = "SELECT id, node, done FROM service_claim WHERE service = 'bot'"
        before = {c[0] for c in m.rows(3, claims)}
        m.pin(1, False)
        m.pin(2, False)
        code = m.hook(3, "stopping")
        new = [(node, done) for id_, node, done in m.rows(3, claims) if id_ not in before]
        if code == 503:
            assert ("hub-3", 1) in new and len(m.texts("alice")) == len(set(m.texts("alice"))), new
        else:
            assert code in (200, 504) and any(node in ("hub-1", "hub-2") for node, _ in new), (code, new)

        # It runs nowhere now: the node it came to withdraws it (its own claim, so none takes it later) and says
        # try again; nothing left of it.
        m.wait_stopped(1, 2)
        started = time.monotonic()
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(urllib.request.Request(m.local.url(m.node(3)) + "/v1/svc/bot/hook/tok", data=b"none",
                                                          method="POST"), timeout=30)
        assert refused.value.code == 503 and time.monotonic() - started < 15, refused.value
        time.sleep(2)
        assert m.rows(1, "SELECT count(*) FROM service_hook") == [(0,)]
        assert m.rows(1, "SELECT node, done FROM service_claim WHERE node = 'hub-3' AND done = 1") != [], "withdrawn by its claim"
    finally:
        m.finish()


@pytest.mark.skipif(not (OY and CLIENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy and oy-client built (cargo build)")
def test_a_handed_web_call_whose_withdrawal_fails_a_moment_is_still_a_503(tmp_path, monkeypatch):
    """The node a web call came to withdraws it (its own claim) when nobody took it; that write failing a moment (a
    leader election: here its first two writes, made to fail, then the check of a third that went in) is tried again:
    still `503`, never `504`, and the call never runs afterwards."""
    monkeypatch.setenv("YO_TEST_SVC_WITHDRAW_FAILS", "2")
    monkeypatch.setenv("YO_TEST_SVC_VERIFY_FAILS", "1")
    m = Mesh(tmp_path)
    try:
        m.start_bot()
        for i in (1, 2, 3):  # it runs nowhere
            m.pin(i, False)
        m.wait_stopped(1, 2, 3)
        started = time.monotonic()
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(urllib.request.Request(m.local.url(m.node(3)) + "/v1/svc/bot/hook/tok", data=b"none",
                                                          method="POST"), timeout=30)
        assert refused.value.code == 503, refused.value
        assert time.monotonic() - started < 15, "withdrawn within seconds, not after the whole wait"
        time.sleep(2)
        assert m.rows(1, "SELECT count(*) FROM service_hook") == [(0,)]
        assert m.rows(1, "SELECT node, done FROM service_claim WHERE node = 'hub-3' AND done = 1") != [], "withdrawn"
    finally:
        m.finish()


@pytest.mark.skipif(not (OY and CLIENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy and oy-client built (cargo build)")
def test_a_web_call_answered_503_never_runs_also_when_the_outcome_of_its_hand_over_was_unknown(tmp_path, monkeypatch):
    """A hand-over whose write into the mesh is told as "outcome unknown" (the leader gone before its answer) may be
    there all the same: not a `503` at once, which has the caller send again what another node then runs. Its answer is
    waited for as ever; where it runs nowhere, `503` only once withdrawn, and an instance that starts later runs it not."""
    monkeypatch.setenv("YO_TEST_SVC_HAND_UNKNOWN", "2")
    m = Mesh(tmp_path)
    try:
        m.start_bot()
        deadline = time.monotonic() + 120
        while len([x for x in json.loads(m.oy(1, "service", "list"))["services"][0]["instances"] if x["device"]]) < 3:
            assert time.monotonic() < deadline
            time.sleep(1)
        m.client("--node", 2, "alice", "register")
        m.client("--node", 2, "alice", "send", "bot", "hookme")
        m.wait_for("alice", "hook ready", 60)
        m.pin(3, False)
        m.wait_stopped(3)
        code = m.hook(3, "unknown")
        time.sleep(6)
        ran = [t for t in m.texts("alice") if t.startswith("hook: unknown")]
        assert (code, len(ran)) == (200, 1), (code, ran)
        # Nowhere now; then everywhere again.
        m.pin(1, False)
        m.pin(2, False)
        m.wait_stopped(1, 2)
        assert m.hook(3, "nowhere") == 503
        for i in (1, 2, 3):
            m.pin(i, True)
        m.wait_running(1, 2, 3)
        deadline = time.monotonic() + 60
        while m.hook(1, "again") != 200:
            assert time.monotonic() < deadline
            time.sleep(1)
        m.wait_for("alice", "hook: again", 30)
        time.sleep(4)
        assert [t for t in m.texts("alice") if t.startswith("hook: nowhere")] == [], "never after a 503"
        assert m.rows(1, "SELECT count(*) FROM service_hook") == [(0,)]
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



# ---- a script service as Oy runs it (`oy service-host`, `oy service-script`), with an app's CLI as its account ----

# An app's CLI that speaks Oy (`listen`, `send`, `sync`, `register`, `whois`, `signin --link`), as the service host's
# YO_BIN; without it the tests below are skipped. Its app is `yo` (the CLI's own name for it).
APP_CLI = os.environ.get("OY_TEST_YO_BIN")
SLOW = ('import json, sys\nevent = json.load(sys.stdin)\n'
        'print(json.dumps([{"wait_ms": 5000}, {"send": "yo"}]))\n')


class AppMesh(Mesh):
    """Three nodes with the CLI's app, one script service pinned on each, `{oy}` its programs."""

    def cli(self, state: Path, i: int, *args):
        env = {**os.environ, **self.keys, "YO_STATE": str(state), "YO_HUB": self.local.url(self.node(i)),
               "YO_JSON": "1"}
        r = subprocess.run([APP_CLI, *map(str, args)], capture_output=True, text=True, env=env, timeout=120)
        lines = r.stdout.strip().splitlines()
        try:
            return json.loads(lines[-1]) if lines else {"stderr": r.stderr}
        except json.JSONDecodeError:
            return {"stdout": r.stdout, "stderr": r.stderr}

    def start_service(self, name: str, script: str, pinned=(1, 2, 3), many: bool = False,
                      shared: bool = False) -> None:
        """`pinned`: the nodes that pin it at first (`pin` adds one later); `many`: the app's limits for hundreds of
        accounts from this machine; `shared`: its account through the node's one `yo serve` (`[shared.yo]`), asleep
        after 3 s without work."""
        self.local.up()
        self.local.add()
        self.local.add()
        d1 = self.local.dir(self.node(1))
        (d1 / "yo").mkdir()
        self.local.run(["trust-root", "server", "../root.key", "2", "yo/server.cert"], d1)
        zk = self.local.run(["zk", "new", "yo/zk.params"], d1).strip()
        for i in (1, 2, 3):
            d = self.local.dir(self.node(i))
            if i > 1:
                shutil.copytree(d1 / "yo", d / "yo")
            with open(d / "oy.toml", "a") as f:
                f.write('\n[apps.yo]\nserver_certificate = "yo/server.cert"\nzk_params = "yo/zk.params"\nlink = true\n')
                if many:
                    f.write("[apps.yo.limits]\n" + "".join(f"{k} = 1000000\n" for k in (
                        "accounts_per_ip_per_day", "expensive_per_ip_hour", "anonymous_per_ip_minute",
                        "signed_per_device_minute", "lookup_per_device_day", "requests_per_recipient",
                        "request_recipients_per_sender")))
        # The CLI talks through OHTTP only, with these pinned.
        self.keys = {"YO_TRUST_ROOTS": (self.root / "root.pub").read_text().strip(), "YO_ZK_PARAMS": zk,
                     "YO_OHTTP_KEYS": self.local.run(["ohttp", "public", "ohttp-pq.key", "3", "--mlkem1024"],
                                                     d1).strip()}
        checkout = self.root / "services"
        (checkout / name).mkdir(parents=True)
        (checkout / "COMMIT").write_text(COMMIT + "\n")
        (checkout / name / f"{name}.py").write_text(script)
        (checkout / name / f"{name}.toml").write_text(f'names = ["{name.upper()}"]\nabout = "a"\ntriggers = ["yo"]\n')
        pins = (f'app = "yo"\ncommit = "{COMMIT[:7]}"\nservices = {{ {name} = "{name}" }}\n'
                '[process.script]\nprogram = "{oy}"\nargv = ["service-script", "{checkout}/{dir}/{name}.py"]\n'
                'listen = true\n[process.main]\nprogram = "{oy}"\nargv = ["service-host", "{checkout}/{dir}"]\n'
                f'env = {{ YO_BIN = "{APP_CLI}", SCRIPT_SOCKET = "{{runtime}}/script.sock", '
                'YO_STATE = "{state}/account", SERVICES_DB = "{state}/book.sqlite"'
                + (', YO_SERVE = "{state}/../_shared/yo.sock", SERVICES_IDLE_S = "3"' if shared else '') + ' }\n')
        if shared:  # the node's one `yo serve`: every service's account, in the state's root
            pins += (f'[shared.yo]\nprogram = "{APP_CLI}"\n'
                     'argv = ["serve", "{state}/yo.sock", "--root", "{state}/.."]\n')
        self.pins_text = pins
        for i in pinned:
            self.pin(i)
        self.local.down(purge=False)
        self.local.up()  # the app and the pins are read at start
        state = d1 / "services" / name / "account"
        state.mkdir(parents=True)
        assert "user" in self.cli(state, 1, "register", name.upper()), "the service's account"
        for key, value in self.keys.items():
            r = subprocess.run([OY, "service", "secret", "set", name, key, "--config", "oy.toml"], input=value + "\n",
                               capture_output=True, text=True, cwd=d1,
                               env={**os.environ, "MURMUR_CONFIG": "", "YO_CONFIG": ""})
            assert r.returncode == 0, r.stderr
        assert "ok" in self.oy(1, "service", "add", name, "yo")
        self.wait_linked(len(pinned))

    def pin(self, i: int) -> None:
        """Node `i` pins the service: its instance starts (and links) within seconds."""
        (self.local.dir(self.node(i)) / "services.toml").write_text(self.pins_text)

    def instances(self) -> list[tuple[str, int]]:
        listed = json.loads(self.oy(1, "service", "list"))["services"][0]
        return [(x.get("node"), x["device"]) for x in listed["instances"] if x["device"] is not None]

    def wait_linked(self, n: int, timeout: float = 240) -> None:
        deadline = time.monotonic() + timeout
        while len(self.instances()) < n:
            assert time.monotonic() < deadline, f"not {n} linked: {self.instances()}"
            time.sleep(2)

    def replies(self, state: Path, sender: str) -> int:
        """How many messages from `sender` the account in `state` got so far (synced at a node that is up)."""
        seen = self.seen.setdefault(str(state), [])
        out = self.cli(state, self.alive(), "sync")
        events = out if isinstance(out, list) else out.get("events", [])
        seen += [e for e in events if e.get("type") == "message" and e.get("from") == sender]
        return len(seen)


@pytest.mark.skipif(not (OY and CLIENT and APP_CLI), reason="needs oy, oy-client and an app's CLI (OY_TEST_YO_BIN)")
@pytest.mark.skipif(local.sandbox() != "user", reason="needs a systemd of this user (the runner is its unit)")
def test_a_slow_answer_survives_a_runner_restart_on_the_claim_holder(tmp_path):
    """An answer that waits (`wait_ms` 5 s: a bot thinking, a photo's upload) while the runner of the node that
    claimed it restarts: the Yo is answered once, by another node once the claim ran out. Before, the claim was done
    before the wait, and that Yo went unanswered. Three rounds."""
    # Short paths: the CLI's control socket lies in each account's directory (107 bytes at most).
    import tempfile
    root = Path(tempfile.mkdtemp(prefix="oys", dir="/tmp"))
    m = AppMesh(root)
    try:
        m.start_service("slow", SLOW)
        alice = m.root / "alice"
        alice.mkdir()
        assert "user" in m.cli(alice, 1, "register", "alice_tester", "--human")
        slow = m.cli(alice, 1, "whois", "SLOW")["user"]
        claims = "SELECT id, node, done FROM service_claim WHERE service='slow'"
        answered = []
        for n in range(3):
            before, known = m.replies(alice, slow), {r[0] for r in m.rows(1, claims)}
            m.cli(alice, 1, "send", "SLOW")
            # The Yo's claim, whoever holds it; its runner restarts inside the 5 s wait.
            deadline, holder = time.monotonic() + 30, None
            while holder is None and time.monotonic() < deadline:
                holder = next((node for i, node, _ in m.rows(m.alive(), claims) if i not in known), None)
                time.sleep(0.2)
            assert holder, f"round {n}: no claim"
            time.sleep(1.5)
            subprocess.run(["systemctl", "--user", "restart", f"oy-svc-{holder}-runner.service"], check=True)
            # Answered within the claim's lease and a fallback, then long enough to see a second answer.
            deadline = time.monotonic() + 90
            while m.replies(alice, slow) == before and time.monotonic() < deadline:
                time.sleep(2)
            time.sleep(12)
            answered.append(m.replies(alice, slow) - before)
            time.sleep(10)  # every runner up again before the next round
        assert answered == [1, 1, 1], f"answers per round: {answered}"
    finally:
        m.finish()
        shutil.rmtree(root, ignore_errors=True)


FAST = 'import json, sys\nevent = json.load(sys.stdin)\nprint(json.dumps([{"send": "yo"}]))\n'


@pytest.mark.skipif(not (OY and CLIENT and APP_CLI), reason="needs oy, oy-client and an app's CLI (OY_TEST_YO_BIN)")
@pytest.mark.skipif(local.sandbox() != "user", reason="needs a systemd of this user (the runner is its unit)")
def test_a_bot_with_many_contacts_links_a_new_instance_and_answers(tmp_path):
    """A bot with 400 contacts: a new node pins it, its instance links under the runner's limits (128 tasks a
    process) and, at its first maintenance, delivers to every contact. A thread a contact was past those tasks: a
    refused spawn ended its receiving, alive and idle. Then 5 Yos through the new node: each answered once, by it, and
    nothing in its log of a thread it could not start."""
    import concurrent.futures
    import tempfile
    root = Path(tempfile.mkdtemp(prefix="oyc", dir="/tmp"))
    m = AppMesh(root)
    contacts = int(os.environ.get("OY_TEST_CONTACTS", "400"))
    try:
        m.start_service("ping", FAST, pinned=(1, 2), many=True)
        account = m.local.dir(m.node(1)) / "services" / "ping" / "account"
        users = m.root / "u"
        users.mkdir()

        def person(i: int) -> str:
            state = users / str(i)
            state.mkdir()
            out = m.cli(state, 1 + i % 2, "register", f"user_{i:05d}", "--human")
            return "" if "user" in out else f"register {i}: {out}"

        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            bad = [b for b in pool.map(person, range(contacts)) if b]
        assert not bad, bad[:3]
        # Its contacts: added through its running instance (its listener's control socket).
        def add(i: int):
            # The listener answers a few commands at once ("busy" past them): again a moment later. The hub's own limit on
            # one address (3,000 requests a minute, not to be set): again once its minute is over.
            for attempt in range(40):
                out = m.cli(account, 1, "add", f"user_{i:05d}")
                if isinstance(out, dict) and out.get("user"):
                    return None
                time.sleep(0.5 if "429" not in str(out) else 2 + attempt / 4)
            return f"add {i}: {out}"

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            bad = [b for b in pool.map(add, range(contacts)) if b]
        assert not bad, bad[:3]
        time.sleep(5)
        # hub-3 pins it now: its instance links, then delivers to every contact.
        since = time.strftime("%Y-%m-%d %H:%M:%S")
        m.pin(3)
        m.wait_linked(3)
        time.sleep(20)  # its first maintenance
        log = subprocess.run(["journalctl", "--user", "--no-pager", "-o", "cat", "--since", since,
                              "-u", "oy-svc-hub-3-runner.service"], capture_output=True, text=True).stdout
        bot = m.cli(users / "0", 3, "whois", "PING")["user"]
        claims = "SELECT id, node, done FROM service_claim WHERE service='ping'"
        known = {r[0] for r in m.rows(3, claims)}
        before = {i: m.replies(users / str(i), bot) for i in range(5)}
        for i in range(5):
            m.cli(users / str(i), 3, "send", "PING")
        time.sleep(25)
        got = [m.replies(users / str(i), bot) - before[i] for i in range(5)]
        done_by = sorted(node for i, node, done in m.rows(3, claims) if i not in known and done)
        assert got == [1] * 5, f"answers per Yo: {got}"
        assert done_by == ["hub-3"] * 5, f"the Yos through hub-3 were answered by {done_by}"
        assert "failed to spawn thread" not in log, "a thread it could not start"
    finally:
        m.finish()
        shutil.rmtree(root, ignore_errors=True)


# Thinks 2 s, then answers: time to kill the node that took a Yo before its answer goes.
THINKS = 'import json, sys, time\nevent = json.load(sys.stdin)\ntime.sleep(2)\nprint(json.dumps([{"send": "yo"}]))\n'


@pytest.mark.skipif(not (OY and CLIENT and APP_CLI), reason="needs oy, oy-client and an app's CLI (OY_TEST_YO_BIN)")
@pytest.mark.skipif(local.sandbox() != "user", reason="needs a systemd of this user (the runner is its unit)")
def test_a_yo_is_answered_first_where_it_came_in_once_and_by_another_if_that_node_dies(tmp_path):
    """Local first (spec 4.5): a Yo through hub-3 is answered by hub-3 at once, no claim before it, its claim and done
    written after in one: once each, done by hub-3, and its log says so. hub-3 dies (its runner with it) while its
    script thinks: another node answers, once. A node of a release before in the mesh: nobody answers first, each Yo
    once all the same."""
    import tempfile
    root = Path(tempfile.mkdtemp(prefix="oyl", dir="/tmp"))
    m = AppMesh(root)
    try:
        since = time.strftime("%Y-%m-%d %H:%M:%S")
        m.start_service("ping", THINKS)
        alice = m.root / "alice"
        alice.mkdir()
        assert "user" in m.cli(alice, 1, "register", "alice_tester", "--human")
        bot = m.cli(alice, 1, "whois", "PING")["user"]
        claims = "SELECT id, node, done FROM service_claim WHERE service='ping'"

        def round_of(n: int, via: int, wait: float = 30) -> tuple[int, list[str]]:
            known, before = {r[0] for r in m.rows(m.alive(), claims)}, m.replies(alice, bot)
            for _ in range(n):
                m.cli(alice, via, "send", "PING")
            deadline = time.monotonic() + wait
            while m.replies(alice, bot) - before < n and time.monotonic() < deadline:
                time.sleep(1)
            time.sleep(8)  # long enough to see a second answer
            done = sorted(node for i, node, d in m.rows(m.alive(), claims) if i not in known and d)
            return m.replies(alice, bot) - before, done

        # Every node up: hub-3 answers each Yo through it at once.
        got, done_by = round_of(3, 3)
        assert got == 3 and done_by == ["hub-3"] * 3, (got, done_by)
        # Its steps in the log (each minute), never who.
        deadline, log = time.monotonic() + 90, ""
        while "answered at once" not in log and time.monotonic() < deadline:
            time.sleep(5)
            log = subprocess.run(["journalctl", "--user", "--no-pager", "-o", "cat", "--since", since,
                                  "-u", "oy-svc-hub-3-runner.service"], capture_output=True, text=True).stdout
        line = next((l for l in log.splitlines() if "yo steps" in l), "")
        assert "3 answered at once" in line and "sent" in line and "answered twice" not in line, line

        # hub-3 dies while its script thinks: no claim was written, another node answers once.
        known, before = {r[0] for r in m.rows(1, claims)}, m.replies(alice, bot)
        m.cli(alice, 3, "send", "PING")
        time.sleep(1)
        subprocess.run(["systemctl", "--user", "kill", "-s", "KILL", "oy-svc-hub-3-runner.service"], check=True)
        m.kill(3)
        deadline = time.monotonic() + 90
        while m.replies(alice, bot) == before and time.monotonic() < deadline:
            time.sleep(2)
        time.sleep(10)
        assert m.replies(alice, bot) - before == 1, "answered once by another"
        taken = [node for i, node, d in m.rows(1, claims) if i not in known and d]
        assert taken and taken[0] != "hub-3", taken
        m.local.up()
        time.sleep(15)
        assert m.replies(alice, bot) - before == 1, "answered again once hub-3 came back"

        # hub-2 as a node of a release before: nobody answers first, each Yo once all the same.
        m.local.stop(m.node(2))
        m.local.start(m.node(2), {"YO_TEST_OLD_SERVICES": "1"})
        time.sleep(10)
        got, done_by = round_of(3, 3, wait=60)
        assert got == 3 and len(done_by) == 3, (got, done_by)
    finally:
        m.finish()
        shutil.rmtree(root, ignore_errors=True)


def here(m: "AppMesh", i: int) -> dict:
    return json.loads(m.oy(i, "service", "list"))["services"][0]["here"] or {}


@pytest.mark.skipif(not (OY and CLIENT and APP_CLI), reason="needs oy, oy-client and an app's CLI (OY_TEST_YO_BIN)")
@pytest.mark.skipif(local.sandbox() != "user", reason="needs a systemd of this user (the runner is its unit)")
def test_a_service_sleeps_through_the_node_s_one_yo_and_a_yo_wakes_it(tmp_path):
    """A service's account through the node's one `yo serve`: with nothing to do it sleeps on every node (none of its
    processes runs); a Yo wakes it, is answered once, and it sleeps again. Three rounds, through each node."""
    import tempfile
    root = Path(tempfile.mkdtemp(prefix="oyz", dir="/tmp"))
    m = AppMesh(root)
    try:
        m.start_service("ping", FAST, shared=True)
        alice = m.root / "alice"
        alice.mkdir()
        assert "user" in m.cli(alice, 1, "register", "alice_tester", "--human")
        bot = m.cli(alice, 1, "whois", "PING")["user"]

        def all_asleep(timeout: float) -> None:
            deadline = time.monotonic() + timeout
            while not all(here(m, i).get("asleep") for i in (1, 2, 3)):
                assert time.monotonic() < deadline, [here(m, i) for i in (1, 2, 3)]
                time.sleep(1)

        all_asleep(120)
        took = []
        for n in range(3):
            before = m.replies(alice, bot)
            start = time.monotonic()
            m.cli(alice, 1 + n, "send", "PING")
            deadline = start + 30
            while m.replies(alice, bot) == before:
                assert time.monotonic() < deadline, f"round {n}: no answer"
                time.sleep(0.2)
            took.append(round(time.monotonic() - start, 2))
            time.sleep(6)
            assert m.replies(alice, bot) - before == 1, f"round {n}: answered more than once"
            all_asleep(60)
        print(f"answered after sleeping, seconds (send and sync included): {took}")
    finally:
        m.finish()
        shutil.rmtree(root, ignore_errors=True)


@pytest.mark.skipif(not (OY and CLIENT and APP_CLI), reason="needs oy, oy-client and an app's CLI (OY_TEST_YO_BIN)")
@pytest.mark.skipif(local.sandbox() != "user", reason="needs a systemd of this user (the runner is its unit)")
def test_a_service_that_says_awake_never_sleeps_and_comes_up_again_by_itself(tmp_path):
    """Without `awake` it sleeps (the default). Its definition then says `awake = true`: every node starts it, with no
    Yo for it, and it stays up far past `SERVICES_IDLE_S`. Its process killed, the runner started anew, Oy started
    anew: each time it runs again by itself."""
    import signal
    import tempfile
    root = Path(tempfile.mkdtemp(prefix="oyw", dir="/tmp"))
    m = AppMesh(root)
    nodes = (1, 2, 3)

    def pid(i: int):
        """Its main process at node `i`, alive; none while it sleeps or is down."""
        seen = here(m, i)
        status = seen.get("status") or {}
        found = ((status.get("processes") or {}).get("main") or {}).get("pid")
        if seen.get("asleep") or not status.get("running") or not found or not Path(f"/proc/{found}").exists():
            return None
        return found

    def until(what: str, true, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while not true():
            assert time.monotonic() < deadline, (what, [here(m, i) for i in nodes])
            time.sleep(1)

    try:
        m.start_service("ping", FAST, shared=True)
        until("asleep by default", lambda: all(here(m, i).get("asleep") for i in nodes), 120)
        with open(m.root / "services" / "ping" / "ping.toml", "a") as f:
            f.write("awake = true\n")
        until("started without a Yo", lambda: all(pid(i) for i in nodes), 120)
        up = [pid(i) for i in nodes]
        time.sleep(20)  # `SERVICES_IDLE_S` is 3 here
        assert [pid(i) for i in nodes] == up, "it slept or started anew"

        os.kill(up[0], signal.SIGKILL)
        until("again after a crash", lambda: pid(1) not in (None, up[0]), 90)
        subprocess.run(["systemctl", "--user", "restart", f"oy-svc-{m.node(2)['id']}-runner.service"], check=True)
        until("again after the runner's restart", lambda: pid(2) not in (None, up[1]), 90)
        m.local.down(purge=False)
        m.local.up()
        until("again after Oy's restart", lambda: all(pid(i) for i in nodes), 120)
        time.sleep(20)
        assert all(pid(i) for i in nodes), [here(m, i) for i in nodes]
    finally:
        m.finish()
        shutil.rmtree(root, ignore_errors=True)


def node_memory(m: "AppMesh") -> tuple[int, int, int]:
    """Bytes: the runner's unit (every service's processes and the node's `yo serve`; its anonymous memory, not the
    page cache of the accounts' files), and Oy itself (hub-1, its RSS)."""
    group = subprocess.run(["systemctl", "--user", "show", "-p", "ControlGroup", "--value", "oy-svc-hub-1-runner.service"],
                           capture_output=True, text=True).stdout.strip()
    stat = Path(f"/sys/fs/cgroup{group}/memory.stat").read_text() if group else ""
    runner = next((int(line.split()[1]) for line in stat.splitlines() if line.startswith("anon ")), 0)
    if group:  # each process of it, for the log
        for procs in Path(f"/sys/fs/cgroup{group}").rglob("cgroup.procs"):
            for pid in procs.read_text().split():
                try:
                    status = Path(f"/proc/{pid}/status").read_text()
                except OSError:
                    continue
                name = status.split("Name:")[1].split()[0]
                rss = status.split("VmRSS:")[1].split()[0] if "VmRSS:" in status else "?"
                print(f"  {procs.parent.name}: {name} {rss} kB")
    status = Path(f"/proc/{m.local.pid(m.node(1))}/status").read_text()
    kb = lambda key: int(status.split(key)[1].split()[0]) if key in status else 0
    print(f"  oy: rss {kb('VmRSS:')} kB, anon {kb('RssAnon:')} kB, file {kb('RssFile:')} kB")
    return runner, kb("VmRSS:") * 1024, kb("RssAnon:") * 1024


@pytest.mark.skipif(not (OY and CLIENT and APP_CLI), reason="needs oy, oy-client and an app's CLI (OY_TEST_YO_BIN)")
@pytest.mark.skipif(local.sandbox() != "user", reason="needs a systemd of this user (the runner is its unit)")
def test_many_services_asleep_cost_what_one_does_and_a_cold_one_answers(tmp_path):
    """OY_TEST_SERVICES services (default 40; the release gate 1,000) on one node, each its account through the node's
    one `yo serve`: once all sleep, the node's memory is about that of one service; a Yo to one of them, cold, is
    answered at once (said in seconds), and only that one wakes. With the release's static oy (OY_BIN): Oy itself
    takes under 10 KiB a service asleep and under 70 MiB in all (the release gate: 1,000)."""
    import concurrent.futures
    import tempfile
    n = int(os.environ.get("OY_TEST_SERVICES", "40"))
    root = Path(tempfile.mkdtemp(prefix="oym", dir="/tmp"))
    m = AppMesh(root)
    names = [f"s{i:04d}" for i in range(n)]
    try:
        # One service first: the mesh, the app, the keys; then the others beside it in the pins.
        m.start_service(names[0], FAST, pinned=(1,), many=True, shared=True)
        d1 = m.local.dir(m.node(1))
        checkout = m.root / "services"
        for name in names[1:]:
            (checkout / name).mkdir()
            (checkout / name / f"{name}.py").write_text(FAST)
            (checkout / name / f"{name}.toml").write_text(f'names = ["{name.upper()}"]\nabout = "a"\ntriggers = ["yo"]\n')

        def all_asleep(want: list[str], timeout: float) -> None:
            deadline = time.monotonic() + timeout
            while True:
                listed = {s["name"]: s["here"] or {} for s in json.loads(m.oy(1, "service", "list"))["services"]}
                if all(listed.get(x, {}).get("asleep") for x in want):
                    return
                assert time.monotonic() < deadline, [(x, listed.get(x)) for x in want
                                                     if not listed.get(x, {}).get("asleep")][:3]
                time.sleep(2)

        all_asleep(names[:1], 120)
        one = node_memory(m)

        def account(name: str) -> str:
            state = d1 / "services" / name / "account"
            state.mkdir(parents=True)
            # The hub's own limits on one address (OHTTP's 429) past some hundreds: again, a while later (a
            # registration again finishes one under way).
            for attempt in range(30):
                out = m.cli(state, 1, "register", name.upper())
                if "user" in out:
                    break
                if "already signed up" in str(out):  # a try before made it, its bot marker not yet
                    bot = m.cli(state, 1, "bot", "on")
                    if "error" not in str(bot):
                        break
                time.sleep(2 + attempt)
            else:
                return f"{name}: {out}"
            for key, value in m.keys.items():
                r = subprocess.run([OY, "service", "secret", "set", name, key, "--config", "oy.toml"],
                                   input=value + "\n", capture_output=True, text=True, cwd=d1,
                                   env={**os.environ, "MURMUR_CONFIG": "", "YO_CONFIG": ""})
                if r.returncode:
                    return f"{name}: {r.stderr}"
            return ""

        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            bad = [b for b in pool.map(account, names[1:]) if b]
        assert not bad, bad[:3]
        print("stage: accounts and secrets, no service yet")
        accounts = node_memory(m)
        services = ", ".join(f'{x} = "{x}"' for x in names)
        m.pins_text = re.sub(r"services = \{[^}]*\}", "services = { " + services + " }", m.pins_text)
        m.pin(1)
        time.sleep(3)  # the pins are read again while it runs
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            added = list(pool.map(lambda x: m.oy(1, "service", "add", x, "yo"), names[1:]))
        assert all("ok" in a for a in added), [a for a in added if "ok" not in a][:3]
        all_asleep(names, 60 + n * 2)
        print("stage: all asleep")
        node_memory(m)
        time.sleep(30)
        print("stage: all asleep, 30 s later")
        many = node_memory(m)

        alice = m.root / "alice"
        alice.mkdir()
        assert "user" in m.cli(alice, 1, "register", "alice_tester", "--human")
        cold = names[n // 2]
        bot = m.cli(alice, 1, "whois", cold.upper())["user"]
        start = time.monotonic()
        m.cli(alice, 1, "send", cold.upper())
        sent = time.monotonic()
        while m.replies(alice, bot) == 0:
            assert time.monotonic() - start < 30, "the cold one did not answer"
            time.sleep(0.1)
        took = time.monotonic() - sent
        awake = [s["name"] for s in json.loads(m.oy(1, "service", "list"))["services"]
                 if not (s["here"] or {}).get("asleep")]
        mib = lambda b: round(b / 2**20, 1)
        print(f"{n} services asleep: runner {mib(many[0])} MiB (one: {mib(one[0])}), oy {mib(many[1])} MiB "
              f"(one: {mib(one[1])}, with every account but no service: {mib(accounts[1])}); a cold one answered {took:.2f} s after the send, awake then: {awake}")
        assert awake == [cold], awake
        assert many[0] < one[0] + 32 * 2**20, (one, many)
        # Oy itself: a service asleep costs it a small entry, not its start's leftovers (spec 4.5). Of the accounts
        # and their secrets (the mesh's data, read as any) apart.
        per_service = (many[2] - accounts[2]) / (n - 1)
        print(f"oy per service asleep: {per_service / 1024:.1f} KiB")
        # Measured as the nodes run it: the release's static (musl) oy. A glibc build keeps what starting a thousand
        # services left free in its heap, and says nothing of a node.
        if b"ld-linux" not in Path(OY).read_bytes()[:4096]:
            assert per_service < 10 * 1024, (accounts, many)
            assert many[1] < 70 * 2**20, (one, many)
    finally:
        m.finish()
        shutil.rmtree(root, ignore_errors=True)
