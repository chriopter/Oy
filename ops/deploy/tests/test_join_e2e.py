"""oy-deploy's join, end to end on this machine: two real oy hubs on loopback, the join steps of `add` as they run on
a server (systemctl a stub that starts the hub with join.env), the authorization signed here with an operator key that
only stdin carries. Needs OY_DEPLOY_TEST_OY: an oy built with Murmur's join authorizations."""
import json
import os
import shlex
import socket
import subprocess
import time
from pathlib import Path

import pytest

from oy_deploy import config, run, steps

OY = os.environ.get("OY_DEPLOY_TEST_OY")
pytestmark = pytest.mark.skipif(not OY, reason="OY_DEPLOY_TEST_OY: an oy binary to join with")


def port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def node(tmp: Path, i: int) -> config.Node:
    n = config.Node(id=f"hub-{i}", zone=f"z{i}", ssh="local", mesh=f"127.0.0.1:{port()}",
                    listen=f"127.0.0.1:{port()}", etc=str(tmp / f"etc-{i}"), data=str(tmp / f"data-{i}"), bin=OY,
                    run_as="")
    n.mesh_listen = n.mesh
    return n


def env(n: config.Node, keys: Path) -> dict:
    return {"YO_CONFIG": f"{n.etc}/hub.toml", "YO_DB": ":memory:", "YO_BLOB_DIR": f"{n.data}/blobs",
            "YO_BLOB_MIN_FREE_MB": "0", "YO_LIMITS": "unlimited",
            "YO_SERVER_CERT_FILE": str(keys / "server.cert"), "YO_ZK_PARAMS_FILE": str(keys / "zk.params"),
            "TOKIO_WORKER_THREADS": "2"}


def test_add_joins_a_node_with_an_authorization_signed_here(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    subprocess.run([OY, "test-keys", str(keys)], check=True, capture_output=True)
    made = subprocess.run([OY, "operator-key", "new", str(tmp_path / "op.key")], check=True, capture_output=True,
                          text=True)
    pin, seed = made.stdout.strip(), (tmp_path / "op.key").read_text().strip()
    (tmp_path / "op.key").unlink()  # as in the password manager: from here on in memory only
    one, two = node(tmp_path, 1), node(tmp_path, 2)
    s = config.parse({"mesh_name": "e2e", "operator_keys": [pin]})
    s.nodes = [one, two]
    s.local_binary = OY
    for n, peers in ((one, [one]), (two, [one, two])):
        Path(n.etc).mkdir()
        Path(n.etc, "hub.toml").write_text(f'listen = "{n.listen}"\n[mail]\nenabled = true\n')
        Path(n.etc, "murmur.toml").write_text(config.murmur_toml(s, n, peers))
    log = tmp_path / "hubs.log"
    procs = []
    try:
        procs.append(subprocess.Popen([OY], env={**env(one, keys), "YO_MURMUR_NEW_MESH": "1"}, stdout=log.open("a"),
                                      stderr=subprocess.STDOUT))
        assert wait(lambda: run.done("online", run.probe(one), run.Printer()), 60), log.read_text()
        assert json.loads(subprocess.run(steps.mesh_cmd(one, "status", "--json"), shell=True, capture_output=True,
                                         text=True).stdout)["trust"] == {"mesh": "e2e", "operator_keys": [pin]}

        # systemctl, as on a server: `restart oy` starts the new node's hub with join.env's YO_MURMUR_JOIN.
        stub = tmp_path / "bin"
        stub.mkdir()
        hub_env = " ".join(f"{k}={shlex.quote(v)}" for k, v in env(two, keys).items())
        (stub / "systemctl").write_text(f"""#!/bin/bash
[ "$1" = restart ] || exit 0
set -a; . {tmp_path}/run/join.env; set +a
env {hub_env} {OY} >>{log} 2>&1 &
echo $! > {tmp_path}/hub-2.pid
""")
        (stub / "systemctl").chmod(0o755)
        monkeypatch.setenv("PATH", f"{stub}:{os.environ['PATH']}")
        plan = steps.join(s, one, two)
        for st in plan:
            st.script = st.script.replace("/run/oy-deploy", str(tmp_path / "run"))
        shown = []
        runner = run.Runner({"operator-key": seed}, poll=0.5, timeout=120, observer=Quiet(shown))
        runner.run(plan)
        procs.append(Pid(tmp_path / "hub-2.pid"))
        assert seed not in "\n".join(shown) and not (tmp_path / "run" / "join.env").exists(), "dropped once online"
        assert runner.values["node-key"] == subprocess.run(steps.mesh_cmd(two, "node-key", "public"), shell=True,
                                                           capture_output=True, text=True).stdout.strip()
        assert runner.values["contact"].startswith(f"{one.mesh}=")
        members = json.loads(subprocess.run(steps.mesh_cmd(one, "status", "--json"), shell=True,
                                            capture_output=True, text=True).stdout)["members"]
        assert {m["id"] for m in members} == {"hub-1", "hub-2"}, members

        # Run again: a member is not joined twice, and nothing restarts it.
        before = (tmp_path / "hub-2.pid").read_text()
        run.Runner({"operator-key": seed}, poll=0.5, timeout=120, observer=Quiet([])).run(plan)
        assert (tmp_path / "hub-2.pid").read_text() == before
    finally:
        for p in procs:
            p.kill()


def wait(check, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.3)
    return False


class Quiet(run.Printer):
    def __init__(self, lines):
        self.lines = lines

    def step(self, step, state):
        self.lines.append(f"{state} {step.title}")

    def log(self, text):
        self.lines.append(text)

    def progress(self, *a):
        pass

    def countdown(self, s):
        pass


class Pid:
    def __init__(self, path: Path):
        self.pid = int(path.read_text())

    def kill(self):
        try:
            os.kill(self.pid, 9)
        except ProcessLookupError:
            pass
