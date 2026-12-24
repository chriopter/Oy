"""`oy-deploy update` through a mesh of three real hubs on loopback, node by node, with the whole update plan as it runs on
a server (systemctl a stub that starts and stops each hub). One hub stops answering while it catches up: the run stops
there, and the same command again goes on. Needs OY_DEPLOY_TEST_OY, an oy to update to; OY_DEPLOY_TEST_OY_OLD, the one
to update from (else the same)."""

import hashlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

from oy_deploy import config, run, steps

from test_join_e2e import Quiet, env, node, wait

OY = os.environ.get("OY_DEPLOY_TEST_OY")
OLD = os.environ.get("OY_DEPLOY_TEST_OY_OLD") or OY
pytestmark = pytest.mark.skipif(not OY, reason="OY_DEPLOY_TEST_OY: an oy binary to update to")

SYSTEMCTL = """#!/bin/bash
service="${{@: -1}}"; dir={tmp}/$service
stop() {{
  [ -e "$dir/pid" ] || return 0
  kill "$(cat "$dir/pid")" 2>/dev/null
  while kill -0 "$(cat "$dir/pid")" 2>/dev/null; do sleep 0.1; done
  rm -f "$dir/pid"
}}
start() {{
  [ -e "$dir/pid" ] && return 0
  set -a; . "$dir/env"; [ -e {tmp}/run/join.env ] && . {tmp}/run/join.env; set +a
  setsid "$dir/oy" --config "$YO_CONFIG" >>"$dir/log" 2>&1 </dev/null &
  echo $! > "$dir/pid"
}}
case "$1" in
  restart) stop; start ;;
  start) start ;;
  show) printf 'LoadState=loaded\nWorkingDirectory=\nEnvironment=\nEnvironmentFiles=%s (ignore_errors=no)\n' {tmp}/$2/env ;;
  cat) cat {tmp}/$2/unit ;;
esac
exit 0
"""
# What the unit's environment files make of an empty environment, as nodeconf.py asks systemd.
SYSTEMD_RUN = """#!/bin/bash
for a; do case "$a" in EnvironmentFile=*) file=${a#EnvironmentFile=} ;; esac; done
exec env -i /bin/bash -c 'set -a; . "$1"; exec /usr/bin/env -0' _ "$file"
"""


class Freezes(Quiet):
    """Stops the hub (SIGSTOP) as the wait to catch up begins."""

    def __init__(self, lines, pid):
        super().__init__(lines)
        self.pid = pid

    def step(self, step, state):
        super().step(step, state)
        if step.wait == "sync" and state == "run":
            os.kill(self.pid, signal.SIGSTOP)


def status(n: config.Node) -> dict:
    r = subprocess.run(steps.mesh_cmd(n, "status", "--json"), shell=True, capture_output=True, text=True, timeout=60)
    return json.loads(r.stdout) if r.returncode == 0 else {}


def test_three_nodes_one_after_the_other_and_one_that_stops_answering(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    subprocess.run([OLD, "test-keys", str(keys)], check=True, capture_output=True)
    pin = subprocess.run([OLD, "operator-key", "new", str(tmp_path / "op.key")], check=True, capture_output=True,
                         text=True).stdout.strip()
    seed = (tmp_path / "op.key").read_text().strip()
    nodes = [node(tmp_path, i) for i in (1, 2, 3)]
    s = config.parse({"mesh_name": "e2e", "operator_keys": [pin]})
    s.nodes, s.local_binary = nodes, OLD
    (tmp_path / "bin").mkdir()
    for name, text in (("systemctl", SYSTEMCTL.format(tmp=tmp_path)), ("systemd-run", SYSTEMD_RUN)):
        (tmp_path / "bin" / name).write_text(text)
        (tmp_path / "bin" / name).chmod(0o755)
    monkeypatch.setenv("OY_CHECK_REASON", str(tmp_path / "check-config.out"))
    monkeypatch.setenv("PATH", f"{tmp_path}/bin:{os.environ['PATH']}")
    for i, n in enumerate(nodes, 1):
        n.service = f"oy-{i}"
        here = tmp_path / n.service
        here.mkdir()
        n.bin = str(here / "oy")
        shutil.copy2(OLD, n.bin)
        Path(n.etc).mkdir()
        Path(n.etc, "hub.toml").write_text(f'listen = "{n.listen}"\n[mail]\nenabled = true\n')
        Path(n.etc, "murmur.toml").write_text(config.murmur_toml(s, n, nodes[:i]))
        # In a file, as on a server: another node's database would be this one's after a restart.
        lines = {**env(n, keys), "YO_DB": f"{n.data}/yo.sqlite", "MURMUR_CONFIG": f"{n.etc}/murmur.toml"}
        Path(n.data).mkdir(exist_ok=True)
        (here / "unit").write_text(f"[Service]\n{config.exec_start(n)}\n")
        (here / "env").write_text("".join(f"{k}={shlex.quote(v)}\n" for k, v in lines.items()))
    first = tmp_path / "oy-1" / "env"
    pid = lambda n: int((tmp_path / n.service / "pid").read_text())  # noqa: E731
    log = lambda n: (tmp_path / n.service / "log").read_text()[-3000:]  # noqa: E731

    def here(plan):
        for st in plan:
            st.script = (st.script.replace("/run/oy-deploy", str(tmp_path / "run"))
                         .replace("/etc/systemd/system", str(tmp_path / "units")).replace("-o root -g root", ""))
        return plan

    digest = hashlib.sha256(Path(OY).read_bytes()).hexdigest()

    def update(n, observer, silent=run.SILENT_S):
        runner = run.Runner(observer=observer, poll=0.5, timeout=120)
        runner.silent = silent
        runner.run(here(steps.update_plan(n, OY, digest, alone=False, mesh=nodes)))

    try:
        first.write_text(first.read_text() + "YO_MURMUR_NEW_MESH=1\n")
        subprocess.run(["systemctl", "start", "oy-1"], check=True)
        assert wait(lambda: run.done("online", run.probe(nodes[0]), run.Printer()), 60), log(nodes[0])
        first.write_text(first.read_text().replace("YO_MURMUR_NEW_MESH=1\n", ""))
        for n in nodes[1:]:
            run.Runner({"operator-key": seed}, poll=0.5, timeout=120, observer=Quiet([])).run(
                here(steps.join(s, nodes[0], n)))
        seats = lambda n: len((status(n).get("seats") or {}).get("voters") or [])  # noqa: E731
        assert wait(lambda: all(seats(n) == 3 for n in nodes), 60), [status(n).get("seats") for n in nodes]
        # Murmur calls no update safe for 5 minutes after a join: waited for, as an operator does.
        assert wait(lambda: all(status(n)["upgrade"]["safe"] for n in nodes), 400), status(nodes[0])["upgrade"]

        said: list[str] = []
        update(nodes[0], Quiet(said))
        assert "ok catch up" in said and said.count("ok the leader answers this node") == 3

        # The second stops answering once it is online: not done, and the third stays as it was.
        said, third = [], pid(nodes[2])
        before = Path(nodes[1].bin).read_bytes()

        class Stops(Freezes):
            def step(self, step, state):
                self.pid = pid(nodes[1])
                super().step(step, state)

        with pytest.raises(run.Failed, match="hub-2: this node does not answer"):
            update(nodes[1], Stops(said, 0), silent=5)
        assert "ok wait healthy" in said and "fail catch up" in said and "ok catch up" not in said
        assert pid(nodes[2]) == third
        os.kill(pid(nodes[1]), signal.SIGCONT)

        # The same again goes on: the binary to go back to is still the one of before. Then the third.
        assert wait(lambda: status(nodes[1]).get("serving"), 60), log(nodes[1])
        update(nodes[1], Quiet([]))
        assert Path(nodes[1].bin + ".prev").read_bytes() == before
        update(nodes[2], Quiet([]))
        for n in nodes:
            st = status(n)
            assert Path(n.bin).read_bytes() == Path(OY).read_bytes() and st["serving"], log(n)
            assert len(st["members"]) == 3 and seats(n) == 3, st
        assert sorted(status(n)["role"] for n in nodes) == ["follower", "follower", "leader"]
    finally:
        for n in nodes:
            try:
                os.kill(pid(n), signal.SIGKILL)
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
