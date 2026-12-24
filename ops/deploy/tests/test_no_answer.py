"""A node that does not answer is never done: each wait goes on, stops after a fixed time with a word, before any other
node, and the same command again goes on from there. With a stand-in for the hub here; with three real hubs in
test_update_e2e.py."""

import subprocess
import time

import pytest

from oy_deploy import config, reboot, run, steps

SILENT = [{"reachable": False}, {"reachable": True, "healthy": True, "status": {}},
          {"reachable": True, "healthy": False, "status": {}}]


class Lines(run.Printer):
    def __init__(self):
        self.said = []

    def step(self, step, state):
        self.said.append(f"{state} {step.title}")

    def log(self, text):
        self.said.append(text)

    def progress(self, *a):
        pass


@pytest.mark.parametrize("kind", ["online", "sync", "media"])
@pytest.mark.parametrize("st", SILENT)
def test_no_answer_is_never_done(kind, st):
    assert not run.done(kind, st, Lines())


def test_not_caught_up_while_the_leader_is_not_heard():
    """Restarted, a node knows of nothing newer than its own until it hears the leader: 7 of 7, and lag 0."""
    hub = {"role": "follower", "lag": 0, "sync": {"done": 7, "total": 7}, "serving": False,
           "stale_reason": "the leader was not heard yet"}
    st = {"reachable": True, "healthy": True, "status": hub}
    assert not run.done("sync", st, Lines())
    assert run.done("sync", {**st, "status": {**hub, "serving": True}}, Lines())
    n = config.Node("hub-1", "z", "local")
    assert reboot.problems([n], lambda _: st)[0] == ["hub-1: not serving (the leader was not heard yet)"]


def hub(tmp_path, name="hub-1"):
    """A node whose `oy status` says what the file `says` holds: nothing, and an error, without it."""
    oy = tmp_path / f"{name}-oy"
    oy.write_text(f'#!/bin/sh\ncat {tmp_path}/{name}-says 2>/dev/null\n')
    oy.chmod(0o755)
    return config.Node(name, "z", "local", bin=str(oy), run_as="", listen="127.0.0.1:1")


CAUGHT_UP = '{"role":"follower","lag":0,"sync":{"done":7,"total":7},"media":{"starts_in":0,"done":0,"total":0}}'


@pytest.mark.parametrize("kind", ["sync", "media"])
def test_it_stops_there_with_a_word_and_goes_on_when_run_again(tmp_path, kind):
    n, other = hub(tmp_path), hub(tmp_path, "hub-2")
    plan = [steps.Step(kind, "wait", n, wait=kind),
            steps.Step("update", "the next node", other, f"touch {tmp_path}/touched\n")]
    seen = Lines()
    runner = run.Runner(observer=seen, poll=0.05, timeout=60)
    runner.silent = 0.5
    began = time.monotonic()
    with pytest.raises(run.Failed, match="hub-1: this node does not answer .*run the same command again"):
        runner.run(plan)
    assert time.monotonic() - began < 20 and "fail wait" in seen.said and not (tmp_path / "touched").exists()
    (tmp_path / "hub-1-says").write_text(CAUGHT_UP)
    runner.run(plan)
    assert (tmp_path / "touched").exists()


def test_an_answer_begins_the_silence_anew(tmp_path, monkeypatch):
    """Busy, a node may miss an answer now and then: only one silence as long as the limit stops the run."""
    clock = [0.0]
    behind = {"reachable": True, "healthy": True, "status": {"role": "follower", "sync": {"done": 1, "total": 9}}}
    ready = {"reachable": True, "healthy": True, "status": {"role": "follower", "sync": {"done": 9, "total": 9}}}
    answers = iter([SILENT[0]] * 4 + [behind] + [SILENT[0]] * 4 + [ready])
    monkeypatch.setattr(run, "probe", lambda n: next(answers))
    monkeypatch.setattr(run.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(run.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    runner = run.Runner(observer=Lines(), poll=60, timeout=3600)
    runner.run([steps.Step("sync", "wait", hub(tmp_path), wait="sync")])
    assert next(answers, None) is None


@pytest.mark.parametrize("st", [{"reachable": True, "healthy": False, "status": {}}, SILENT[1],
                                {"reachable": True, "healthy": True, "status": {"role": "follower", "serving": False}}])
def test_a_node_that_does_not_serve_replaces_none_in_rotation(st):
    """Its connector may still run (the watch stops it after three failed checks): out of rotation for the restart
    only beside one whose hub answers."""
    s = config.parse({"mesh_name": "yo", "operator_keys": ["ab" * 32],
                      "ingress": {"token_command": ["false"], "hostname": "hub.example.org"},
                      "node": [{"id": f"hub-{i}", "zone": f"z{i}", "ssh": f"root@192.0.2.{i}", "ingress": True}
                               for i in (1, 2)]})
    answers = {"hub-1": {"reachable": True, "healthy": True, "status": {"role": "follower"}}, "hub-2": st}
    with pytest.raises(SystemExit, match="only connector in rotation"):
        run.connector_stays(s, s.nodes[0], False, False, lambda _: None,
                            lambda n, unit="": {**answers[n.id], "rotation": "on"})


def test_the_binary_of_before_stays_when_an_update_runs_again(tmp_path):
    """The second run swaps in what runs already: `.prev` stays the one to go back to."""
    n = config.Node("hub-1", "z", "local", bin=str(tmp_path / "oy"), run_as="")
    swap = next(st for st in steps.update_plan(n, "oy", "0" * 64, True) if st.title.startswith("swap binary"))
    (tmp_path / "oy").write_text("before")
    for _ in range(2):
        (tmp_path / "oy.new").write_text("new")
        subprocess.run(run.argv(n, swap.script), check=True)
        assert (tmp_path / "oy").read_text() == "new" and (tmp_path / "oy.prev").read_text() == "before"
