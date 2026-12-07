"""`oy-deploy reboot` (reboot.py): one node at a time, the followers first, the leader last, the mesh healthy before
each; the dry run's plan as a snapshot (fixtures/reboot-dry-run.txt). No SSH: a fake runner and fake probes."""

from pathlib import Path

import pytest

from oy_deploy import cli, config, reboot, run

SNAPSHOT = Path(__file__).parent / "fixtures" / "reboot-dry-run.txt"
PIN = "ab" * 32


def mesh():
    return config.parse({"mesh_name": "yo", "operator_keys": [PIN], "node": [
        {"id": "hub-6", "zone": "region-1", "ssh": "root@192.0.2.2", "mesh": "100.64.0.2:7400"},
        {"id": "hub-8", "zone": "region-2", "ssh": "root@192.0.2.4", "mesh": "100.64.0.4:7400"},
        {"id": "hub-10", "zone": "region-3", "ssh": "root@192.0.2.5", "mesh": "100.64.0.5:7400"}]})


class Runner:
    """Records each step; a capture answers "yes"/"no" (whether the node needs a reboot) and its boot id."""
    dry_run, timeout = False, 60

    def __init__(self, needed):
        self.needed, self.values, self.ran = needed, {}, []

    def run(self, plan):
        for st in plan:
            self.ran.append((st.node.id, st.title))
            if st.capture:
                self.values[st.capture] = ("yes" if st.node.id in self.needed else "no") + f"\nboot-{st.node.id}"


def healthy(leader="hub-6"):
    def probe(n):
        return {"reachable": True, "healthy": True, "status": {"role": "leader" if n.id == leader else "follower",
                                                                "lag": 0}}
    return probe


def go(s, needed, names=(), force=False, probe=None):
    r, lines, booted = Runner(needed), [], []
    done = reboot.reboot(s, list(names), force, r, log=lines.append, poll=0, probe=probe or healthy(),
                         booted=lambda n, old, *_: booted.append((n.id, old)))
    return done, r.ran, booted, lines


def test_the_followers_first_the_leader_last_and_only_those_that_need_it():
    done, ran, booted, lines = go(mesh(), {"hub-6", "hub-10"})
    assert done == ["hub-10", "hub-6"]
    assert ran[:3] == [(x, "unattended upgrades, no automatic reboot (oy-deploy reboot)") for x in ("hub-6", "hub-8", "hub-10")]
    reboots = [(nid, t) for nid, t in ran[3:] if t in ("reboot required?", "hand leadership over (if it leads)", "reboot")]
    assert reboots == [("hub-8", "reboot required?"),
                       ("hub-10", "reboot required?"), ("hub-10", "hand leadership over (if it leads)"), ("hub-10", "reboot"),
                       ("hub-6", "reboot required?"), ("hub-6", "hand leadership over (if it leads)"), ("hub-6", "reboot")]
    assert booted == [("hub-10", "boot-hub-10"), ("hub-6", "boot-hub-6")]
    assert ("hub-10", "safe to update (upgrade blockers)") in ran and ("hub-10", "catch up") in ran
    assert "hub-8: no reboot required" in lines
    assert sum(line.startswith("mesh healthy") for line in lines) == 3  # before the first, after each


def test_force_reboots_each_named_one_and_every_node_stops_rebooting_by_itself():
    done, ran, booted, _ = go(mesh(), set(), names=["hub-6", "hub-8"], force=True)
    assert booted == [("hub-8", "boot-hub-8"), ("hub-6", "boot-hub-6")]
    assert done == ["hub-8", "hub-6"]
    assert ran[:3] == [(x, "unattended upgrades, no automatic reboot (oy-deploy reboot)") for x in ("hub-6", "hub-8", "hub-10")]
    assert {nid for nid, _ in ran[3:]} == {"hub-6", "hub-8"}


def test_the_setting_turns_off_both_ways_a_node_rebooted_by_itself():
    from oy_deploy import steps
    script = steps.UNATTENDED
    assert 'Automatic-Reboot "false"' in script and "Automatic-Reboot-Time" not in script
    assert "systemctl disable --now yo-reboot.timer" in script


def test_an_unhealthy_mesh_is_waited_for_and_then_refused():
    calls = []

    def flaky(n):
        calls.append(n.id)
        if len(calls) <= 3 and n.id == "hub-8":
            return {"reachable": True, "healthy": True, "status": {"role": "follower", "lag": 12}}
        return healthy()(n)
    done, _, _, lines = go(mesh(), {"hub-8"}, probe=flaky)
    assert done == ["hub-8"] and "waiting for the mesh: hub-8: lag 12" in lines
    s = mesh()
    r = Runner(set())
    r.timeout = 0
    with pytest.raises(run.Failed, match="hub-10: unreachable"):
        reboot.reboot(s, [], False, r, log=lambda _: None, poll=0,
                      probe=lambda n: {"reachable": False} if n.id == "hub-10" else healthy()(n))
    assert r.ran == [], "nothing runs while the mesh is not healthy"


def test_problems_name_each_node():
    s = mesh()
    states = {"hub-6": {"reachable": True, "healthy": False}, "hub-8": {"reachable": True, "healthy": True,
                                                                       "status": {"role": "candidate"}},
              "hub-10": {"reachable": True, "healthy": True, "status": {"role": "leader", "lag": 0}}}
    assert reboot.problems(s.nodes, lambda n: states[n.id]) == (["hub-6: hub down", "hub-8: role candidate"], "hub-10")


def test_the_dry_run_prints_the_plan(tmp_path, capsys):
    cfg = tmp_path / "mesh.toml"
    cfg.write_text(f'mesh_name = "yo"\noperator_keys = ["{PIN}"]\n'
                   '[[node]]\nid = "hub-6"\nzone = "region-1"\nssh = "root@192.0.2.2"\n'
                   '[[node]]\nid = "hub-8"\nzone = "region-2"\nssh = "admin@192.0.2.4"\n')
    assert cli.main(["--config", str(cfg), "reboot", "--dry-run"]) == 0
    assert capsys.readouterr().out == SNAPSHOT.read_text()


def test_a_fixed_reboot_time_is_refused():
    with pytest.raises(SystemExit, match="oy-deploy reboot"):
        config.parse({"node": [{"id": "hub-1", "zone": "eu", "ssh": "x", "reboot": "02:40"}]})
