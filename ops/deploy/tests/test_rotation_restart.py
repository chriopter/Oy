"""A node's connector out of rotation around a restart (update, murmur, reboot) and back after its health check: the
steps' place in each plan, their scripts run here against stub tools, the only-connector rule, the dry run."""

import subprocess

import pytest

from oy_deploy import cli, config, reboot, run, steps

PIN = "ab" * 32
URL = "https://hub.example.org/.well-known/yo-hub"


def mesh(mode="token", hostname="hub.example.org"):
    return config.parse({"mesh_name": "example", "operator_keys": [PIN],
                         "ingress": {"token_command": ["false"], "hostname": hostname, "mode": mode},
                         "node": [{"id": "hub-1", "zone": "region-1", "ssh": "root@192.0.2.1", "ingress": True},
                                  {"id": "hub-3", "zone": "region-2", "ssh": "root@192.0.2.3", "ingress": True},
                                  {"id": "hub-7", "zone": "region-3", "ssh": "root@192.0.2.7"}]})


def titles(plan):
    return [st.title for st in plan]


OUT, BACK = "out of rotation for the restart, the edge serving without it", "back into rotation after the restart"


def test_the_steps_sit_around_the_restart_in_update_murmur_and_reboot():
    s = mesh()
    n = s.node("hub-1")
    around = steps.around_restart(s, n)
    up = titles(steps.update_plan(n, "oy", "0" * 64, alone=False, around=around))
    assert up.index(OUT) < up.index("hand leadership over (if it leads)") < up.index("restart")
    assert up[-1] == BACK and up[-2] == "catch up"
    mu = titles(steps.murmur_plan(s, n, around=around))
    assert mu.index(OUT) < mu.index("restart") and mu[-1] == BACK
    rb = titles(steps.reboot_plan(n, around[0]))
    assert rb == ["safe to update (upgrade blockers)", OUT, "hand leadership over (if it leads)", "reboot"]


def test_no_steps_without_a_connector_a_quick_tunnel_or_when_it_stays():
    s = mesh()
    assert steps.around_restart(s, s.node("hub-7")) == ([], [])
    assert steps.around_restart(s, s.node("hub-1"), keep=True) == ([], [])
    q = mesh(mode="quick")
    assert steps.around_restart(q, q.node("hub-1")) == ([], [])


@pytest.fixture
def node_here(tmp_path, monkeypatch):
    """The scripts run here: /etc/oy-deploy and the health check under tmp_path; systemctl, curl and sleep stubs."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "log"
    stuck = tmp_path / "stuck"  # the connector does not stop
    (bin_ / "systemctl").write_text(f'#!/bin/sh\necho "systemctl $*" >> {log}\n'
                                    f'[ "$1" = is-active ] && {{ [ -e {stuck} ] && exit 0; exit 3; }}\nexit 0\n')
    (bin_ / "sleep").write_text("#!/bin/sh\nexit 0\n")
    (bin_ / "curl").write_text(f'#!/bin/sh\necho "curl $*" >> {log}\n'
                               'case "$*" in *20241/ready*) cat ' + str(tmp_path / "ready") + ' ;; '
                               '*%{http_code}*) cat ' + str(tmp_path / "edge") + ' ;; esac\n')
    (bin_ / "check").write_text(f'#!/bin/sh\necho "check" >> {log}\n'
                                f'[ -e {tmp_path / "unhealthy"} ] && {{ echo "hub does not answer"; exit 1; }}\nexit 0\n')
    (bin_ / "journalctl").write_text("#!/bin/sh\nexit 0\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}:/usr/bin:/bin")
    etc = tmp_path / "etc"

    def sh(step, edge="200", ready='{"readyConnections":4}'):
        (tmp_path / "edge").write_text(edge)
        (tmp_path / "ready").write_text(ready)
        script = step.script.replace("/etc/oy-deploy", str(etc)).replace(steps.CHECK, str(bin_ / "check"))
        r = subprocess.run(["bash", "-c", "set -eu\n" + script], capture_output=True, text=True)
        return r, (log.read_text() if log.exists() else "")
    return sh, etc


def test_out_for_the_restart_then_back(node_here):
    sh, etc = node_here
    s = mesh()
    n = s.node("hub-1")
    r, log = sh(steps.out_for_restart(s, n))
    assert r.returncode == 0, r.stderr
    assert (etc / "rotation-off").exists() and (etc / "rotation-off-for-restart").exists()
    assert "systemctl stop cloudflared-oy" in log and URL in log
    assert f"{URL} answers without hub-1 (HTTP 200)" in r.stdout
    r, log = sh(steps.back_after_restart(s, n))
    assert r.returncode == 0, r.stderr
    assert not (etc / "rotation-off").exists() and not (etc / "rotation-off-for-restart").exists()
    assert log.index("check") < log.index("systemctl start cloudflared-oy") and "connector ready" in r.stdout


@pytest.mark.parametrize("trouble", ["unhealthy", "no connection"])
def test_a_failed_way_back_leaves_it_out_with_both_marks(node_here, tmp_path, trouble):
    sh, etc = node_here
    s = mesh()
    n = s.node("hub-1")
    assert sh(steps.out_for_restart(s, n))[0].returncode == 0
    if trouble == "unhealthy":
        (tmp_path / "unhealthy").write_text("")
    r, log = sh(steps.back_after_restart(s, n), ready='{"readyConnections":0}')
    assert r.returncode == 1 and "stays out of rotation" in r.stderr
    assert (etc / "rotation-off").exists() and (etc / "rotation-off-for-restart").exists(), "the watch keeps it out"
    assert log.rstrip().splitlines()[-1] == "systemctl stop cloudflared-oy"
    if trouble == "unhealthy":
        assert "systemctl start" not in log.split("check")[-1]
    (tmp_path / "unhealthy").unlink(missing_ok=True)
    r, _ = sh(steps.back_after_restart(s, n))  # a re-run (or the next restart) brings it back
    assert r.returncode == 0 and not (etc / "rotation-off").exists() and not (etc / "rotation-off-for-restart").exists()


def test_an_edge_that_does_not_answer_without_it_puts_it_back_and_stops_the_plan(node_here):
    sh, etc = node_here
    s = mesh()
    r, log = sh(steps.out_for_restart(s, s.node("hub-1")), edge="502")
    assert r.returncode == 1 and "does not answer without hub-1 (HTTP 502)" in r.stderr
    assert not (etc / "rotation-off").exists() and not (etc / "rotation-off-for-restart").exists()
    assert "systemctl start cloudflared-oy" in log


def test_a_node_the_operator_took_out_stays_out(node_here):
    sh, etc = node_here
    s = mesh()
    n = s.node("hub-1")
    etc.mkdir()
    (etc / "rotation-off").write_text("FAKE-time\n")
    r, log = sh(steps.out_for_restart(s, n))
    assert r.returncode == 0 and "stays out" in r.stdout and "systemctl" not in log
    r, log = sh(steps.back_after_restart(s, n))
    assert r.returncode == 0 and "not changed" in r.stdout and (etc / "rotation-off").exists()


def test_without_a_hostname_nothing_is_taken_out(node_here):
    sh, etc = node_here
    s = mesh(hostname="")
    r, log = sh(steps.out_for_restart(s, s.node("hub-1")))
    assert r.returncode == 1 and "no [ingress] hostname" in r.stderr and log == "" and not etc.exists()
    probe, asked = probing({"hub-1": "on", "hub-3": "on"})
    with pytest.raises(SystemExit, match="no \\[ingress\\] hostname"):
        run.connector_stays(s, s.node("hub-1"), False, False, lambda _: None, probe)
    assert run.connector_stays(s, s.node("hub-1"), True, False, lambda _: None, probe) and asked == []


def test_a_connector_that_does_not_stop_stops_the_plan(node_here, tmp_path):
    sh, etc = node_here
    (tmp_path / "stuck").write_text("")
    s = mesh()
    r, log = sh(steps.out_for_restart(s, s.node("hub-1")))
    assert r.returncode == 1 and "did not stop" in r.stderr and "curl" not in log, "never the edge through itself"
    assert not (etc / "rotation-off").exists() and not (etc / "rotation-off-for-restart").exists()


def test_rotate_on_and_off_end_oy_deploys_own_marker():
    s = mesh()
    n = s.node("hub-1")
    assert steps.RESTART_OFF in steps.rotation(s, n, True).script
    assert f"rm -f {steps.RESTART_OFF}" in steps.rotation(s, n, False).script


def probing(states):
    asked = []

    def probe(n, unit=""):
        asked.append((n.id, unit))
        return {"reachable": True, "healthy": True, "status": {"role": "follower"}, "rotation": states.get(n.id, "")}
    return probe, asked


def test_only_with_another_connector_in_rotation():
    s = mesh()
    n = s.node("hub-1")
    probe, asked = probing({"hub-1": "on", "hub-3": "on"})
    lines = []
    assert not run.connector_stays(s, n, False, False, lines.append, probe)
    assert asked == [("hub-1", "cloudflared-oy"), ("hub-3", "cloudflared-oy")] and "hub-3 serve" in lines[0]
    probe, _ = probing({"hub-1": "on", "hub-3": "off"})
    with pytest.raises(SystemExit, match="only connector in rotation"):
        run.connector_stays(s, n, False, False, lines.append, probe)
    assert run.connector_stays(s, n, True, False, lines.append, probe) and "stays in (--force)" in lines[-1]
    probe, _ = probing({"hub-1": "off", "hub-3": "off"})
    assert not run.connector_stays(s, n, False, False, lines.append, probe), "out already: the steps leave it so"
    probe, asked = probing({})
    assert run.connector_stays(s, s.node("hub-7"), False, False, lines.append, probe) and asked == []
    assert not run.connector_stays(s, n, False, True, lines.append, probe) and asked == [], "a dry run asks no node"


def test_update_dry_run_shows_the_steps_and_asks_no_node(tmp_path, capsys, monkeypatch):
    cfg = tmp_path / "net.toml"
    cfg.write_text(f'mesh_name = "example"\noperator_keys = ["{PIN}"]\n'
                   '[ingress]\ntoken_command = ["false"]\nhostname = "hub.example.org"\n'
                   '[[node]]\nid = "hub-1"\nzone = "region-1"\nssh = "root@192.0.2.1"\ningress = true\n'
                   '[[node]]\nid = "hub-3"\nzone = "region-2"\nssh = "root@192.0.2.3"\ningress = true\n')
    monkeypatch.setattr(run, "probe", lambda *a: pytest.fail("a dry run probed a node"))
    assert cli.main(["--config", str(cfg), "update", "hub-1", "--dry-run", "--binary", "oy"]) == 0
    heads = [line for line in capsys.readouterr().out.splitlines() if line.startswith("# [")]
    names = [h.split("] ", 1)[1].split(" -- ")[0] for h in heads]
    assert names.index(OUT) < names.index("restart") < names.index(BACK)
    assert names[names.index(BACK) + 1:] == ["the leader answers this node"] * 2


class Runner:
    dry_run, timeout = False, 60

    def __init__(self):
        self.values, self.ran = {}, []

    def run(self, plan):
        for st in plan:
            self.ran.append((st.node.id, st.title))
            if st.capture:
                self.values[st.capture] = f"yes\nFAKE-boot-{st.node.id}"


def test_reboot_takes_each_connector_out_and_back_and_refuses_the_last(monkeypatch):
    s = mesh()
    healthy = {"reachable": True, "healthy": True, "status": {"role": "follower", "lag": 0}}

    def probe(n, unit=""):
        return {**healthy, "rotation": "on"} if unit else healthy
    r = Runner()
    reboot.reboot(s, ["hub-1"], False, r, log=lambda _: None, poll=0, probe=probe, booted=lambda *a: None)
    mine = [t for nid, t in r.ran if nid == "hub-1"]
    assert mine.index(OUT) < mine.index("reboot") < mine.index("catch up") < mine.index(BACK)

    def alone(n, unit=""):
        return {**healthy, "rotation": "on" if n.id == "hub-1" else "off"} if unit else healthy
    with pytest.raises(SystemExit, match="only connector"):
        reboot.reboot(s, ["hub-1"], False, Runner(), log=lambda _: None, poll=0, probe=alone, booted=lambda *a: None)
    r = Runner()
    reboot.reboot(s, ["hub-1"], False, r, log=lambda _: None, poll=0, probe=alone, booted=lambda *a: None,
                  force_rotation=True)
    assert OUT not in [t for _, t in r.ran] and ("hub-1", "reboot") in r.ran
