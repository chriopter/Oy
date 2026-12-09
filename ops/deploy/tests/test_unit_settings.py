"""The unit settings oy-deploy owns (the start limit, the growing restart delay) reach every node with every update, in
one drop-in of its own over the hub unit: 8 Dec, v0.6.13's new limits never reached the nodes, as an update only
swapped the binary, and the release session wrote the drop-in by hand. The base unit is never rewritten."""

import os
import subprocess

from oy_deploy import cli, config, steps

HAND_WRITTEN = "[Unit]\nStartLimitIntervalSec=900\nStartLimitBurst=10\n[Service]\nRestartSteps=5\n"


def run_step(tmp_path, n, new=""):
    """The step's script as on a node, /etc/systemd/system under tmp_path, systemctl recorded (not run)."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    (bin_ / "systemctl").write_text(f"#!/bin/sh\necho \"$@\" >> {tmp_path}/systemctl.log\n")
    (bin_ / "systemctl").chmod(0o755)
    st = steps.unit_settings(n, new)
    script = st.script.replace("/etc/systemd/system", f"{tmp_path}/systemd").replace("-o root -g root ", "")
    return subprocess.run(["bash", "-c", "set -eu\n" + script], input=st.stdin[1], text=True, capture_output=True,
                          env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"})


def test_an_update_writes_its_drop_in_before_the_restart_and_never_the_base_unit():
    n = config.Node("hub-4", "eu", "root@192.0.2.40")
    titles = [st.title for st in steps.update_plan(n, "oy", "0" * 64, alone=False)]
    assert titles.index(steps.CONFIG_CHECK) < titles.index(steps.UNIT_SETTINGS) \
        < titles.index("swap binary (the one before kept as .prev)") < titles.index("restart"), \
        "after the config check, before the swap: refused, nothing on the node changed"
    st = steps.update_plan(n, "oy", "0" * 64, alone=False)[titles.index(steps.UNIT_SETTINGS)]
    assert "rm -f /opt/yo/oy.new" in st.script, "a refusal removes the new binary"
    assert "/etc/systemd/system/oy.service.d/oy-deploy-restart.conf" in st.script
    assert "/etc/systemd/system/oy.service " not in st.script and not st.script.rstrip().endswith("oy.service")


def test_the_drop_in_takes_over_a_hand_written_one_of_its_name_and_reloads(tmp_path):
    n = config.Node("hub-2", "eu", "root@192.0.2.2", service="oy-dev")
    d = tmp_path / "systemd" / "oy-dev.service.d"
    d.mkdir(parents=True)
    (d / config.RESTART_DROPIN).write_text(HAND_WRITTEN)
    (d / "admin-socket.conf").write_text("[Service]\nSupplementaryGroups=yo-admin\n")
    run = run_step(tmp_path, n)
    assert run.returncode == 0, run.stderr
    assert sorted(p.name for p in d.iterdir()) == ["admin-socket.conf", config.RESTART_DROPIN], "one, no duplicate"
    assert (d / config.RESTART_DROPIN).read_text() == config.restart_dropin(n), "taken over"
    assert (d / "admin-socket.conf").read_text().startswith("[Service]"), "the others untouched"
    assert (tmp_path / "systemctl.log").read_text().splitlines() == ["daemon-reload"]
    # Again (the next update): the same, still one.
    assert run_step(tmp_path, n).returncode == 0
    assert sorted(p.name for p in d.iterdir()) == ["admin-socket.conf", config.RESTART_DROPIN]


def test_one_of_its_name_holding_more_is_refused_not_dropped(tmp_path):
    """Codex: a hand-written drop-in of this name with an Environment= (a credential path the hub needs) would be
    dropped by the takeover and the restart fail. Refused instead: the file, the new binary's removal, no reload."""
    n = config.Node("hub-4", "eu", "root@192.0.2.40")
    d = tmp_path / "systemd" / "oy.service.d"
    d.mkdir(parents=True)
    held = HAND_WRITTEN + "Environment=YO_SERVER_CERT_FILE=/srv/keys/server.cert\n"
    (d / config.RESTART_DROPIN).write_text(held)
    new = tmp_path / "oy.new"
    new.write_text("")
    run = run_step(tmp_path, n, str(new))
    assert run.returncode == 1 and "holds more than oy-deploy's unit settings" in run.stderr
    assert (d / config.RESTART_DROPIN).read_text() == held and not new.exists()
    assert not (tmp_path / "systemctl.log").exists() and sorted(p.name for p in d.iterdir()) == [config.RESTART_DROPIN]


def test_one_of_its_name_with_only_the_owned_settings_in_any_layout_is_taken_over(tmp_path):
    """Codex: spaced `KEY = VALUE`, `;` comments, indentation, CRLF are still only the owned settings: taken over."""
    n = config.Node("hub-4", "eu", "root@192.0.2.40")
    d = tmp_path / "systemd" / "oy.service.d"
    d.mkdir(parents=True)
    (d / config.RESTART_DROPIN).write_text("; by hand, 8 Dec\r\n[Unit]\r\n  StartLimitIntervalSec = 900\r\n"
                                           "StartLimitBurst=10\r\n\r\n[Service] \r\n\tRestartSteps = 5\r\n# end\r\n")
    run = run_step(tmp_path, n)
    assert run.returncode == 0, run.stderr
    assert (d / config.RESTART_DROPIN).read_text() == config.restart_dropin(n)


def test_a_new_node_gets_it_too():
    from test_plan import TRUST  # the plan tests' network config
    s = config.parse({**TRUST, "node": [{"id": "hub-1", "zone": "eu", "ssh": "root@192.0.2.10"}]})
    n = cli.new_node(s, "root@192.0.2.30", "hub-3", "asia")
    titles = [st.title for st in steps.add_plan(s, s.nodes[0], n, "oy")]
    assert titles.index("systemd unit") < titles.index(steps.UNIT_SETTINGS)


def test_a_tailnet_node_waits_for_its_address_at_boot_and_its_next_update_keeps_the_drop_in(tmp_path):
    """9 Dec, each node's reboot: tailscaled was \"started\" 3 s before its address was there, the hub (After= it) could
    not bind its mesh address (os error 99) and needed an automatic restart. The drop-in waits for the address on a node
    whose mesh is on the tailnet, never longer than 60 s and never failing the start; a node elsewhere gets no wait.
    The next update finds the wait in its own drop-in and writes it again (not refused as a hand-written line)."""
    n = config.Node("hub-4", "nrt", "root@192.0.2.40", mesh="100.70.185.21:7400", mesh_listen="100.70.185.21:7400")
    drop = config.restart_dropin(n)
    unit, service = drop.split("\n[Service]\n", 1)
    assert "\nAfter=tailscaled.service\n" in unit and "\nWants=tailscaled.service\n" in unit
    assert "\nExecStartPre=-+/usr/bin/timeout 60 /usr/bin/tailscale wait\n" in service
    assert config.on_tailnet(config.Node("x", "z", "root@h", mesh="[fd7a:115c:a1e0::1a28:b916]:7400"))
    for elsewhere in ("198.51.100.2:7400", "hub-1:7400", ""):
        m = config.Node("hub-9", "eu", "root@192.0.2.9", mesh=elsewhere, mesh_listen=elsewhere)
        assert "tailscale" not in config.restart_dropin(m), elsewhere
    d = tmp_path / "systemd" / "oy.service.d"
    d.mkdir(parents=True)
    assert run_step(tmp_path, n).returncode == 0
    assert (d / config.RESTART_DROPIN).read_text() == drop
    again = run_step(tmp_path, n)
    assert again.returncode == 0 and (d / config.RESTART_DROPIN).read_text() == drop, again.stderr
    (d / config.RESTART_DROPIN).write_text(drop + "ExecStartPre=/bin/true\n")
    assert run_step(tmp_path, n).returncode == 1, "another ExecStartPre= is still a hand-written line: refused"
