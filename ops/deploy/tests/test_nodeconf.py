"""A node's hub configuration as its unit starts the hub (nodeconf.py, run on the node): only oy-deploy's own unit,
exactly, anything else refused; the environment its files give, read by systemd; and [services]' keys written into an
existing hub.toml at the top level, TOML-aware (8 Dec: put by hand in front of [limits], they landed in
[killswitch], and the next start refused, 72 times)."""

import os
import re
import subprocess
import tomllib

import pytest

import nounit
from oy_deploy import config, nodeconf, steps

NODE = config.Node("hub-4", "eu", "root@192.0.2.40", etc="/etc/yo", data="/var/lib/yo")
KEYS = config.service_keys(NODE)

# A legacy hub.toml as live had it: comments, then tables only (no top-level key).
LIVE = """# hub.toml of the legacy hub

[killswitch]
enabled = false

[limits]
accounts_per_ip_per_day = 10

[push]
enabled = true
"""


# --- the keys -------------------------------------------------------------------------------------------------------

def test_the_keys_go_to_the_top_and_nothing_else_changes():
    text, added = nodeconf.merge(LIVE, KEYS)
    assert added == list(KEYS)
    doc = tomllib.loads(text)
    assert {k: doc[k] for k in KEYS} == KEYS, "at the top level"
    assert doc["killswitch"] == {"enabled": False}, "[killswitch] holds what it held, nothing more"
    assert {k: v for k, v in doc.items() if k not in KEYS} == tomllib.loads(LIVE)
    assert nodeconf.merge(text, KEYS) == (text, []), "a second run changes nothing"


def test_the_incident_is_refused_not_repaired_silently():
    broken = LIVE.replace("enabled = false\n", "enabled = false\n" + "".join(
        f'{k} = "{v}"\n' for k, v in KEYS.items()), 1)
    with pytest.raises(nodeconf.Refused, match=r"service_checkout \(in \[killswitch\]\)"):
        nodeconf.merge(broken, KEYS)


def test_another_value_is_the_operators_to_change():
    other = f'service_state = "/srv/elsewhere"\n{LIVE}'
    with pytest.raises(nodeconf.Refused, match="another value: service_state"):
        nodeconf.merge(other, KEYS)


def test_a_bracket_line_in_a_multiline_string_and_no_last_newline():
    """Codex: a "[" line inside a multi-line string is no table header; the keys go to the document's start."""
    tricky = 'apps.yo.push.alert = """\n[alert]\nYo\n"""\n[limits]\naccounts_per_ip_per_day = 10'
    text, _ = nodeconf.merge(tricky, KEYS)
    doc = tomllib.loads(text)
    assert {k: doc[k] for k in KEYS} == KEYS and doc["apps"]["yo"]["push"]["alert"] == "[alert]\nYo\n"


def test_written_through_a_link_to_its_target_keeping_its_mode(tmp_path):
    target = tmp_path / "managed" / "hub.toml"
    target.parent.mkdir()
    target.write_text(LIVE)
    target.chmod(0o640)
    link = tmp_path / "hub.toml"
    link.symlink_to(target)
    assert nodeconf.write_keys(str(link), KEYS) == 0
    assert link.is_symlink() and {k: tomllib.loads(target.read_text())[k] for k in KEYS} == KEYS
    assert os.stat(target).st_mode & 0o777 == 0o640


# --- the unit: oy-deploy's own, exactly, or refused ----------------------------------------------------------------

UNIT = config.unit(NODE)  # what `systemctl cat oy` shows on a node oy-deploy set up (no drop-in)
EXEC = config.exec_start(NODE)
SHOWN = {"LoadState": "loaded", "WorkingDirectory": "",
         # `systemctl show`'s Environment: the unit's, %d expanded by systemd
         "Environment": "YO_DB=/var/lib/yo/yo-hub.sqlite YO_BLOB_DIR=/var/lib/yo/blobs "
                        "YO_HUB_KEY_FILE=/run/credentials/oy.service/hub.key "
                        "YO_SERVER_CERT_FILE=/run/credentials/oy.service/server.cert",
         "EnvironmentFiles": ["/etc/yo/oy.env (ignore_errors=yes)", "/run/oy-deploy/join.env (ignore_errors=yes)"]}


def fake_env(files: dict):
    """service_env as systemd would answer for the unit's entries and files that set `files` (files win)."""
    return lambda items, specs: {"PATH": "/usr/bin", **dict(i.split("=", 1) for i in items), **files}


def test_oy_deploys_unit_its_file_and_its_loaded_credentials(monkeypatch):
    """A legacy node's oy.env names credentials too (/run/credentials/oy.service/NAME): read from ETC/NAME, where the
    unit loads them; one the unit does not load stays as the start would find it (not there)."""
    assert EXEC in UNIT.splitlines()
    monkeypatch.setattr(nodeconf, "service_env", fake_env({
        "YO_ZK_PARAMS_FILE": "/run/credentials/oy.service/zk.params", "YO_APNS_KEY_FILE": "/run/credentials/oy.service/x",
        "YO_ADMIN_TOKEN": "first\nsecond"}))
    path, env = nodeconf.started("oy", EXEC, props=SHOWN, text=UNIT)
    assert path == "/etc/yo/hub.toml"
    assert env["YO_SERVER_CERT_FILE"] == "/etc/yo/server.cert" and env["YO_ZK_PARAMS_FILE"] == "/etc/yo/zk.params"
    assert env["YO_APNS_KEY_FILE"] == "/run/credentials/oy.service/x", "not loaded by the unit"
    assert env["YO_ADMIN_TOKEN"] == "first\nsecond" and env["YO_DB"] == "/var/lib/yo/yo-hub.sqlite"
    assert nodeconf.started("oy", EXEC, props={"LoadState": "not-found"}) == ("/etc/yo/hub.toml", {})


SECRET = "s3cret-token"


@pytest.mark.parametrize("text, props, why", [
    # Codex 3: argument boundaries, several ExecStart, prefixes, wrappers: not character for character ours
    (UNIT.replace(EXEC, 'ExecStart=/opt/yo/oy "--config /etc/yo/hub.toml"'), SHOWN, "not exactly oy-deploy's"),
    (UNIT + "\n# /etc/systemd/system/oy.service.d/x.conf\n[Service]\nExecStart=\n" + EXEC + "\n", SHOWN,
     "not exactly oy-deploy's"),
    (UNIT.replace(EXEC, f"ExecStart=/usr/bin/env YO_ADMIN_TOKEN={SECRET} /opt/yo/oy --config /etc/yo/hub.toml"),
     SHOWN, "not exactly oy-deploy's"),
    (UNIT, {**SHOWN, "WorkingDirectory": "/etc/yo"}, "a WorkingDirectory"),
    # credentials reset or from elsewhere
    (UNIT + "\n[Service]\nLoadCredential=\n", SHOWN, "a LoadCredential not as oy-deploy writes it"),
    (UNIT.replace("LoadCredential=server.cert:/etc/yo/server.cert", "LoadCredential=server.cert:/srv/other.cert"),
     SHOWN, "a LoadCredential not as oy-deploy writes it"),
    # Environment entries that systemctl would print escaped or quoted
    (UNIT, {**SHOWN, "Environment": 'YO_SERVER_CERT_FILE=/etc/yo/\\$cert'}, "not plain NAME=value"),
    (UNIT, {**SHOWN, "Environment": '"YO_X=a b"'}, "not plain NAME=value"),
    (UNIT, {**SHOWN, "LoadState": "masked"}, "LoadState=masked"),
    (UNIT, {**SHOWN, "EnvironmentFiles": ["etc/oy.env (ignore_errors=yes)"]}, "EnvironmentFiles not as"),
])
def test_anything_but_oy_deploys_unit_is_refused_and_says_no_secret(text, props, why):
    # each is refused before anything runs (no systemd-run: a bad EnvironmentFiles line is refused by its form)
    with pytest.raises(nodeconf.Refused, match=re.escape(why)) as refused:
        nodeconf.started("oy", EXEC, props=props, text=text)
    assert SECRET not in str(refused.value)


def test_systemd_puts_the_environment_together(monkeypatch):
    """One transient unit with the unit's own entries and its files: systemd's precedence and defaults (Codex 4: a
    file value equal to a manager default must not vanish); `-` where optional; a multi-line value whole."""
    ran = []

    def run(argv, **kw):
        ran.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"PATH=/usr/bin\0YO_NAME_MIN=0\0YO_ADMIN_TOKEN=first\nYO_CONFIG=x\nl\0",
                                           b"")
    monkeypatch.setattr(nodeconf.subprocess, "run", run)
    env = nodeconf.service_env(["YO_DB=/var/lib/yo/yo-hub.sqlite"],
                               ["/etc/yo/oy.env (ignore_errors=yes)", "/run/oy-deploy/join.env (ignore_errors=no)"])
    assert env == {"PATH": "/usr/bin", "YO_NAME_MIN": "0", "YO_ADMIN_TOKEN": "first\nYO_CONFIG=x\nl"}
    assert ran == [["systemd-run", "--wait", "--pipe", "--quiet", "--collect",
                    "-p", "Environment=YO_DB=/var/lib/yo/yo-hub.sqlite",
                    "-p", "EnvironmentFile=-/etc/yo/oy.env", "-p", "EnvironmentFile=/run/oy-deploy/join.env",
                    "/usr/bin/env", "-0"]]


def test_a_unit_that_does_not_read_is_refused_never_the_fallback(monkeypatch):
    """Codex: a timeout or failure of systemctl is no "no unit": only systemd's not-found is."""
    def slow(*a, **kw):
        raise subprocess.TimeoutExpired("systemctl", 30)
    monkeypatch.setattr(nodeconf.subprocess, "run", slow)
    with pytest.raises(nodeconf.Refused, match="systemctl show"):
        nodeconf.started("oy", EXEC)


def test_the_check_runs_the_new_binary_with_the_units_environment_and_prints_nothing_it_says_to_a_refusal(
        tmp_path, monkeypatch, capsys):
    """Codex 5: oy quotes part of a value it refuses (YO_MIN_APP=ios/1,SECRET → only SECRET), short or escaped:
    no redaction catches all of that, so a refusal's words stay in a root-only file on the node, never in the output."""
    new, seen, reason = tmp_path / "oy.new", tmp_path / "seen", tmp_path / "reason"
    new.write_text(f"#!/bin/sh\necho \"$@\" > {seen}\nenv >> {seen}\n"
                   f"echo \"oy: [apps.yo] min_build: \\\"${{YO_MIN_APP#ios/1,}}\\\" is no build\" >&2\nexit 1\n")
    new.chmod(0o755)
    monkeypatch.setattr(nodeconf, "REASON", str(reason))
    # Codex 6: something already at REASON (a link to stdout or to another's file) is replaced, never written through
    other = tmp_path / "others-file"
    other.write_text("")
    other.chmod(0o644)
    reason.symlink_to(other)
    monkeypatch.setattr(nodeconf, "show", lambda service: SHOWN)
    monkeypatch.setattr(nodeconf, "systemctl", lambda *args: UNIT)
    monkeypatch.setattr(nodeconf, "service_env", fake_env({"YO_MIN_APP": f"ios/1,{SECRET}", "YO_APNS_TOPIC": "oy.toml"}))
    assert nodeconf.check(str(new), "oy", EXEC) == 1
    first, *env = seen.read_text().splitlines()
    assert first == "check-config --config /etc/yo/hub.toml" and SECRET not in first
    assert f"YO_MIN_APP=ios/1,{SECRET}" in env
    said = capsys.readouterr()
    assert SECRET not in said.out + said.err and "s3cret" not in said.out + said.err
    assert f"refused: config: the new oy would not start" in said.err and str(reason) in said.err
    assert f'"{SECRET}" is no build' in reason.read_text() and os.stat(reason).st_mode & 0o777 == 0o600
    assert not reason.is_symlink() and other.read_text() == "", "the link replaced, its target untouched"
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith("reason.")] == [], "no temporary file left"
    # ok: oy's own line (from the files), printed
    new.write_text("#!/bin/sh\necho 'ok: /etc/yo/hub.toml (apps: yo; services: none), /etc/yo/murmur.toml (node hub-4)'\n")
    assert nodeconf.check(str(new), "oy", EXEC) == 0 and "ok: /etc/yo/hub.toml" in capsys.readouterr().out
    # an oy before check-config: its usage, also with "oy.toml" a value of the environment (Codex 5), and on it goes
    new.write_text("#!/bin/sh\necho 'oy: usage: oy [--config oy.toml]' >&2\nexit 1\n")
    assert nodeconf.check(str(new), "oy", EXEC) == 0 and "skipped" in capsys.readouterr().out
    # a unit not as oy-deploy writes it: refused, the binary never run (the fake marks every run)
    new.write_text(f"#!/bin/sh\ntouch {seen}\nexit 0\n")
    seen.unlink()
    monkeypatch.setattr(nodeconf, "systemctl", lambda *args: UNIT.replace(EXEC, EXEC + " --verbose"))
    assert nodeconf.check(str(new), "oy", EXEC) == 1 and not seen.exists()


# --- the step on a node ---------------------------------------------------------------------------------------------

def test_the_step_writes_the_file_keeping_its_mode_and_refuses_the_incident(tmp_path):
    hub = tmp_path / "hub.toml"
    hub.write_text(LIVE)
    hub.chmod(0o640)
    n = config.Node("hub-4", "eu", "root@192.0.2.40", etc=str(tmp_path), data="/var/lib/yo", service="oy-test-nosuch")
    step = steps.hub_service_keys(n)
    bash = lambda: subprocess.run(["bash", "-c", "set -eu\n" + step.script], capture_output=True, text=True,  # noqa
                                  env=nounit.env(tmp_path))
    run = bash()
    assert run.returncode == 0, run.stderr
    assert "added at the top level" in run.stdout
    assert {k: tomllib.loads(hub.read_text())[k] for k in KEYS} == config.service_keys(n)
    assert os.stat(hub).st_mode & 0o777 == 0o640
    assert not (tmp_path / ".hub.toml.new").exists()
    again = bash()
    assert again.returncode == 0 and "are there" in again.stdout
    broken = LIVE.replace("enabled = false\n", 'enabled = false\nservice_checkout = "/opt/oy-services"\n', 1)
    hub.write_text(broken)
    refused = bash()
    assert refused.returncode == 1 and "in [killswitch]" in refused.stderr
    assert hub.read_text() == broken


# A live node's unit as `systemctl cat oy` prints it: oy-deploy's unit in its socket form, and the admin page's
# drop-in (oy-deploy admin, hub-4). The node check on hub-2 and hub-4 captures the real text (merge/node-check.sh).
LIVE_CAT = ("# /etc/systemd/system/oy.service\n" + steps.socketed(config.unit(NODE), NODE)
            + "\n# /etc/systemd/system/oy.service.d/admin-socket.conf\n[Service]\nSupplementaryGroups=yo-admin\n"
            "Environment=YO_ADMIN_SOCKET_GID=998\n")
LIVE_SHOW = ("LoadState=loaded\nWorkingDirectory=\n"
             "Environment=YO_DB=/var/lib/yo/yo-hub.sqlite YO_BLOB_DIR=/var/lib/yo/blobs "
             "YO_HUB_KEY_FILE=/run/credentials/oy.service/hub.key "
             "YO_SERVER_CERT_FILE=/run/credentials/oy.service/server.cert YO_ADMIN_SOCKET_GID=998\n"
             "EnvironmentFiles=/etc/yo/oy.env (ignore_errors=yes)\n"
             "EnvironmentFiles=/run/oy-deploy/join.env (ignore_errors=yes)\n")


def test_the_update_steps_exact_call_on_a_live_nodes_unit(tmp_path):
    """8 Dec, the node check: a caller that passed hub.toml where nodeconf.py takes the ExecStart line was refused on
    every node. Here the update's own step script (steps.config_check, as `oy-deploy update` sends it) runs against a
    live node's unit text, through stand-ins for systemctl and systemd-run: it must pass, with the unit's file and
    environment, the credentials read from /etc/yo."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (tmp_path / "cat.txt").write_text(LIVE_CAT)
    (tmp_path / "show.txt").write_text(LIVE_SHOW)
    (bin_ / "systemctl").write_text(f'#!/bin/sh\ncase "$1" in cat) cat {tmp_path}/cat.txt ;; '
                                    f'show) cat {tmp_path}/show.txt ;; *) exit 1 ;; esac\n')
    # systemd-run --wait --pipe --quiet --collect -p Environment=X ... -p EnvironmentFile=... /usr/bin/env -0
    (bin_ / "systemd-run").write_text('#!/bin/sh\nprintf "PATH=/usr/bin\\0"\nwhile [ $# -gt 0 ]; do\n'
                                      '  case "$2" in Environment=*) printf "%s\\0" "${2#Environment=}" ;; esac\n'
                                      '  [ "$1" = -p ] && shift 2 || shift\ndone\n')
    for f in ("systemctl", "systemd-run"):
        (bin_ / f).chmod(0o755)
    new, seen = tmp_path / "oy.new", tmp_path / "seen"
    new.write_text(f"#!/bin/sh\necho \"$@\" > {seen}\nenv >> {seen}\n"
                   "echo 'ok: /etc/yo/hub.toml (apps: yo; services: none), /etc/yo/murmur.toml (node hub-4)'\n")
    new.chmod(0o755)
    script = steps.config_check(NODE, str(new))
    run = subprocess.run(["bash", "-c", "set -eu\n" + script], capture_output=True, text=True,
                         env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"})
    assert run.returncode == 0, run.stderr
    assert "ok: /etc/yo/hub.toml" in run.stdout and new.exists()
    first, *env = seen.read_text().splitlines()
    assert first == "check-config --config /etc/yo/hub.toml"
    assert "YO_SERVER_CERT_FILE=/etc/yo/server.cert" in env and "YO_HUB_KEY_FILE=/etc/yo/hub.key" in env
    assert "YO_ADMIN_SOCKET_GID=998" in env


