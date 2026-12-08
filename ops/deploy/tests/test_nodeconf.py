"""A node's hub configuration as its unit starts the hub (nodeconf.py, run on the node): the file, environment and
working directory the check uses, and [services]' keys written into an existing hub.toml at the top level, TOML-aware
(8 Dec: put by hand in front of [limits], they landed in [killswitch], and the next start refused, 72 times)."""

import os
import re
import subprocess
import tomllib

import pytest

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


# --- the unit -------------------------------------------------------------------------------------------------------

def shown(config="/etc/yo/hub.toml", env="YO_DB=/var/lib/yo/yo-hub.sqlite "
          "YO_HUB_KEY_FILE=/run/credentials/oy.service/hub.key YO_SERVER_CERT_FILE=/run/credentials/oy.service/server.cert",
          files=("/etc/yo/oy.env (ignore_errors=yes)",), state="loaded", argv=None):
    """`systemctl show oy` as systemd prints it for oy-deploy's unit (Environment's %d expanded by systemd)."""
    argv = argv or f"/opt/yo/oy --config {config}"
    return {"LoadState": state, "Environment": env, "EnvironmentFiles": list(files),
            "ExecStart": f"{{ path=/opt/yo/oy ; argv[]={argv} ; ignore_errors=no ; start_time=[n/a] ; pid=0 }}"}


def test_the_units_file_and_credentials_from_systemd(monkeypatch):
    """Codex: a legacy node's credentials are named in its environment file (/run/credentials/UNIT/NAME); they are
    read from where oy-deploy's unit loads them (the config's directory). The environment files are systemd's to read
    (its grammar: multi-line values, globs, `-`), never parsed here."""
    asked = []
    monkeypatch.setattr(nodeconf, "env_files", lambda specs: asked.append(specs) or {
        "YO_ZK_PARAMS_FILE": "/run/credentials/oy.service/zk.params", "YO_ADMIN_TOKEN": "first\nsecond"})
    path, env = nodeconf.started("oy", "/fallback/hub.toml", props=shown())
    assert path == "/etc/yo/hub.toml"
    assert env["YO_SERVER_CERT_FILE"] == "/etc/yo/server.cert" and env["YO_ZK_PARAMS_FILE"] == "/etc/yo/zk.params"
    assert env["YO_ADMIN_TOKEN"] == "first\nsecond" and env["YO_DB"] == "/var/lib/yo/yo-hub.sqlite"
    assert asked == [["/etc/yo/oy.env (ignore_errors=yes)"]]


def test_a_directory_config_and_no_unit(tmp_path):
    (tmp_path / "hub.toml").write_text("")
    assert nodeconf.started("oy", "/f", with_env=False, props=shown(config=str(tmp_path)))[0] == f"{tmp_path}/hub.toml"
    (tmp_path / "oy.toml").write_text("")
    assert nodeconf.started("oy", "/f", with_env=False, props=shown(config=str(tmp_path)))[0] == f"{tmp_path}/oy.toml"
    assert nodeconf.started("oy", "/f/hub.toml", props={"LoadState": "not-found"}) == ("/f/hub.toml", {})


@pytest.mark.parametrize("props, why", [
    # Codex: anything but `BIN --config /ABSOLUTE` is not guessed at (WorkingDirectory, YO_CONFIG, ${VAR}, specifiers)
    (shown(argv="/opt/yo/oy --config hub.toml"), "does not start oy as oy-deploy writes it"),
    (shown(argv="/opt/yo/oy --config ${YO_CONFIG}"), "does not start oy as oy-deploy writes it"),
    (shown(argv="/opt/yo/oy"), "does not start oy as oy-deploy writes it"),
    ({"LoadState": "masked"}, "LoadState=masked"),
    (shown(files=("/etc/yo/oy.env",)), "not understood"),
])
def test_what_is_not_oy_deploys_unit_is_refused_not_guessed(props, why):
    with pytest.raises(nodeconf.Refused, match=re.escape(why)):
        nodeconf.started("oy", "/f", props=props)


def test_systemd_reads_the_environment_files(monkeypatch):
    """The files go to a transient unit as the unit has them (`-` where optional); its `env -0` is the environment,
    a multi-line value whole (Codex: line by line here it made another variable of a secret's second line)."""
    ran = []
    def run(argv, **kw):
        ran.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"PATH=/usr/bin\0YO_ADMIN_TOKEN=first\nYO_CONFIG=x\nlast\0", b"")
    monkeypatch.setattr(nodeconf.subprocess, "run", run)
    env = nodeconf.env_files(["/etc/yo/oy.env (ignore_errors=yes)", "/run/oy-deploy/join.env (ignore_errors=no)"])
    assert ran[0][:5] == ["systemd-run", "--wait", "--pipe", "--quiet", "--collect"]
    assert ran[0][5:9] == ["-p", "EnvironmentFile=-/etc/yo/oy.env", "-p", "EnvironmentFile=/run/oy-deploy/join.env"]
    assert env == {"PATH": "/usr/bin", "YO_ADMIN_TOKEN": "first\nYO_CONFIG=x\nlast"}


def test_a_unit_that_does_not_read_is_refused_never_the_fallback(monkeypatch):
    """Codex: a timeout or failure of `systemctl show` is no "no unit": only systemd's not-found is."""
    def slow(*a, **kw):
        raise subprocess.TimeoutExpired("systemctl", 30)
    monkeypatch.setattr(nodeconf.subprocess, "run", slow)
    with pytest.raises(nodeconf.Refused, match="systemctl show oy"):
        nodeconf.started("oy", "/f")


def test_the_check_runs_the_new_binary_with_the_units_environment_and_no_secret_in_its_arguments(tmp_path, monkeypatch,
                                                                                                  capsys):
    new, seen = tmp_path / "oy.new", tmp_path / "seen"
    new.write_text(f"#!/bin/sh\necho \"$@\" > {seen}\nenv >> {seen}\necho 'oy: hub.toml: unknown field' >&2\nexit 1\n")
    new.chmod(0o755)
    monkeypatch.setattr(nodeconf, "show", lambda service: shown(config=f"{tmp_path}/hub.toml"))
    monkeypatch.setattr(nodeconf, "env_files", lambda specs: {"YO_ADMIN_TOKEN": "s3cret"})
    assert nodeconf.check(str(new), "oy", "/f") == 1
    first, *env = seen.read_text().splitlines()
    assert first == f"check-config --config {tmp_path}/hub.toml"
    assert "YO_ADMIN_TOKEN=s3cret" in env
    said = capsys.readouterr()
    assert "unknown field" in said.err and "s3cret" not in said.out + said.err
    # an oy before check-config: its usage, and the update goes on
    new.write_text("#!/bin/sh\necho 'oy: usage: oy [--config oy.toml]' >&2\nexit 1\n")
    assert nodeconf.check(str(new), "oy", "/f") == 0 and "skipped" in capsys.readouterr().out
    # the unit not readable: refused, the binary never run
    monkeypatch.setattr(nodeconf, "show", lambda service: (_ for _ in ()).throw(nodeconf.Refused("systemctl show oy: x")))
    assert nodeconf.check(str(new), "oy", "/f") == 1


# --- the step on a node ---------------------------------------------------------------------------------------------

def test_the_step_writes_the_file_keeping_its_mode_and_refuses_the_incident(tmp_path):
    hub = tmp_path / "hub.toml"
    hub.write_text(LIVE)
    hub.chmod(0o640)
    n = config.Node("hub-4", "eu", "root@192.0.2.40", etc=str(tmp_path), data="/var/lib/yo", service="oy-test-nosuch")
    step = steps.hub_service_keys(n)
    run = subprocess.run(["bash", "-c", "set -eu\n" + step.script], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert "added at the top level" in run.stdout
    assert {k: tomllib.loads(hub.read_text())[k] for k in KEYS} == config.service_keys(n)
    assert os.stat(hub).st_mode & 0o777 == 0o640
    assert not (tmp_path / ".hub.toml.new").exists()
    again = subprocess.run(["bash", "-c", "set -eu\n" + step.script], capture_output=True, text=True)
    assert again.returncode == 0 and "are there" in again.stdout
    broken = LIVE.replace("enabled = false\n", 'enabled = false\nservice_checkout = "/opt/oy-services"\n', 1)
    hub.write_text(broken)
    refused = subprocess.run(["bash", "-c", "set -eu\n" + step.script], capture_output=True, text=True)
    assert refused.returncode == 1 and "in [killswitch]" in refused.stderr
    assert hub.read_text() == broken
