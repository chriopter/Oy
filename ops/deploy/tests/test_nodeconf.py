"""A node's hub configuration as its unit starts the hub (nodeconf.py, run on the node): the file, environment and
working directory the check uses, and [services]' keys written into an existing hub.toml at the top level, TOML-aware
(8 Dec: put by hand in front of [limits], they landed in [killswitch], and the next start refused, 72 times)."""

import os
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

DEPLOYED = """# /etc/systemd/system/oy.service
[Unit]
Description=Oy
[Service]
User=yo
ExecStart=/opt/yo/oy --config /etc/yo/hub.toml
EnvironmentFile=-/etc/yo/oy.env
Environment=YO_DB=/var/lib/yo/yo-hub.sqlite YO_BLOB_DIR=/var/lib/yo/blobs
Environment=YO_HUB_KEY_FILE=%d/hub.key YO_SERVER_CERT_FILE=%d/server.cert
LoadCredential=hub.key:/etc/yo/hub.key
LoadCredential=server.cert:/etc/yo/server.cert
"""


def test_the_deployed_units_file_and_credentials(tmp_path):
    args, env, workdir = nodeconf.started("oy", "/fallback/hub.toml", DEPLOYED)
    assert nodeconf.config_file(args, env, workdir) == "/etc/yo/hub.toml"
    assert env["YO_SERVER_CERT_FILE"] == "/etc/yo/server.cert", "%d/NAME: the file LoadCredential reads"
    assert env["YO_DB"] == "/var/lib/yo/yo-hub.sqlite"


def test_a_legacy_unit_its_env_file_credentials_working_directory_and_a_directory_config(tmp_path):
    """Codex: credentials named in an environment file (/run/credentials/UNIT/NAME), not beside hub.toml; a relative
    --config against WorkingDirectory; a directory config (its oy.toml, else hub.toml)."""
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "hub.toml").write_text("")
    envf = tmp_path / "oy.env"
    envf.write_text("# from hub.env\nexport YO_SERVER_CERT_FILE=/run/credentials/oy.service/server-cert\n"
                    "YO_ADMIN_TOKEN='s3cret'\n")
    unit = (f"[Service]\nWorkingDirectory={tmp_path}\nExecStart=/opt/yo/oy --config etc\n"
            f"EnvironmentFile={envf}\nLoadCredential=server-cert:/etc/yo/server.cert\n")
    args, env, workdir = nodeconf.started("oy", "/fallback/hub.toml", unit)
    assert env["YO_SERVER_CERT_FILE"] == "/etc/yo/server.cert" and env["YO_ADMIN_TOKEN"] == "s3cret"
    assert nodeconf.config_file(args, env, workdir) == f"{tmp_path}/etc/hub.toml"
    (tmp_path / "etc" / "oy.toml").write_text("")
    assert nodeconf.config_file(args, env, workdir) == f"{tmp_path}/etc/oy.toml"


def test_yo_config_without_config_and_a_missing_required_env_file(tmp_path):
    unit = "[Service]\nExecStart=/opt/yo/oy\nEnvironment=YO_CONFIG=/srv/oy/hub.toml\n"
    args, env, workdir = nodeconf.started("oy", "/fallback/hub.toml", unit)
    assert nodeconf.config_file(args, env, workdir) == "/srv/oy/hub.toml"
    with pytest.raises(nodeconf.Refused, match="EnvironmentFile"):
        nodeconf.started("oy", "/f", f"[Service]\nExecStart=/opt/yo/oy\nEnvironmentFile={tmp_path}/none\n")
    assert nodeconf.started("oy", "/f/hub.toml", "")[0] == ["--config", "/f/hub.toml"], "no unit: the fallback"


def test_the_check_runs_the_new_binary_with_the_units_environment_and_no_secret_in_its_arguments(tmp_path):
    new, seen = tmp_path / "oy.new", tmp_path / "seen"
    new.write_text(f"#!/bin/sh\necho \"$@\" > {seen}\nenv >> {seen}\necho ok\n")
    new.chmod(0o755)
    envf = tmp_path / "oy.env"
    envf.write_text("YO_ADMIN_TOKEN=s3cret\n")
    unit = f"[Service]\nExecStart=/opt/yo/oy --config {tmp_path}/hub.toml\nEnvironmentFile={envf}\n"
    original = nodeconf.unit_text
    try:
        nodeconf.unit_text = lambda service: unit
        assert nodeconf.check(str(new), "oy", "/f") == 0
    finally:
        nodeconf.unit_text = original
    first, *env = seen.read_text().splitlines()
    assert first == f"check-config --config {tmp_path}/hub.toml" and "s3cret" not in first
    assert "YO_ADMIN_TOKEN=s3cret" in env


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
