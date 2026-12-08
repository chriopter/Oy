"""[services]' keys into a node's existing hub.toml (hubtoml.py, run on the node by `services push`): at the top level,
TOML-aware, never where the hub refuses them (8 Dec: put by hand in front of [limits], they landed in [killswitch])."""

import os
import subprocess
import tomllib

import pytest

from oy_deploy import config, hubtoml, steps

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


def test_the_keys_go_before_the_first_table_and_nothing_else_changes():
    text, added = hubtoml.merge(LIVE, KEYS)
    assert added == list(KEYS)
    doc = tomllib.loads(text)
    assert {k: doc[k] for k in KEYS} == KEYS, "at the top level"
    assert doc["killswitch"] == {"enabled": False}, "[killswitch] holds what it held, nothing more"
    assert {k: v for k, v in doc.items() if k not in KEYS} == tomllib.loads(LIVE)
    assert text.index("service_checkout") < text.index("[killswitch]")
    assert hubtoml.merge(text, KEYS) == (text, []), "a second run changes nothing"


def test_the_incident_is_refused_not_repaired_silently():
    broken = LIVE.replace("enabled = false\n", "enabled = false\n" + "".join(
        f'{k} = "{v}"\n' for k, v in KEYS.items()), 1)
    with pytest.raises(hubtoml.Refused, match=r"service_checkout \(in \[killswitch\]\)"):
        hubtoml.merge(broken, KEYS)


def test_another_value_is_the_operators_to_change():
    other = f'service_state = "/srv/elsewhere"\n{LIVE}'
    with pytest.raises(hubtoml.Refused, match="another value: service_state"):
        hubtoml.merge(other, KEYS)


def test_a_file_without_tables_and_one_without_a_last_newline():
    text, _ = hubtoml.merge('listen = "127.0.0.1:8080"', KEYS)
    assert tomllib.loads(text) == {"listen": "127.0.0.1:8080", **KEYS}


def test_the_step_writes_the_file_its_unit_starts_with_keeping_its_mode(tmp_path):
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
    # The incident's file: refused, left as it was.
    broken = LIVE.replace("enabled = false\n", 'enabled = false\nservice_checkout = "/opt/oy-services"\n', 1)
    hub.write_text(broken)
    refused = subprocess.run(["bash", "-c", "set -eu\n" + step.script], capture_output=True, text=True)
    assert refused.returncode == 1 and "in [killswitch]" in refused.stderr
    assert hub.read_text() == broken
