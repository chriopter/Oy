"""oy-deploy and the apps: [[app]] sections into hub.toml, their keys over stdin, `oy reload` node by node."""
import tomllib
from pathlib import Path

from oy_deploy import cli, config, steps

SECTION = """
min_build = ["ios/202611140619"]
link = false
[names]
min = 3
[push]
enabled = true
apns_key_file = "yo/apns.p8"
apns_key_id = "KEYID"
apns_team_id = "TEAM"
apns_topic = "app.example.yo"
alert = "You may have received a Yo"
"""

CFG = """
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
[[node]]
id = "hub-1"
zone = "eu"
ssh = "root@192.0.2.10"
[[node]]
id = "hub-6"
zone = "us"
ssh = "root@192.0.2.20"
[[app]]
name = "yo"
section = "SECTION"
keys = "KEYS"
[modules]
push = true
"""


def setup(tmp_path):
    section = tmp_path / "yo.oy-app.toml"
    section.write_text(SECTION)
    keys = tmp_path / "keys"
    keys.mkdir()
    for name in ("server.cert", "zk.params", "apns.p8"):
        (keys / name).write_bytes(b"SECRET-" + name.encode())
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("SECTION", str(section)).replace("KEYS", str(keys)))
    return str(path)


def test_hub_toml_carries_each_apps_section(tmp_path):
    s = config.load(setup(tmp_path))
    text = config.hub_toml(s, s.nodes[0])
    parsed = tomllib.loads(text)
    yo = parsed["apps"]["yo"]
    assert yo["min_build"] == ["ios/202611140619"] and yo["names"]["min"] == 3
    assert yo["push"]["apns_topic"] == "app.example.yo"
    # With apps, push and attestation are each app's: never on outside them, whatever [modules] said.
    assert parsed["push"]["enabled"] is False and parsed["attestation"]["enabled"] is False


def test_apps_push_sends_keys_over_stdin_and_reloads_node_by_node(tmp_path, capsys):
    path = setup(tmp_path)
    assert cli.main(["--config", path, "apps", "push", "--dry-run"]) == 0
    out = capsys.readouterr().out
    s = config.load(path)
    assert s.apps[0].files() == ["server.cert", "zk.params", "apns.p8"]
    plan = steps.apps_plan(s, s.nodes[0])
    assert [st.title for st in plan] == ["yo/server.cert", "yo/zk.params", "yo/apns.p8", "hub.toml with the apps",
                                         "reload", "wait healthy"]
    # The keys go as files over stdin: no secret in a command line or the printed plan.
    assert "SECRET-" not in out
    assert all(st.stdin[0] == "file" for st in plan[:3])
    assert "install -D -m 0640 -o root -g yo /dev/stdin /etc/yo/yo/apns.p8.new" in out
    assert "/opt/yo/oy reload" in out
    # Node by node, hub-1 first.
    assert out.index("hub-1") < out.index("hub-6")
    assert out.count("/opt/yo/oy reload") == 2


def run_reload(tmp_path, accepts: bool):
    """The plan's steps on a node in `tmp_path` (its etc, a stand-in `oy` that accepts the reload or refuses it): the
    puts as their files, the reload step as its script. What hub.toml holds afterwards, and the reload's exit code."""
    import subprocess
    s = config.load(setup(tmp_path))
    etc = tmp_path / "etc"
    (etc / "yo").mkdir(parents=True)
    (etc / "hub.toml").write_text("served\n")
    (etc / "yo" / "zk.params").write_bytes(b"served-zk")
    oy = tmp_path / "oy"
    oy.write_text("#!/bin/sh\n" + ("echo ok: digest\n" if accepts else "echo refused >&2; exit 1\n"))
    oy.chmod(0o755)
    n = s.nodes[0]
    n.etc, n.bin, n.run_as = str(etc), str(oy), ""
    plan = steps.apps_plan(s, n)
    for st in plan:
        if st.script.startswith("install -D"):
            # Nothing lands in place before the reload: every put is staged.
            target = st.script.rsplit(" ", 1)[1]
            assert target.endswith(".new"), target
            path = Path(target)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"new-" + path.name.encode())
    reload = next(st for st in plan if st.title == "reload")
    done = subprocess.run(["sh", "-c", reload.script], capture_output=True, text=True)
    return etc, done


def test_a_refused_reload_leaves_the_files_it_served(tmp_path):
    etc, done = run_reload(tmp_path, accepts=False)
    assert done.returncode == 1 and "refused" in done.stderr
    # The next start reads what the node serves: the old hub.toml and keys, no file that was not there before.
    assert (etc / "hub.toml").read_text() == "served\n"
    assert (etc / "yo" / "zk.params").read_bytes() == b"served-zk"
    assert not (etc / "yo" / "apns.p8").exists() and not (etc / "yo" / "server.cert").exists()
    assert sorted(p.name for p in (etc / "yo").iterdir()) == ["zk.params"]


def test_an_accepted_reload_keeps_the_new_files(tmp_path):
    etc, done = run_reload(tmp_path, accepts=True)
    assert done.returncode == 0 and done.stdout == "ok: digest\n"
    assert (etc / "hub.toml").read_bytes() == b"new-hub.toml.new"
    assert sorted(p.name for p in (etc / "yo").iterdir()) == ["apns.p8", "server.cert", "zk.params"]


def test_an_app_name_is_checked(tmp_path):
    import pytest
    with pytest.raises(SystemExit):
        config.parse({"app": [{"name": "Yo", "section": "x", "keys": "y"}]})
    with pytest.raises(SystemExit):
        config.parse({"app": [{"name": "yo", "section": "x", "keys": "y"}, {"name": "yo", "section": "x", "keys": "y"}]})


def test_a_new_node_gets_each_apps_keys_from_an_existing_one(tmp_path):
    s = config.load(setup(tmp_path))
    n = cli.new_node(s, "root@192.0.2.30", "hub-3", "eu")
    plan = steps.add_plan(s, s.node("hub-1"), n, "oy")
    titles = [st.title for st in plan]
    for name in ("yo/server.cert", "yo/zk.params", "yo/apns.p8"):
        assert f"read {name}" in titles and f"write {name}" in titles
    read = next(st for st in plan if st.title == "read yo/zk.params")
    assert read.node.id == "hub-1" and read.capture == "key:yo/zk.params"
