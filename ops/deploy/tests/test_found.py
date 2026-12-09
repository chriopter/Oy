"""oy-deploy found: the first node of a new network from a legacy Yo hub; oy.env; a network without a tailnet."""
import subprocess
import tomllib

import pytest

from oy_deploy import cli, config, run, steps

SECTION = """
min_build = ["ios/202611140619"]
[push]
enabled = true
apns_key_file = "yo/apns.p8"
apns_key_id = "KEYID"
apns_team_id = "TEAM"
apns_topic = "app.example.yo"
fcm_service_account_file = "yo/fcm.json"
[attestation]
enabled = true
play_decrypt_key_file = "yo/play-decrypt.key"
play_verify_key_file = "yo/play-verify.key"
"""

CFG = """
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
tailscale = false
trust_cloudflare = true
credentials = ["apns.p8", "fcm.json", "assetlinks.json"]
[[node]]
id = "hub-1"
zone = "eu"
ssh = "root@192.0.2.10"
mesh = "192.0.2.10:7400"
[[node]]
id = "hub-6"
zone = "eu"
ssh = "root@192.0.2.20"
mesh = "192.0.2.20:7400"
[[app]]
name = "yo"
section = "SECTION"
keys = "unused"
"""


def setup(tmp_path):
    section = tmp_path / "yo.oy-app.toml"
    section.write_text(SECTION)
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("SECTION", str(section)))
    return str(path)


def test_found_reads_every_key_from_the_legacy_hub_and_starts_nothing(tmp_path, capsys):
    path = setup(tmp_path)
    assert cli.main(["--config", path, "found", "--legacy", "root@198.51.100.1", "--ssh", "root@192.0.2.10",
                     "--id", "hub-1", "--zone", "eu", "--dry-run"]) == 0
    out = capsys.readouterr().out
    s = config.load(path)
    legacy = config.Node(id="legacy", zone="legacy", ssh="root@198.51.100.1", run_as="")
    plan = steps.found_plan(s, legacy, s.node("hub-1"), "oy")
    titles = [st.title for st in plan]
    for name in ("hub.key", "server.cert", "zk.params", "ohttp.key", "yo/server.cert", "yo/zk.params",
                 "yo/apns.p8", "yo/fcm.json", "yo/play-decrypt.key", "yo/play-verify.key", "apns.p8", "fcm.json",
                 "assetlinks.json", "oy.env"):
        assert f"read {name}" in titles and f"write {name}" in titles, name
    # every read on the legacy hub, captured in memory; every write on the new node, from stdin
    for st in plan:
        if st.title.startswith("read "):
            assert st.node.id == "legacy" and st.capture
        if st.title.startswith("write "):
            assert st.node.id == "hub-1" and st.stdin[0] == "value"
    assert "base64 -w0 /etc/yo/hub-key" in out and "YO_PLAY_INTEGRITY_DECRYPT_KEY" in out
    # no seeds (oy migrate takes a first node only), nothing started, no tailnet
    assert "#   seeds = []" in out
    assert "systemctl start" not in out and "systemctl restart" not in out and "YO_MURMUR_JOIN" not in out
    assert "tailscale" not in out.replace(steps.OWNED, "").replace("tailscaled.service", "")  # the drop-in check's pattern
    assert "ufw allow proto tcp from 192.0.2.20 to any port 7400" in out
    assert "EnvironmentFile=-/etc/yo/oy.env" in out and "Environment=YO_TRUST_CLOUDFLARE=1" in out
    assert "LoadCredential=fcm.json:/etc/yo/fcm.json" in out and "YO_FCM_SERVICE_ACCOUNT_FILE=%d/fcm.json" in out
    assert titles[-1] == "empty data dir"


def test_legacy_env_values_are_read_without_writing(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "hub.env").write_text('YO_ADMIN_TOKEN=tok\nYO_PLAY_INTEGRITY_DECRYPT_KEY="AAAA"\nYO_PEER_TOKEN=x\n'
                                 "YO_TRUST_CLOUDFLARE=1\n")
    (etc / "assetlinks.json").write_text("[]")
    legacy = config.Node(id="legacy", zone="legacy", ssh="local", etc=str(etc), run_as="")
    r = run.Runner()
    step = steps.Step("node", "read", legacy, steps.legacy_read(legacy, ("env", "YO_PLAY_INTEGRITY_DECRYPT_KEY")),
                      capture="v")
    r.run([step])
    import base64
    assert base64.b64decode(r.values["v"]) == b"AAAA"
    r.run([steps.Step("node", "env", legacy, steps.legacy_env(legacy, whole=False), capture="env")])
    env = base64.b64decode(r.values["env"]).decode()
    assert "YO_ADMIN_TOKEN=tok" in env and "YO_TRUST_CLOUDFLARE=1" in env and "YO_PEER_TOKEN" not in env
    # the legacy configuration: every line, the credential paths now the oy unit's
    (etc / "hub.env").write_text((etc / "hub.env").read_text() + "YO_APNS_KEY_FILE=/run/credentials/yo-hub.service/apns.p8\n")
    r.run([steps.Step("node", "env", legacy, steps.legacy_env(legacy), capture="env")])
    env = base64.b64decode(r.values["env"]).decode()
    assert env == (etc / "hub.env").read_text().replace("yo-hub.service", "oy.service")
    assert sorted(p.name for p in etc.iterdir()) == ["assetlinks.json", "hub.env"]


def test_an_optional_value_that_is_absent_writes_nothing(tmp_path):
    src = config.Node(id="hub-1", zone="eu", ssh="local", etc=str(tmp_path / "a"), run_as="")
    dst = config.Node(id="hub-6", zone="eu", ssh="local", etc=str(tmp_path / "b"), run_as="")
    plan = steps.copy_value(src, dst, "oy.env", steps.read_file(f"{src.etc}/oy.env", True), f"{dst.etc}/oy.env",
                            "0600", "root", optional=True)
    assert subprocess.run(["bash", "-c", plan[0].script], capture_output=True).stdout == b""


def test_add_without_a_tailnet_opens_the_members_firewalls_and_copies_oy_env(tmp_path):
    s = config.load(setup(tmp_path))
    n = config.fill(s, config.Node(id="hub-3", zone="eu", ssh="root@192.0.2.30", mesh="192.0.2.30:7400"), 2)
    plan = steps.add_plan(s, s.node("hub-1"), n, "oy")
    titles = [st.title for st in plan]
    assert "read oy.env" in titles and "write oy.env" in titles and "read fcm.json" in titles
    opens = [st for st in plan if st.title.startswith("firewall on")]
    assert {st.node.id for st in opens} == {"hub-1", "hub-6"}
    assert all("from 192.0.2.30 to any port 7400" in st.script for st in opens)
    assert titles.index(opens[-1].title) < titles.index("node key on hub-3")
    assert not any(st.phase == "tailscale" for st in plan)


def test_a_learner_is_online():
    obs = run.Printer()
    learner = {"healthy": True, "status": {"role": "learner", "members": [1, 2, 3, 4]}}
    assert run.done("online", learner, obs, voters=3)  # the fourth of three voters stays a learner
    assert not run.done("online", learner, obs, voters=4)  # still to be made a voter
    assert not run.done("online", learner, obs)
    assert not run.done("online", {"healthy": True, "status": {"role": "candidate"}}, obs, voters=3)
    # signed as a learner: online as one with seats free (a single voter and voters = 3)
    alone = {"healthy": True, "status": {"role": "learner", "members": [1, 2]}}
    assert run.done("online", alone, obs, voters=3, learner=True)
    assert not run.done("online", alone, obs, voters=3)


def test_found_needs_the_mesh_name_and_the_operator_keys(tmp_path):
    s = config.load(setup(tmp_path))
    legacy = config.Node(id="legacy", zone="legacy", ssh="root@198.51.100.1", run_as="")
    m = tomllib.loads(config.murmur_toml(s, s.node("hub-1"), [s.node("hub-1")]))
    assert m["cluster"]["mesh"] == "test" and m["cluster"]["operator_keys"] == ["a" * 64]
    s.operator_keys = []
    with pytest.raises(SystemExit, match="operator_keys"):
        steps.found_plan(s, legacy, s.node("hub-1"), "oy")
