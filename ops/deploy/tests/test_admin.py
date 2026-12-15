import os
import sys
import tomllib
from pathlib import Path
from unittest.mock import patch

from oy_deploy import cli, config, steps

LIVE = """
mesh_name = "yo"

[admin]
label = "Yo"
formerly = "live"
node_stats_port = 8081
reboot_timer = "yo-reboot.timer"
bot_apps = { yogpt = "YoGPT", cli = "CLI" }

[admin.services]
db = "/var/lib/yo-services/db/live.sqlite"
units = [{ label = "YoGPT", unit = "yo-service@yogpt.service" }]

[admin.release_names]
"ios/202611241344" = "1.0.0-RC35"

[ingress]
unit = "cloudflared-oy"
hostname = "hub.example.org"

[[node]]
id = "hub-1"
zone = "region-4"
ssh = "root@192.0.2.10"
mesh = "100.64.0.1:7400"
etc = "/etc/oy"
data = "/var/lib/oy"

[[node]]
id = "hub-8"
zone = "region-2"
ssh = "root@192.0.2.14"
mesh = "100.64.0.14:7400"
ingress = true
"""

DEV = """
mesh_name = "yo-dev"

[admin]
label = "Yo dev"
baseline = ["ios"]

[[node]]
id = "hub-1"
zone = "region-4"
ssh = "root@192.0.2.10"
mesh = "100.64.0.1:7410"
listen = "127.0.0.1:8090"
etc = "/etc/oy-dev"
data = "/var/lib/oy-dev"
bin = "/opt/yo/oy-dev"
run_as = "yo-dev"
service = "oy-dev"
"""


def envs(tmp_path):
    (tmp_path / "yo.toml").write_text(LIVE)
    (tmp_path / "yo-dev.toml").write_text(DEV)
    s = config.load(str(tmp_path / "yo.toml"))
    a = type("A", (), {"with_": [str(tmp_path / "yo-dev.toml")]})()
    return cli.admin_envs(s, a, "hub-1")


def test_one_admin_two_environments_from_the_services_files(tmp_path, capsys):
    (tmp_path / "yo.toml").write_text(LIVE)
    (tmp_path / "yo-dev.toml").write_text(DEV)
    assert cli.main(["--config", str(tmp_path / "yo.toml"), "admin", "hub-1", "--with", str(tmp_path / "yo-dev.toml"),
                     "--dry-run"]) == 0
    out = capsys.readouterr().out
    for f in steps.ADMIN_FILES:
        assert f"/opt/yo/admin.new/{f}" in out
    for u in steps.ADMIN_UNITS + ("oy-admin-status-yo.service", "oy-admin-status-yo-dev.service"):
        assert f"/etc/systemd/system/{u}" in out
    assert "install -d -m 0750 -o root -g yo-admin /etc/oy-admin" in out
    assert "install -D -m 0640 -o root -g yo-admin /dev/stdin /etc/oy-admin/admin.toml" in out
    assert "/etc/oy/admin-oy.env" in out  # removed: no longer read


def test_the_page_reads_its_configuration_without_a_way_into_a_services_etc(tmp_path):
    """The configuration in /etc/oy-admin (root:yo-admin), not in the service's etc (root only, its secrets): the
    configuration from before and the ACL that let the page's user through to it go, and the page's user is checked
    to read the new one. Every step's script is valid shell."""
    import subprocess
    plan = steps.admin_files_plan(envs(tmp_path))
    swap = next(st for st in plan if st.title == "swap in, start, check").script
    assert "rm -f /etc/oy/admin.toml\n" in swap
    assert "setfacl -x u:yo-admin /etc/oy " in swap and "setfacl -d -x u:yo-admin /etc/oy\n" in swap
    assert "setfacl -b /etc/oy\n" in swap  # only when nothing else extended is left
    assert "runuser -u yo-admin -- python3 -I -c" in swap and " /etc/oy-admin/admin.toml || {" in swap
    assert swap.index("setfacl -x") < swap.index("systemctl restart")
    for st in plan:
        if st.script:
            assert subprocess.run(["bash", "-n"], input=st.script, text=True).returncode == 0, st.title


def test_the_admins_configuration_is_what_the_page_reads(tmp_path):
    e = envs(tmp_path)
    assert [x.name for x in e] == ["yo", "yo-dev"]
    text = steps.admin_config(e)
    raw = tomllib.loads(text)
    sys.path.insert(0, str(steps.ADMIN_SRC))
    import envs as page_envs  # the admin's own reader
    parsed = page_envs.parse(raw)
    yo, dev = parsed["environment"]
    assert (parsed["reboot_timer"], parsed["tunnel_unit"]) == ("yo-reboot.timer", "cloudflared.service")
    assert (yo["label"], yo["hub_url"], yo["token_var"], yo["data"], yo["env_file"], yo["unit"]) == (
        "Yo", "http://127.0.0.1:8080", "OY_ADMIN_TOKEN_YO", "/var/lib/oy/murmur", "/etc/oy/oy.env", "oy.service")
    assert yo["nodes"] == [{"id": "hub-1", "zone": "region-4", "stats": "local"},
                           {"id": "hub-8", "zone": "region-2", "stats": "100.64.0.14:8081"}]
    assert yo["node_stats"] == "/run/oy-node-stats/yo/node.json" and yo["formerly"] == "live"
    assert yo["bot_apps"] == {"yogpt": "YoGPT", "cli": "CLI"}
    assert yo["services"]["units"] == [{"label": "YoGPT", "unit": "yo-service@yogpt.service"}]
    assert yo["release_names"] == {"ios/202611241344": "1.0.0-RC35"}
    assert (dev["hub_url"], dev["token_var"], dev["unit"], dev["baseline"]) == (
        "http://127.0.0.1:8090", "OY_ADMIN_TOKEN_YO_DEV", "oy-dev.service", ["ios"])
    assert dev["nodes"] == [{"id": "hub-1", "zone": "region-4"}] and dev["node_stats"] == ""  # no node_stats_port


def test_an_environment_without_a_backup_section_has_no_backup_checks(tmp_path):
    """[backup] is what says that a service has backups: no switch of its own for the page."""
    e = envs(tmp_path)
    e[0].s.backup = config.Backup(remote="r2:x", recipients="k") if e[0].s.backup is None else e[0].s.backup
    e[1].s.backup = None
    yo, dev = tomllib.loads(steps.admin_config(e))["environment"]
    assert "backups" not in yo and dev["backups"] is False


def test_tokens_copied_on_the_node_and_the_page_reads_them(tmp_path):
    e = envs(tmp_path)
    script = steps.admin_tokens_script(e)
    assert "/etc/oy/oy.env" in script and "/etc/oy-dev/oy.env" in script and "OY_ADMIN_TOKEN_YO_DEV" in script
    assert "/etc/oy/admin-tokens.env" in script and "chmod 0600" in script
    dropins = steps.admin_dropins(e)
    assert "EnvironmentFile=/etc/oy/admin-tokens.env\n" in dropins["yo-admin.service"]
    assert "Environment=ADMIN_CONFIG=/etc/oy-admin/admin.toml\n" in dropins["yo-admin-users.service"]
    assert "Environment=ADMIN_CONFIG=/etc/oy-admin/admin.toml\n" in dropins["yo-admin.service"]
    # The collector as the first environment's hub user, reading each environment's Murmur files.
    assert "User=yo\n" in dropins["yo-admin-users.service"]
    assert "ReadWritePaths=-/var/lib/oy/murmur -/var/lib/oy-dev/murmur\n" in dropins["yo-admin-users.service"]
    unit = steps.admin_status_unit(e[1])
    assert "User=yo-dev\n" in unit and "OY_BIN=/opt/yo/oy-dev OY_HUB_CONFIG=/etc/oy-dev/hub.toml" in unit
    assert "/run/oy-admin-status/yo-dev" in unit


def test_every_hub_has_its_admin_socket_and_the_token_only_while_it_is_set(tmp_path):
    """The node is the admin (YoAgain/yo#20): every hub's unit serves its admin socket, the page's configuration names
    it for each environment, and on the page's node a drop-in hands it to the page's group. The token is copied only
    from a hub that still has one (the change); one without is reached through its socket alone, never refused."""
    e = envs(tmp_path)
    yo, dev = tomllib.loads(steps.admin_config(e))["environment"]
    assert (yo["admin_socket"], dev["admin_socket"]) == ("/run/oy/admin.sock", "/run/oy-dev/admin.sock")
    hub = config.unit(e[0].s.nodes[1])
    assert "Environment=YO_ADMIN_SOCKET=/run/oy/admin.sock\n" in hub and "RuntimeDirectoryMode=0711\n" in hub
    plan = steps.admin_plan(e)
    dropins = [st for st in plan if "(admin socket for the page)" in st.title]
    assert [st.title for st in dropins] == ["drop-in oy.service (admin socket for the page)",
                                            "drop-in oy-dev.service (admin socket for the page)"]
    # The group's number as the system resolves it (getent), written into the drop-in; refused without the group.
    import subprocess
    bindir, unitdir = tmp_path / "bin", tmp_path / "units"
    bindir.mkdir()
    script = dropins[0].script.replace("/etc/systemd/system", str(unitdir))
    for answer, code in (("yo-admin:x:991:\n", 0), ("", 1)):
        (bindir / "getent").write_text(f"#!/bin/sh\nprintf '{answer}'\n")
        (bindir / "getent").chmod(0o755)
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                              env={"PATH": f"{bindir}:/usr/bin:/bin"})
        assert done.returncode == code, done.stderr
    assert (unitdir / "oy.service.d" / "admin-socket.conf").read_text() == (
        "[Service]\nSupplementaryGroups=yo-admin\nEnvironment=YO_ADMIN_SOCKET_GID=991\n")
    assert "groupadd --system yo-admin" in plan[0].script and "usermod -aG yo-admin yo-admin" in plan[0].script
    script = steps.admin_tokens_script(e)
    assert "refused" not in script and 'if [ -n "$v" ]' in script and "OY_ADMIN_TOKEN_YO_DEV" in script
    # An [admin] admin_socket of the service's own still wins.
    (tmp_path / "yo.toml").write_text(LIVE.replace('label = "Yo"', 'label = "Yo"\nadmin_socket = "/run/x/admin.sock"'))
    s = config.load(str(tmp_path / "yo.toml"))
    e = cli.admin_envs(s, type("A", (), {"with_": [str(tmp_path / "yo-dev.toml")]})(), "hub-1")
    assert tomllib.loads(steps.admin_config(e))["environment"][0]["admin_socket"] == "/run/x/admin.sock"


def test_the_token_script_on_a_node_copies_only_the_tokens_still_set(tmp_path):
    e = envs(tmp_path)
    etc_yo, etc_dev = tmp_path / "etc-oy", tmp_path / "etc-oy-dev"
    etc_yo.mkdir()
    etc_dev.mkdir()
    (etc_yo / "oy.env").write_text('YO_ADMIN_TOKEN="tok"\n')
    (etc_dev / "oy.env").write_text("YO_BOT_ACCOUNTS=x\n")
    script = steps.admin_tokens_script(e).replace("/etc/oy-dev/", f"{etc_dev}/").replace("/etc/oy/", f"{etc_yo}/")
    import subprocess
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert (etc_yo / "admin-tokens.env").read_text() == "OY_ADMIN_TOKEN_YO=tok\n"
    assert "admin tokens: 1 of 2" in done.stdout


def test_node_stats_per_environment_the_members_open_to_the_admins_server_only(tmp_path):
    e = envs(tmp_path)
    plan = steps.admin_plan(e)
    hub1, hub4 = e[0].s.nodes
    on4 = [st for st in plan if st.node is hub4]
    assert {st.phase for st in on4} == {"node stats"}
    sock = next(st for st in on4 if st.title.startswith("socket")).stdin[1]
    assert "ListenStream=100.64.0.14:8081" in sock and "IPAddressAllow=100.64.0.1" in sock and "IPAddressDeny=any" in sock
    # The admin's own server reads the file: no socket there; yo-dev has no node stats at all.
    assert not any(st.title.startswith("socket") for st in plan if st.node is hub1)
    assert not any("oy-node-stats-yo-dev" in st.title for st in plan)
    unit = steps.node_stats_unit(hub4, e[0], e[0].members())
    assert "SupplementaryGroups=systemd-journal\n" in unit  # the outages between its rounds
    assert "User=yo\n" in unit and "OY_DATA=/var/lib/yo/murmur" in unit and "/run/oy-node-stats/yo" in unit
    assert '"OY_NODE_PEERS=hub-1=100.64.0.1:7400 hub-8=100.64.0.14:7400"' in unit
    assert '"OY_NODE_UNITS=oy.service cloudflared-oy.service"' in unit
    assert '"OY_PROBE_URL=https://hub.example.org/.well-known/yo-hub"' in unit
    start = next(st for st in on4 if st.title == "start, check").script
    assert "oy-node-stats.service" in start and "probes.json" in start  # the one before environments: stopped, its history kept
    assert not any("restart oy" in st.script or "oy.service " in st.script for st in on4)


def test_every_file_it_sends_is_in_the_repo(tmp_path):
    for st in steps.admin_plan(envs(tmp_path)):
        if st.stdin and st.stdin[0] == "file":
            assert Path(st.stdin[1]).is_file(), st.stdin[1]


def test_refused_without_the_operators_secrets_never_writes_them(tmp_path):
    plan = steps.admin_plan(envs(tmp_path))
    assert "refused: /etc/yo/admin.env missing" in plan[0].script
    assert not any(st.script.startswith(f"install -D -m 0644 -o root -g root /dev/stdin {steps.ADMIN_SECRETS}") for st in plan)


def test_an_other_service_needs_a_node_on_the_same_server(tmp_path):
    (tmp_path / "yo.toml").write_text(LIVE)
    (tmp_path / "other.toml").write_text(DEV.replace('id = "hub-1"', 'id = "hub-7"').replace("192.0.2.10", "192.0.2.77"))
    s = config.load(str(tmp_path / "yo.toml"))
    a = type("A", (), {"with_": [str(tmp_path / "other.toml")]})()
    try:
        cli.admin_envs(s, a, "hub-1")
    except SystemExit as e:
        assert "has no node on hub-1" in str(e)
    else:
        raise AssertionError("an environment without a node on the admin's server was taken")


def test_levels_from_the_node_the_admin_ran_on_kept_for_the_page(tmp_path, capsys):
    """--levels-from NODE: per environment with that node, its levels (counts only) read there and kept on the admin's
    node before the page restarts; the export and the import as they run, on a real local.db."""
    import sqlite3
    import subprocess
    e = envs(tmp_path)
    plan = steps.admin_plan(e, "hub-1")
    levels = [st for st in plan if st.title.startswith("levels of")]
    assert [(st.title, st.node.id) for st in levels] == [
        ("levels of yo from hub-1", "hub-1"), ("levels of yo kept", "hub-1"),
        ("levels of yo-dev from hub-1", "hub-1"), ("levels of yo-dev kept", "hub-1")]
    assert levels[0].capture == "levels-yo" and levels[1].stdin == ("value", "levels-yo")
    assert "/var/lib/oy/murmur/local.db" in levels[0].script and "/var/lib/oy-dev/murmur/local.db" in levels[2].script
    assert "/var/lib/yo-admin/levels-yo-dev.db" in levels[3].script
    assert plan.index(levels[-1]) < next(i for i, st in enumerate(plan) if st.title == "swap in, start, check")
    # The scripts themselves: a node's local.db (levels and counters) in, the levels alone out.
    local = tmp_path / "local.db"
    db = sqlite3.connect(local)
    db.execute("CREATE TABLE stat (metric TEXT, key TEXT NOT NULL DEFAULT '', hour INTEGER, value INTEGER, "
               "PRIMARY KEY (metric, key, hour))")
    db.executemany("INSERT INTO stat VALUES (?, '', ?, ?)", [
        ("build:ios/202612010000", 499000, 700), ("source:fdroid", 499000, 120), ("active-48h", 499000, 650),
        ("queue-age-1h", 499000, 3), ("yo-out", 499000, 5478), ("http", 499001, 9)])
    db.execute("INSERT INTO stat VALUES ('diag', '7', 499000, 1)")
    db.commit()
    db.close()
    out = subprocess.run(["python3", "-I", "-c", steps.levels_export(str(local))], capture_output=True, text=True,
                         check=True).stdout
    kept = tmp_path / "levels-yo.db"
    for _ in range(2):  # again: replaced, the same
        said = subprocess.run(["python3", "-I", "-c", steps.LEVELS_LOAD, str(kept)], input=out, capture_output=True,
                              text=True, check=True).stdout
    assert said.strip() == "levels kept: 4 rows, 1 hours, hours 499000..499000"
    rows = sorted(sqlite3.connect(kept).execute("SELECT metric, hour, value FROM stat"))
    assert rows == [("active-48h", 499000, 650), ("build:ios/202612010000", 499000, 700),
                    ("queue-age-1h", 499000, 3), ("source:fdroid", 499000, 120)]
    assert not (tmp_path / "levels-yo.db.new").exists()


def test_levels_from_a_node_of_no_environment_is_refused(tmp_path):
    import pytest
    with pytest.raises(SystemExit, match="no environment has that node"):
        steps.admin_plan(envs(tmp_path), "hub-9")


def test_the_cli_takes_levels_from(tmp_path, capsys):
    (tmp_path / "yo.toml").write_text(LIVE)
    (tmp_path / "yo-dev.toml").write_text(DEV)
    assert cli.main(["--config", str(tmp_path / "yo.toml"), "admin", "hub-1", "--with", str(tmp_path / "yo-dev.toml"),
                     "--levels-from", "hub-1", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "# [admin] levels of yo from hub-1" in out and "# stdin: levels-yo (from an earlier step, not shown)" in out


NEW_V1 = "e5b0bd4299bf16fda3a3b32fbd903f3cdd9ee5b72af7b7823b68cc4d026a4810"  # oy/stats-read/v1, seed 32 × 0x01
BEFORE_V1 = "2332bb19e6e8978bf54488d6b5dc4e9f1476b6299729b427e657f02a18bf14dd"  # "stats read" v1 (Oy v0.6.0 to v0.6.2)


def test_the_read_key_derived_as_oy_service_keys_does():
    """The same values as server/src/service_keys.rs (the_stats_read_key_is_fixed_per_version): one key, two places;
    the key of before only as a second line, only while [admin] stats_key_before is on."""
    from oy_deploy import stats_key
    seed = bytes([1] * 32)
    assert stats_key.derive(seed, 1) == NEW_V1 and stats_key.derive_before(seed, 1) == BEFORE_V1
    assert stats_key.derive(seed, 2) != stats_key.derive(seed, 1)
    assert stats_key.keys(seed, {}) == (NEW_V1 + "\n", "\n")
    # First step of the change: the key of before stays in use, the new one is accepted beside it.
    assert stats_key.keys(seed, {"stats_key_before": True}) == (BEFORE_V1 + "\n", NEW_V1 + "\n")
    import pytest
    for bad in (b"x" * 31, b""):
        with pytest.raises(stats_key.Failed):
            stats_key.derive(bad, 1)
    assert stats_key.version({}) == 1 and stats_key.version({"stats_key_version": 3}) == 3
    with pytest.raises(stats_key.Failed):
        stats_key.version({"stats_key_version": 0})
    with pytest.raises(stats_key.Failed):
        stats_key.keys(seed, {"stats_key_before": "yes"})


def test_the_seed_from_its_command_raw_or_hex_never_anything_else(tmp_path):
    import pytest
    from oy_deploy import stats_key
    raw = tmp_path / "seed"
    raw.write_bytes(bytes(range(32)))
    assert stats_key.seed(["cat", str(raw)]) == bytes(range(32))
    assert stats_key.seed(["echo", bytes(range(32)).hex()]) == bytes(range(32))
    for command in ([], ["false"], ["echo", "nope"]):
        with pytest.raises(stats_key.Failed):
            stats_key.seed(command)


def test_the_read_key_on_every_member_root_only_handed_to_node_stats_and_the_page(tmp_path):
    e = envs(tmp_path)
    hub1, hub4 = e[0].s.nodes
    # Checked by default (refused without), written with --stats-key from the operator's secret; yo-dev has no stats.
    checks = [st for st in steps.admin_plan(e) if "read key" in st.title]
    assert [(st.title, st.node.id) for st in checks] == [("read key of yo there", "hub-1"), ("read key of yo there", "hub-8")]
    assert "/etc/oy/stats-read.key" in checks[0].script and "--stats-key" in checks[0].script
    # The file of before made empty where it is missing (the units load it), never over one there.
    assert "[ -e /etc/oy/stats-read-next.key ] || install -m 0600 -o root -g root /dev/null" in checks[0].script
    plan = steps.admin_plan(e, None, True)
    writes = [st for st in plan if "read key" in st.title]
    assert [(st.node.id, st.stdin) for st in writes] == [
        ("hub-1", ("secret", "stats-read-yo")), ("hub-1", ("secret", "stats-read-yo-next")),
        ("hub-8", ("secret", "stats-read-yo")), ("hub-8", ("secret", "stats-read-yo-next"))]
    assert writes[2].script == "install -D -m 0600 -o root -g root /dev/stdin /etc/yo/stats-read.key"
    assert writes[3].script == "install -D -m 0600 -o root -g root /dev/stdin /etc/yo/stats-read-next.key"
    assert plan.index(writes[-1]) < next(i for i, st in enumerate(plan) if st.title == "start, check")
    unit = steps.node_stats_unit(hub4, e[0], e[0].members())
    assert "LoadCredential=stats-read:/etc/yo/stats-read.key\n" in unit and "OY_LIVE_SOCKET=/run/oy/live.sock" in unit
    assert "LoadCredential=stats-read-next:/etc/yo/stats-read-next.key\n" in unit
    page = steps.admin_dropins(e)["yo-admin.service"]
    assert "LoadCredential=stats-read-yo:/etc/oy/stats-read.key\n" in page and "stats-read-yo-dev" not in page
    assert "LoadCredential=stats-read-yo-next:/etc/oy/stats-read-next.key\n" in page
    hub = config.unit(hub4)
    assert "RuntimeDirectory=oy\n" in hub and "Environment=YO_LIVE_SOCKET=/run/oy/live.sock" in hub


def test_the_cli_derives_the_key_once_per_environment_and_only_with_the_flag(tmp_path):
    seed = tmp_path / "seed"
    seed.write_bytes(bytes([1] * 32))
    (tmp_path / "yo.toml").write_text(f"service_seed_command = [\"cat\", \"{seed}\"]\n" + LIVE)
    (tmp_path / "yo-dev.toml").write_text(DEV)
    ran = []

    class Runner:
        def __init__(self, secrets=None, **_):
            ran.append(dict(secrets or {}))

        def run(self, plan):
            ran.append([st.title for st in plan if "read key" in st.title])
    args = ["--config", str(tmp_path / "yo.toml"), "admin", "hub-1", "--with", str(tmp_path / "yo-dev.toml")]
    with patch("oy_deploy.run.Runner", Runner):
        assert cli.main(args + ["--stats-key"]) == 0
        assert cli.main(args) == 0
    secrets = {"stats-read-yo": NEW_V1 + "\n", "stats-read-yo-next": "\n"}
    written = ["read key of yo", "second read key of yo"] * 2
    assert ran == [secrets, written, {}, ["read key of yo there", "read key of yo there"]]
