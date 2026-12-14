"""The admin page on every node: each serves its own (its figures, incidents and histories from the mesh), the same
login everywhere, the port passed on to one node before gone, oy-node-stats without a socket on the mesh's network."""

import subprocess

from oy_deploy import cli, config, steps

MESH = """
mesh_name = "yo"

[admin]
label = "Yo"
node_stats = true

[ingress]
unit = "cloudflared-oy"
hostname = "hub.example.org"
forward = [8081]
forward_to = "hub-1"

[[node]]
id = "hub-1"
zone = "region-4"
ssh = "root@192.0.2.10"
mesh = "100.64.0.1:7400"
ingress = true

[[node]]
id = "hub-8"
zone = "region-2"
ssh = "root@192.0.2.14"
mesh = "100.64.0.14:7400"
ingress = true

[[node]]
id = "hub-9"
zone = "region-3"
ssh = "root@192.0.2.15"
mesh = "100.64.0.15:7400"
ingress = true
"""


def settings(tmp_path):
    (tmp_path / "yo.toml").write_text(MESH)
    return config.load(str(tmp_path / "yo.toml"))


def test_every_node_the_one_the_others_passed_the_port_to_last(tmp_path):
    s = settings(tmp_path)
    a = type("A", (), {"all": True, "nodes": []})()
    assert cli.admin_nodes(s, a) == ["hub-8", "hub-9", "hub-1"]
    a = type("A", (), {"all": False, "nodes": ["hub-1", "hub-9"]})()
    assert cli.admin_nodes(s, a) == ["hub-9", "hub-1"]


def test_the_cli_puts_the_page_on_every_node_with_one_login_and_node_stats_once(tmp_path, capsys):
    settings(tmp_path)
    assert cli.main(["--config", str(tmp_path / "yo.toml"), "admin", "--all", "--secrets-from", "hub-1",
                     "--dry-run"]) == 0
    out = capsys.readouterr().out
    # The login read on hub-1 (kept in memory), written on the others, never shown.
    assert out.count("# [admin] admin secrets read on hub-1") == 2
    assert out.count("# [admin] admin secrets from hub-1") == 2
    assert "# stdin: admin-env-hub-1 (from an earlier step, not shown)" in out
    # The page on each, oy-node-stats on each once.
    assert out.count("# [admin] swap in, start, check") == 3
    assert out.count("# [node stats] unit oy-node-stats-yo.service") == 3


def test_the_login_is_copied_only_where_it_differs_and_never_onto_its_source(tmp_path):
    s = settings(tmp_path)
    hub1, hub8, _ = s.nodes
    assert steps.admin_secrets_plan(hub1, hub1) == []
    read, write = steps.admin_secrets_plan(hub1, hub8)
    assert read.node is hub1 and read.capture == "admin-env-hub-1" and "cat /etc/yo/admin.env" in read.script
    assert write.node is hub8 and write.stdin == ("value", "admin-env-hub-1")
    assert "install -m 0600 -o root -g root /dev/stdin /etc/yo/admin.env" in write.script
    assert "admin secrets unchanged" in write.script
    for st in (read, write):
        assert subprocess.run(["bash", "-n"], input=st.script, text=True).returncode == 0


def test_the_port_passed_on_before_goes_and_the_page_takes_it(tmp_path):
    s = settings(tmp_path)
    plan = steps.admin_files_plan([steps.Env(s, s.nodes[1])])
    swap = next(st for st in plan if st.title == "swap in, start, check").script
    assert "for u in oy-forward-8081 oy-expose-8081; do" in swap
    assert swap.index("oy-forward-8081") < swap.index("systemctl restart")
    first = plan[0].script
    assert "d /run/yo-admin-request 0751 yo-admin yo-admin -" in first and "chmod 0751 /run/yo-admin-request" in first
    assert subprocess.run(["bash", "-n"], input=swap, text=True).returncode == 0


def test_node_stats_without_a_socket_write_into_the_mesh(tmp_path):
    s = settings(tmp_path)
    e = steps.Env(s, s.nodes[0])
    assert e.node_stats and not e.stats_port
    plan = steps.admin_plan([e])
    assert not any(st.title.startswith("socket") for st in plan)
    assert not any(st.phase == "node stats" and "read key" in st.title for st in plan)
    for n in s.nodes:
        on = [st for st in plan if st.node is n and st.phase == "node stats"]
        assert any(st.title == "rows.py" and st.stdin == ("file", str(steps.ADMIN_SRC / "rows.py")) for st in on)
        start = next(st for st in on if st.title == "start, check").script
        assert "oy-node-stats-yo.socket removed" in start
        assert subprocess.run(["bash", "-n"], input=start, text=True).returncode == 0
    unit = steps.node_stats_unit(s.nodes[1], e, e.members())
    assert "Environment=OY_ADMIN_SOCKET=/run/oy/admin.sock\n" in unit
    assert "LoadCredential" not in unit and "Nice=10\n" in unit
    import tomllib
    page = tomllib.loads(steps.admin_config([e]))["environment"][0]
    assert page["node"] == "hub-1"
    assert page["nodes"] == [{"id": "hub-1", "zone": "region-4", "stats": "local"},
                             {"id": "hub-8", "zone": "region-2"}, {"id": "hub-9", "zone": "region-3"}]
    assert "LoadCredential" not in steps.admin_dropins([e])["yo-admin.service"]


def test_the_api_host_s_home_goes_into_hub_toml(tmp_path):
    checkout = tmp_path / "svc"
    (checkout / "yo" / "ping").mkdir(parents=True)
    raw = {"checkout": str(checkout), "app": "yo", "services": {"ping": "yo/ping"}, "process": {"main": {"program": "x"}},
           "api_host": "api.example.org", "api_home": "https://example.org/services"}
    with __import__("unittest.mock").mock.patch.object(config, "git_head", return_value="a" * 40):
        svc = config.parse_services(raw)
    assert svc.api_home == "https://example.org/services"
    import pytest
    with pytest.raises(SystemExit):
        with __import__("unittest.mock").mock.patch.object(config, "git_head", return_value="a" * 40):
            config.parse_services({**raw, "api_home": "http://example.org"})


def test_while_the_pages_change_over_any_members_page_may_still_pull_a_nodes_figures(tmp_path):
    (tmp_path / "yo.toml").write_text(MESH.replace("node_stats = true", "node_stats_port = 8081"))
    s = config.load(str(tmp_path / "yo.toml"))
    e = steps.Env(s, s.nodes[0])
    sock = steps.node_stats_socket(s.nodes[1], e)
    assert "IPAddressAllow=100.64.0.1 100.64.0.15\n" in sock and "IPAddressDeny=any" in sock
    start = next(st for st in steps.node_stats_plan(s.nodes[1], e, e.members()) if st.title == "start, check").script
    assert "from 100.64.0.1 to any port 8081" in start and "from 100.64.0.15 to any port 8081" in start
