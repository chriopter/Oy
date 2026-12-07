"""`add NAME` from the network config: provider, roles, ingress, the plan's order and its guards (no server, no SSH)."""

import pytest

from oy_deploy import addnode, config, provider, steps

PIN = "ab" * 32


def network(**extra):
    raw = {
        "mesh_name": "yo", "operator_keys": [PIN], "murmur": {"redundancy": 1}, "tailscale": True, "binary": "oy",
        "binary_sha256": "cd" * 32, "credentials": ["apns.p8"],
        "provider": {"vultr": {"token_command": ["op", "read", "op://x/y"], "tags": ["oy-prod"]}},
        "ingress": {"token_command": ["op", "environment", "read", "E"], "token_var": "T", "token_base64": True,
                    "forward": [8081, 8090], "forward_to": "hub-1", "hostname": "hub.example.org"},
        "node": [
            {"id": "hub-1", "zone": "region-4", "ssh": "root@hub-one", "mesh": "100.64.0.1:7400", "etc": "/etc/oy",
             "data": "/var/lib/oy"},
            {"id": "hub-8", "zone": "region-2", "role": "learner", "provider": "vultr", "region": "region-2",
             "plan": "plan-small", "ingress": True},
        ],
    }
    raw.update(extra)
    return config.parse(raw)


def test_a_production_provider_never_carries_the_test_tag():
    with pytest.raises(SystemExit, match="load-test"):
        network(provider={"vultr": {"token_file": "t", "tags": ["oy-prod", "load-test"]}})
    s = network(provider={"vultr": {"token_file": "t", "tags": ["tui-test", "load-test"], "throwaway": True}})
    assert s.providers["vultr"].throwaway


def test_node_checks():
    with pytest.raises(SystemExit, match="role"):
        network(node=[{"id": "hub-1", "zone": "a", "ssh": "root@x", "role": "observer"}])
    with pytest.raises(SystemExit, match="region and plan"):
        network(node=[{"id": "hub-1", "zone": "a", "provider": "vultr"}])
    with pytest.raises(SystemExit, match="no \\[provider.hetzner\\]"):
        network(node=[{"id": "hub-1", "zone": "a", "provider": "hetzner", "region": "x", "plan": "y"}])


def test_cloud_init_has_keys_firewall_upgrades_swap_and_no_password():
    text = provider.cloud_init(["ssh-ed25519 AAAA one", "ssh-ed25519 BBBB two"], swap_mb=512)
    assert text.startswith("#cloud-config\n")
    assert "ssh_pwauth: false" in text and "PasswordAuthentication no" in text
    assert "      ssh-ed25519 AAAA one\n      ssh-ed25519 BBBB two" in text
    assert "package_upgrade: true" in text and "unattended-upgrades" in text
    assert f"size: {512 * 1024 * 1024}" in text
    assert "[ufw, allow, 22/tcp]" in text and "[ufw, --force, enable]" in text
    assert "set-ntp" in text


def add_plan(s, mesh="100.64.0.4:7400"):
    a = addnode.Add(s, "hub-8", dry_run=True)
    a.n.ssh = "root@192.0.2.4"
    a.n.mesh = a.n.mesh_listen = mesh
    return a, a.stage1(), a.stage2()


def test_the_plan_upgrades_joins_as_learner_then_ingress_then_checks():
    a, one, two = add_plan(network())
    titles = [st.title for st in one]
    assert titles.index("full upgrade (reboot if required)") < titles.index("up")
    assert one[-1].capture == "tailscale-ip"
    phases = [st.phase for st in two]
    titles = [st.title for st in two]
    # no seat check before: the role is signed into the authorization, and Murmur never makes a learner a voter
    assert not any("stays a learner" in t for t in titles)
    # the role is checked once the node is online, before sync, backups and long before any tunnel traffic
    assert titles.index("bring online") < titles.index("hub-8 is a learner") < titles.index("main sync")
    assert phases.index("ingress") > phases.index("media") > phases.index("sync")
    assert two[-1].phase == "check"
    # the connector only after the health check: the start step runs the check first
    start = next(st for st in two if st.title.startswith("into rotation"))
    assert start.script.index(steps.CHECK) < start.script.index("systemctl start cloudflared-oy")


def test_the_new_node_takes_hub_toml_and_tables_from_the_source_and_the_pinned_binary():
    a, _, two = add_plan(network())
    by = {st.title: st for st in two}
    assert by["read hub.toml (hub-1)"].node.id == "hub-1"
    assert by["the mesh's tables (from hub-1)"].script.startswith("sed -n '/^\\[tables[].]/,$p' /etc/oy/murmur.toml")
    kinds = [k for k, _ in by["murmur.toml"].stdin[1]]
    assert kinds == ["text", "value"]
    header = by["murmur.toml"].stdin[1][0][1]
    assert 'listen = "100.64.0.4:7400"' in header and 'seeds = ["100.64.0.1:7400"]' in header
    assert "[tables" not in header
    binary = by["hub binary (checksum checked on the node)"]
    assert "sha256sum -c" in binary.script and "cd" * 32 in binary.script
    unit = by["systemd unit"].stdin[1]
    assert "Requires=oy.socket" in unit


def test_ingress_forwards_ports_to_the_source_admitting_only_this_node():
    a, _, two = add_plan(network())
    expose = [st for st in two if st.node.id == "hub-1" and st.phase == "ingress"]
    assert len(expose) == 2
    assert "ListenStream=100.64.0.1:8081" in expose[0].script and "IPAddressDeny=any" in expose[0].script
    assert "IPAddressAllow=100.64.0.4" in expose[0].script
    forward = [st for st in two if st.node.id == "hub-8" and st.title.endswith("(proxy)")]
    assert "systemd-socket-proxyd --connections-max=512 100.64.0.1:8081" in forward[0].stdin[1]
    token = next(st for st in two if st.title == "the tunnel's token (root only)")
    assert token.stdin == ("secret", "tunnel-token")
    assert "0600" in token.script


def test_no_rotation_sets_the_marker_before_the_watch_and_never_starts_the_connector():
    s = network()
    a = addnode.Add(s, "hub-8", dry_run=True, rotation=False)
    a.n.ssh, a.n.mesh = "root@192.0.2.4", "100.64.0.4:7400"
    two = a.stage2()
    titles = [st.title for st in two]
    assert "into rotation: health check, then the connector" not in titles
    off = titles.index("out of rotation (rotate on later)")
    assert off < titles.index("watch (starts the connector once healthy)")
    assert steps.ROTATION_OFF in two[off].script and "systemctl stop cloudflared-oy" in two[off].script
    # the check and the watch both honour the marker: a reboot or a manual start never brings it in
    assert steps.ROTATION_OFF in steps.ingress_check_script(s, a.n)
    assert steps.ROTATION_OFF in steps.watch_script(s)


def test_the_health_check_takes_out_a_member_cut_off_from_its_leader():
    import json
    import subprocess
    s = network()
    script = steps.ingress_check_script(s, s.node("hub-8"))
    line = next(x for x in script.splitlines() if x.startswith("r=$(printf"))
    program = line.split("python3 -I -c ", 1)[1].rsplit(")", 1)[0]
    import shlex
    code = shlex.split(program)[0]

    def verdict(status):
        return subprocess.run(["python3", "-I", "-c", code], input=json.dumps(status), capture_output=True,
                              text=True).stdout.strip()
    assert verdict({"role": "learner", "lag": 0, "leader_heard_ms": 600}) == "ok"
    assert verdict({"role": "leader", "lag": 0, "leader_heard_ms": 11198652}) == "ok"
    assert verdict({"role": "learner", "lag": 0, "leader_heard_ms": 142947}).startswith("role learner lag 0 leader heard")
    assert verdict({"role": "learner", "lag": 0}) != "ok"
    assert verdict({"role": "learner", "lag": 500, "leader_heard_ms": 10}) != "ok"
    # A hub on Murmur 0.3 says whether it serves: that decides (a leader without a majority is out too), max_lag still
    # holds; the old rule only for a hub without `serving`.
    assert verdict({"role": "follower", "lag": 0, "leader_heard_ms": 9000, "serving": True}) == "ok"
    assert verdict({"role": "leader", "lag": 0, "serving": False,
                    "stale_reason": "leader without a majority: none answered for 9000 ms (at most 8000 ms)"}) \
        == "not serving: leader without a majority: none answered for 9000 ms (at most 8000 ms)"
    assert verdict({"role": "follower", "lag": 0, "leader_heard_ms": 10, "serving": False,
                    "stale_reason": "no leader known"}) == "not serving: no leader known"
    assert verdict({"role": "follower", "lag": 500, "serving": True}) != "ok"


def test_rotate_on_removes_the_marker_then_checks_then_starts():
    s = network()
    on = steps.rotation(s, s.node("hub-8"), True).script
    assert on.index("rm -f " + steps.ROTATION_OFF) < on.index(steps.CHECK) < on.index("systemctl start cloudflared-oy")


def test_no_secret_on_a_command_line():
    a, one, two = add_plan(network())
    for st in one + two:
        if st.stdin and st.stdin[0] == "secret":
            assert "cat" in st.script or "$(cat)" in st.script or "read" in st.script


def test_a_voter_node_checks_for_follower():
    s = network()
    s.node("hub-8").role = "voter"
    a, _, two = add_plan(s)
    assert not any("stays a learner" in st.title for st in two)
    role = next(st for st in two if st.title == "hub-8 is a voter")
    assert "leader|follower" in role.script


def test_tunnel_token_from_an_environment_line(monkeypatch):
    import base64
    import subprocess
    token = "eyJh" + "x" * 60
    out = f"OTHER=1\nT={base64.b64encode(token.encode()).decode()}\n"
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, out, ""))
    assert addnode.tunnel_token(network().ingress) == token


def test_preflight_reads_every_secret_the_plan_needs(monkeypatch, tmp_path):
    """Every ("secret", NAME) a step of the plan reads is in the preflight's secrets: nothing fails half way."""
    import subprocess
    from oy_deploy import cli, offsite
    binary = tmp_path / "oy"
    binary.write_bytes(b"x")
    monkeypatch.delenv("OY_DEPLOY_TS_AUTHKEY", raising=False)
    monkeypatch.delenv("TS_AUTHKEY", raising=False)
    s = network(binary=str(binary), binary_sha256="", tailscale_auth_key_command=["op", "item", "get", "x"],
                backup={"remote": "local", "recipients": "r", "local_dir": str(tmp_path), "offsite": "r2:b/oy",
                        "offsite_conf_command": ["op", "read", "x"]})
    monkeypatch.setattr(cli, "operator_key", lambda s: "op-key")
    monkeypatch.setattr(addnode, "first_line", lambda c, w: "FAKE-auth-key")
    monkeypatch.setattr(offsite, "conf", lambda b: "[r2]\n")
    monkeypatch.setattr(addnode, "tunnel_token", lambda ig: "eyJ" + "a" * 60)
    a = addnode.Add(s, "hub-8")
    a.preflight()
    a.n.ssh, a.n.mesh = "root@192.0.2.4", "100.64.0.4:7400"
    needed = set()
    for st in a.stage1() + a.stage2():
        parts = st.stdin[1] if st.stdin and st.stdin[0] == "lines" else [st.stdin] if st.stdin else []
        needed |= {name for kind, name in parts if kind == "secret"}
    assert needed <= set(a.secrets), needed - set(a.secrets)
    assert {"operator-key", "tailscale-auth-key", "tunnel-token", steps.OFFSITE_CONF} <= set(a.secrets)


def test_a_changed_tunnel_token_restarts_a_running_connector(tmp_path):
    """The connector reads its token at start: a new token (another tunnel) must restart it, an unchanged one not."""
    import subprocess
    s = network()
    a, _, two = add_plan(s)
    step = next(st for st in two if st.title == "the tunnel's token (root only)")
    script = step.script.replace("/etc/cloudflared/", str(tmp_path) + "/").replace(
        "install -D -m 0600 -o root -g root /dev/stdin", "install -D -m 0600 /dev/stdin")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "systemctl").write_text(f"#!/bin/sh\necho \"$@\" >> {tmp_path}/systemctl.log\nexit 0\n")
    (bin_ / "systemctl").chmod(0o755)
    env = {"PATH": f"{bin_}:/usr/bin:/bin"}

    def run(token):
        return subprocess.run(["bash", "-c", "set -eu\n" + script], input=token, capture_output=True, text=True,
                              env=env).stdout
    assert "token written" in run("first-token") and "restarted" in run("second-token")
    assert (tmp_path / "cloudflared-oy.token").read_text() == "second-token"
    assert "token unchanged" in run("second-token")
    assert (tmp_path / "systemctl.log").read_text().count("restart cloudflared-oy") == 2


def test_every_apt_step_waits_for_the_dpkg_lock():
    a, one, two = add_plan(network(backup={"remote": "r:b", "recipients": "r"}))
    apt = [st for st in one + two if "apt-get" in st.script]
    assert apt and all(line.count("apt-get") == line.count("apt-get -o DPkg::Lock::Timeout=900")
                       for st in apt for line in st.script.splitlines())
    assert "cloud-init status --wait" in one[next(i for i, st in enumerate(one) if st.title == "packages")].script


def test_the_bundled_tools_come_first_on_path(tmp_path, monkeypatch):
    from oy_deploy import cli
    monkeypatch.setattr(cli, "BUNDLED", tmp_path)
    env = {"PATH": "/usr/bin"}
    cli.bundled_path(env)
    cli.bundled_path(env)
    assert env["PATH"] == f"{tmp_path}:/usr/bin"


def test_snippet_names_what_the_config_needs():
    s = network()
    n = s.node("hub-8")
    n.ssh, n.mesh = "root@192.0.2.4", "100.64.0.4:7400"
    text = addnode.snippet(n)
    assert 'role = "learner"' in text and 'mesh = "100.64.0.4:7400"' in text and "ingress = true" in text
