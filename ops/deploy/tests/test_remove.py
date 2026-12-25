"""`remove NAME` is safe to repeat and finishes what a failed run left (soak F-J: a removal whose outcome was unknown,
"peer did not reply", had committed; the re-run then stopped at "no member named", never reaching the hub, the
forwarding or the server). The steps run locally against a fake `oy` that keeps its members in a JSON file."""

import json
import sys

import pytest

from oy_deploy import addnode, provider, run, steps
from test_addnode import network

FAKE_OY = r"""#!PYTHON
import json, os, sys
state = os.environ["FAKE_OY_STATE"]
s = json.load(open(state))
a = sys.argv[1:]
s["calls"].append(a)
def save():
    json.dump(s, open(state, "w"))
if a[:2] == ["status", "--json"]:
    if s.get("voter_drops_after") is not None:
        retired_voters = [m for m in s["members"] if m.get("retired") and m.get("voter")]
        if retired_voters:
            s["voter_drops_after"] -= 1
            if s["voter_drops_after"] <= 0:
                for m in retired_voters:
                    m["voter"] = False
    voters = s.get("seats_voters")
    if voters is None:
        voters = [{"id": m["id"], "zone": m["zone"]} for m in s["members"] if m.get("voter")]
    save(); print(json.dumps({"id": "hub-1", "members": s["members"], "seats": {"voters": voters}})); sys.exit(0)
if a[0] == "remove":
    if a[1] == "--id":
        m = [m for m in s["members"] if m["member_id"] == a[2] and m["generation"] == a[4]]
    else:
        m = [m for m in s["members"] if m["id"] == a[1]]
        if not m:
            save(); print("oy: no member named %s (removed already, or never one)" % a[1], file=sys.stderr); sys.exit(1)
    if s.get("timeouts", 0) > 0:  # the peer did not reply, but the removal committed
        s["timeouts"] -= 1
        for x in m: x["retired"] = True
        save(); print("removing: the outcome is unknown (peer did not reply)", file=sys.stderr); sys.exit(1)
    if s.get("stuck"):
        save(); print("removing: no majority", file=sys.stderr); sys.exit(1)
    s["members"] = [x for x in s["members"] if x not in m]
    save(); print("ok: removed"); sys.exit(0)
save(); sys.exit(2)
"""


def member(name, mid, gen="1", retired=False, voter=False):
    return {"id": name, "member_id": mid, "generation": gen, "zone": "z", "reachable": True, "retired": retired,
            "voter": voter}


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """Every node local; systemctl, ufw and sleep stubs that log; oy the fake above; a clock (`date +%s`) that goes 10 s
    on with each reading, so a wait's deadline is reached without waiting."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "log"
    for tool in ("systemctl", "ufw", "sleep"):
        (bin_dir / tool).write_text(f"#!/bin/sh\necho {tool} \"$@\" >> {log}\n")
        (bin_dir / tool).chmod(0o755)
    clock = tmp_path / "clock"
    (bin_dir / "date").write_text(f"#!/bin/sh\nn=$(cat {clock} 2>/dev/null || echo 1000)\necho $((n + 10)) > {clock}\necho $n\n")
    (bin_dir / "date").chmod(0o755)
    oy = bin_dir / "oy"
    oy.write_text(FAKE_OY.replace("#!PYTHON", "#!" + sys.executable))
    oy.chmod(0o755)
    state = tmp_path / "state.json"
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.setenv("FAKE_OY_STATE", str(state))
    s = network(tailscale=False, mesh_port=7400)
    for n in s.nodes:
        n.ssh, n.run_as, n.bin = "local", "", str(oy)
    s.node("hub-8").mesh = "192.0.2.4:7400"

    class Fake:
        settings = s

        def members(self, *ms, **extra):
            state.write_text(json.dumps({"members": list(ms), "calls": [], **extra}))

        def state(self):
            return json.loads(state.read_text())

        def log(self):
            return log.read_text() if log.exists() else ""
    return Fake()


@pytest.fixture
def no_provider(monkeypatch):
    deleted = []
    monkeypatch.setattr(provider.Vultr, "find", lambda self, node_id: provider.Server(
        "i-4", self.label(node_id), "127.0.0.1", "", "active", "region-2", "p", []))
    monkeypatch.setattr(provider.Vultr, "delete", lambda self, node_id: deleted.append(node_id) or True)
    return deleted


def remove(fake, lines=None):
    addnode.removal(fake.settings, "hub-8", None, dry_run=False, timeout=30, log=(lines if lines is not None else []).append,
                    observer=Quiet())


class Quiet(run.Printer):
    def step(self, step, state):
        pass

    def log(self, text):
        pass


def test_an_unknown_outcome_that_committed_is_done_and_the_rest_runs(fake, no_provider):
    fake.members(member("hub-1", "1"), member("hub-8", "4"), timeouts=1)
    remove(fake)
    st = fake.state()
    assert st["calls"][1] == ["remove", "--id", "4", "--generation", "1"], st["calls"]
    assert not any(m["id"] == "hub-8" for m in st["members"]), "retired is not gone: the second try ends it"
    out = fake.log()
    assert "systemctl disable --now oy.socket" in out, out
    assert "systemctl disable --now oy.service" in out, out  # the hub off: the old remove stopped before it
    assert out.index("systemctl disable --now oy.socket") < out.index("systemctl disable --now oy.service")
    assert "ufw delete allow proto tcp from 192.0.2.4 to any port 7400" in out, out
    assert "ufw delete allow proto tcp from 192.0.2.4 to any port 8081" in out, out
    assert no_provider == ["hub-8"]


def test_a_rerun_after_the_member_is_gone_finishes_the_job(fake, no_provider):
    fake.members(member("hub-1", "1"))  # removed by hand (`oy remove --id`), as in the soak
    remove(fake)
    assert [c for c in fake.state()["calls"] if c[0] == "remove"] == []
    out = fake.log()
    assert "systemctl disable --now oy.socket" in out and "systemctl disable --now oy.service" in out
    assert no_provider == ["hub-8"]
    remove(fake)  # and again: nothing left, still fine
    assert no_provider == ["hub-8", "hub-8"]


def test_a_name_re_added_is_removed_by_its_live_admission(fake, no_provider):
    fake.members(member("hub-8", "4", retired=True), member("hub-8", "9", "2"))
    remove(fake)
    assert ["remove", "--id", "9", "--generation", "2"] in fake.state()["calls"]


def test_a_member_still_listed_keeps_its_server_and_says_what_is_left(fake, no_provider):
    fake.members(member("hub-1", "1"), member("hub-8", "4"), stuck=True)
    with pytest.raises(run.Failed) as e:
        remove(fake)
    msg = str(e.value)
    assert "oy remove hub-8 (on hub-1)" in msg and "deleted at vultr (once it is no member)" in msg, msg
    assert "Repeat `oy-deploy remove hub-8`" in msg
    assert no_provider == [], "a member's server is never deleted"
    assert "disable --now oy.service" not in fake.log(), "its hub keeps running while it is a member"
    assert "disable --now oy.socket" not in fake.log(), "its socket stays up while it is a member"
    assert len([c for c in fake.state()["calls"] if c[0] == "remove"]) == 3
    fake.members(member("hub-1", "1"), member("hub-8", "4"))  # the majority is back: the re-run finishes
    remove(fake)
    assert no_provider == ["hub-8"]


def test_a_server_gone_already_skips_its_steps(fake, monkeypatch):
    monkeypatch.setattr(provider.Vultr, "find", lambda self, node_id: None)
    monkeypatch.setattr(provider.Vultr, "delete", lambda self, node_id: False)
    fake.settings.node("hub-8").ssh = "auto"
    fake.members(member("hub-1", "1"), member("hub-8", "4"))
    lines = []
    remove(fake, lines)
    assert not any(m["id"] == "hub-8" for m in fake.state()["members"])
    out = fake.log()
    assert "disable --now oy.service" not in out and "disable --now oy.socket" not in out
    assert "no server at vultr" in lines[0]
    assert lines[-1].endswith("no such server")


def test_a_provider_that_refuses_the_delete_is_what_is_left(fake, monkeypatch, no_provider):
    def refuse(self, node_id):
        raise SystemExit("oy-deploy: vultr DELETE: 401 Unauthorized IP address")
    monkeypatch.setattr(provider.Vultr, "delete", refuse)
    fake.members(member("hub-1", "1"))
    with pytest.raises(run.Failed, match="left: server oy-hub-8 deleted at vultr|left: server .*hub-8 deleted at vultr"):
        remove(fake)


def test_the_plan_with_tailscale_keeps_the_mesh_rule_and_drops_only_the_forwarding():
    s = network()
    s.node("hub-8").mesh = "100.64.0.4:7400"
    plan = steps.remove_plan(s, s.node("hub-1"), s.node("hub-8"))
    fw = [st for st in plan if st.title.startswith("firewall")]
    assert [st.node.id for st in fw] == ["hub-1"] and "port 7400" not in fw[0].script
    assert "from 100.64.0.4 to any port 8081" in fw[0].script


CLOUDFLARE = {"account": "acc123", "zone": "example.org", "tunnel": "example",
              "routes": [{"hostname": "hub.example.org", "port": 8080}]}


def test_remove_cleans_up_at_cloudflare_then_deletes_the_server_and_its_tailnet_device(fake, no_provider, monkeypatch):
    import fake_api
    from oy_deploy import cloudflare
    monkeypatch.setenv(cloudflare.TOKEN_ENV, "FAKE-cloudflare-token")
    monkeypatch.setenv("OY_DEPLOY_TS_OAUTH_CLIENT_ID", "FAKE-client-id")
    monkeypatch.setenv("OY_DEPLOY_TS_OAUTH_CLIENT_SECRET", "ksecret")
    s = fake.settings
    s.tailscale, s.cloudflare = True, cloudflare.parse_cloudflare(CLOUDFLARE)
    s.node("hub-8").mesh = "100.64.0.4:7400"
    api = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", "cloudflare-connections", "tailscale", **{
        f"PUT {cloudflare.API}/accounts/acc123/cfd_tunnel/tun-1111/configurations": {"success": True, "result": {}}})
    monkeypatch.setattr(addnode, "node_connector", lambda s, n, server, dry_run: ("conn-a", {"192.0.2.4"}))
    order = []
    monkeypatch.setattr(provider.Vultr, "delete", lambda self, node_id: order.append(len(api.calls)) or True)
    fake.members(member("hub-1", "1"), member("hub-8", "4"))
    remove(fake)
    writes = [(m, u.split("/")[-1]) for m, u, _ in api.writes()]
    # the config lists one route of the recorded three: the others go
    assert writes == [("PUT", "configurations"), ("DELETE", "connections?client_id=conn-a"), ("POST", "token"),
                      ("DELETE", "dev-4")]
    assert api.calls[order[0]][1].endswith("/oauth/token"), "the tailnet after the server"


def test_a_member_still_listed_keeps_its_tailnet_device(fake, no_provider, monkeypatch):
    import fake_api
    monkeypatch.setenv("OY_DEPLOY_TS_OAUTH_CLIENT_ID", "FAKE-client-id")
    monkeypatch.setenv("OY_DEPLOY_TS_OAUTH_CLIENT_SECRET", "ksecret")
    fake.settings.tailscale = True
    api = fake_api.install(monkeypatch, "tailscale")
    fake.members(member("hub-1", "1"), member("hub-8", "4"), stuck=True)
    with pytest.raises(run.Failed):
        remove(fake)
    assert api.calls == []


def test_a_cloudflare_failure_is_left_and_the_rest_is_done(fake, no_provider, monkeypatch):
    import fake_api
    from oy_deploy import api as api_, cloudflare
    monkeypatch.setenv(cloudflare.TOKEN_ENV, "FAKE-cloudflare-token")
    fake.settings.cloudflare = cloudflare.parse_cloudflare({**CLOUDFLARE, "access": {"emails": ["o@example.org"]},
                                                           "routes": [{"hostname": "a.example.org", "port": 8081,
                                                                       "access": True}]})
    fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-connections", **{
        f"GET {cloudflare.API}/accounts/acc123/access/apps?domain=a.example.org": api_.Failed("403")})
    monkeypatch.setattr(addnode, "node_connector", lambda s, n, server, dry_run: ("conn-a", {"192.0.2.4"}))
    fake.members(member("hub-1", "1"))
    with pytest.raises(run.Failed, match="left: Cloudflare's Access, routes and DNS\\. Repeat"):
        remove(fake)
    assert no_provider == ["hub-8"], "the server goes all the same: its connector is cleaned up"


def test_the_connector_read_on_the_node_and_its_addresses(tmp_path, monkeypatch):
    from oy_deploy import config
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "journalctl").write_text("#!/bin/sh\necho 'INF Starting tunnel tunnelID=t'\n"
                                        "echo 'INF Generated Connector ID: 00000000-0000-4000-8000-000000000001'\n"
                                        "echo 'INF Generated Connector ID: 00000000-0000-4000-8000-000000000002'\n")
    (bin_dir / "ip").write_text("#!/bin/sh\necho '2: eth0    inet 192.0.2.40/23 brd 192.0.2.255 scope global'\n"
                                "echo '2: eth0    inet6 2001:db8::40/64 scope global'\n")
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    s = network()
    n = config.Node("hub-8", "region-2", "local")
    assert addnode.node_connector(s, n, None, dry_run=False) == ("00000000-0000-4000-8000-000000000002",
                                                                {"192.0.2.40", "2001:db8::40"})
    (bin_dir / "journalctl").write_text("#!/bin/sh\nexit 0\n")
    assert addnode.node_connector(s, n, None, dry_run=False) == ("", {"192.0.2.40", "2001:db8::40"})
    server = provider.Server("i", "oy-hub-8", "192.0.2.41", "2001:db8::41", "active", "region-2", "p", [])
    assert addnode.node_connector(s, config.Node("hub-8", "region-2", "root@192.0.2.4"), server, dry_run=True) == (
        "", {"192.0.2.4", "192.0.2.41", "2001:db8::41"}), "a dry run reads nothing on the node"


def test_a_failed_connector_cleanup_keeps_the_server_for_the_re_run(fake, no_provider, monkeypatch):
    import fake_api
    from oy_deploy import api as api_, cloudflare
    monkeypatch.setenv(cloudflare.TOKEN_ENV, "FAKE-cloudflare-token")
    fake.settings.cloudflare = cloudflare.parse_cloudflare(CLOUDFLARE)
    fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        f"PUT {cloudflare.API}/accounts/acc123/cfd_tunnel/tun-1111/configurations": {"success": True, "result": {}},
        f"GET {cloudflare.API}/accounts/acc123/cfd_tunnel/tun-1111/connections": api_.Failed("503")})
    monkeypatch.setattr(addnode, "node_connector", lambda s, n, server, dry_run: ("conn-a", set()))
    fake.members(member("hub-1", "1"))
    with pytest.raises(run.Failed, match="connector cleaned up at Cloudflare; server .* \\(once its connector is cleaned up\\)"):
        remove(fake)
    assert no_provider == [], "the server stays until its connector is cleaned up"


def test_retired_but_still_a_voter_after_the_wait_does_not_stop_the_hub_and_fails(fake, no_provider):
    fake.members(member("hub-1", "1", voter=True), member("hub-8", "4", voter=True), timeouts=1)
    with pytest.raises(run.Failed) as e:
        remove(fake)
    msg = str(e.value)
    assert "hub-8 is still a voter" in msg, msg
    assert "hub was not stopped" in msg, msg
    assert "oy status --json" in msg and "seats.voters" in msg and "handover_pending" in msg, msg
    assert "oy remove --id 4 --generation 1" in msg, msg
    assert "deleted at vultr (once it is no voter any more)" in msg, msg
    out = fake.log()
    assert "disable --now oy.service" not in out, "the hub keeps running while it still holds a vote"
    assert "disable --now oy.socket" not in out, "the socket stays up while it still holds a vote"
    assert "ufw delete" not in out, "peers keep its mesh rule while it still votes"
    # Waited to the deadline (the clock 10 s on per reading: some 18 polls for 180 s), then gave up, not sooner.
    polls = out.count(f"sleep {steps.VOTER_WAIT_POLL}\n")
    assert 9 <= polls <= steps.VOTER_WAIT_POLLS, polls
    assert no_provider == [], "a voter's server is never deleted"


def test_retired_voter_waits_for_the_voter_change_then_stops_hub_and_socket(fake, no_provider):
    fake.members(member("hub-1", "1", voter=True), member("hub-8", "4", voter=True), timeouts=1, voter_drops_after=3)
    remove(fake)
    out = fake.log()
    assert "systemctl disable --now oy.socket" in out and "systemctl disable --now oy.service" in out
    assert out.index("systemctl disable --now oy.socket") < out.index("systemctl disable --now oy.service")
    assert no_provider == ["hub-8"]


def test_still_listed_in_seats_voters_after_the_wait_does_not_stop_the_hub(fake, no_provider):
    fake.members(member("hub-1", "1", voter=True), seats_voters=[{"id": "hub-1", "zone": "z"}, {"id": "hub-8", "zone": "z"}])
    with pytest.raises(run.Failed) as e:
        remove(fake)
    assert "hub-8 is still a voter" in str(e.value)
    out = fake.log()
    assert "disable --now oy.service" not in out and "disable --now oy.socket" not in out
    assert no_provider == []


def test_remove_stops_and_disables_the_hub_socket_unit_before_the_service(fake, no_provider):
    fake.settings.node("hub-8").service = "oy-dev"
    fake.members(member("hub-1", "1", voter=True), member("hub-8", "4", voter=True))
    remove(fake)
    out = fake.log()
    assert "systemctl disable --now oy-dev.socket\n" in out, out
    assert "systemctl disable --now oy-dev.service\n" in out, out
    assert out.index("systemctl disable --now oy-dev.socket\n") < out.index("systemctl disable --now oy-dev.service\n")
    assert no_provider == ["hub-8"]


def test_a_learner_whose_handover_broke_off_keeps_its_hub_and_server(fake, no_provider):
    """Retired and still listed: it holds rows no other hub took. It was taken for removed, its server deleted."""
    fake.members(member("hub-1", "1"), member("hub-8", "4", retired=True), stuck=True)
    with pytest.raises(run.Failed) as e:
        remove(fake)
    assert "still a member" in str(e.value), e.value
    assert "disable --now oy.service" not in fake.log() and no_provider == []
