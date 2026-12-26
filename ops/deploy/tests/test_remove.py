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
if "hub-8" in os.environ.get("YO_CONFIG", "") and a[:2] == ["status", "--json"]:
    if s["runs"] and s["runs"][0] == "answers":
        s["runs"].pop(0)
        save(); print(json.dumps(s["says"])); sys.exit(0)
    if s["runs"]:
        s["runs"].pop(0)
    save(); print("oy: no such file or directory (admin.sock)", file=sys.stderr); sys.exit(2)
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
    save(); print(json.dumps({"id": "hub-1", "members": s["members"], "seats": {"voters": voters}, "role": "leader"})); sys.exit(0)
if a[0] == "remove":
    accept = "--accept-loss" in a
    if accept and s.get("before"):  # an oy of a release before: no such word
        save(); print("usage: oy remove NODE", file=sys.stderr); sys.exit(2)
    if len(a) == 1:
        save(); print("usage: oy remove NODE" + ("" if s.get("before") else " --accept-loss"), file=sys.stderr); sys.exit(2)
    a = [x for x in a if x != "--accept-loss"]
    if a[1] == "--id":
        m = [m for m in s["members"] if m["member_id"] == a[2] and m["generation"] == a[4]]
    else:
        m = [m for m in s["members"] if m["id"] == a[1]]
        if not m:
            save(); print("oy: no member named %s (removed already, or never one)" % a[1], file=sys.stderr); sys.exit(1)
    if not s.get("before") and not accept and any(not x["reachable"] for x in m):
        save(); print("oy: hub-8 does not answer, nothing done", file=sys.stderr); sys.exit(2)
    if s.get("elsewhere", 0) > 0:
        s["elsewhere"] -= 1
        save(); print("oy: hub-4 leads the mesh, nothing done", file=sys.stderr); sys.exit(2)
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


THROUGH = ["oy: Murmur node stopped: " + steps.REMOVED_SAID, "oy: " + steps.REMOVED_SAID]
HANDS_OVER = {"id": "hub-8", "members": [], "seats": {"voters": []}, "role": "learner", "leaving": True, "handover_pending": 7}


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
    # hub-8's journal: its lines `said`, the last `ends` of them only once its status was asked for `runs` times.
    (bin_dir / "journalctl").write_text(f"""#!{sys.executable}
import json, sys
s = json.load(open({str(tmp_path / "state.json")!r}))
if s.get("journal") == "rotated":
    print("-- No entries --"); sys.exit(0)
if s.get("journal") == "unreadable":
    print("No journal files were opened due to insufficient permissions.", file=sys.stderr); sys.exit(1)
print("\\n".join(s["said"] + (s["at_end"] if not s["runs"] else [])))
""")
    (bin_dir / "journalctl").chmod(0o755)
    with open(bin_dir / "systemctl", "a") as f:  # `is-active`: as the state says
        f.write(f"[ \"$1\" != is-active ] || ! grep -q '\"inactive\": true' {tmp_path / 'state.json'}\n")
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
    s.node("hub-8").etc, s.node("hub-8").data = str(tmp_path / "hub-8"), str(tmp_path / "hub-8-data")

    class Fake:
        settings = s

        def members(self, *ms, runs=(), says=None, said=(), at_end=THROUGH, **extra):
            """`runs`: what hub-8's hub does each time its status is asked for ("answers" with `says`, else it does not);
            after them its journal has `at_end` too. Default: it has ended as a removed hub does."""
            state.write_text(json.dumps({"members": list(ms), "calls": [], "runs": list(runs), "says": says or {},
                                         "said": ["oy: listening on the socket from systemd", *said], "at_end": list(at_end),
                                         **extra}))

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
    assert [c for c in st["calls"] if c[0] == "remove"][0] == ["remove", "--id", "4", "--generation", "1"], st["calls"]
    assert st["calls"][0] == ["leader-handoff"], "it hands the lead over first, if it has it"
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


def away_hub():
    return {**member("hub-8", "4"), "reachable": False}


def command(fake, monkeypatch, terminal, typed="", yes=True):
    """`oy-deploy remove hub-8`: what it printed is the test's (capsys); `typed` answers what is asked."""
    import argparse
    from oy_deploy import cli
    asked = []
    monkeypatch.setattr(sys, "stdin", type("In", (), {"isatty": staticmethod(lambda: terminal)})())
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or typed)
    a = argparse.Namespace(name="hub-8", source=None, dry_run=False, timeout=30, keep_server=False, yes=yes)
    return asked, lambda: cli.cmd_remove(fake.settings, a)


@pytest.mark.parametrize("before", [False, True])
def test_a_hub_that_does_not_answer_is_asked_for_and_yes_does_not_answer(fake, no_provider, monkeypatch, before):
    fake.members(member("hub-1", "1"), away_hub(), before=before)
    asked, go = command(fake, monkeypatch, terminal=False)
    with pytest.raises(SystemExit) as e:
        go()
    assert "hub-8 does not answer" in str(e.value) and "ordinary ones too" in str(e.value), e.value
    assert "nothing done" in str(e.value) and "no terminal" in str(e.value), e.value
    asked, go = command(fake, monkeypatch, terminal=True, typed="y")
    with pytest.raises(SystemExit, match="nothing done"):
        go()
    assert len(asked) == 1 and "never comes back" in asked[0], asked
    assert [c for c in fake.state()["calls"] if c[0] == "remove"] == []
    assert fake.log() == "" and no_provider == [], "nothing begun: its connector runs, its server stays"
    asked, go = command(fake, monkeypatch, terminal=True, typed="hub-8")
    go()
    assert not any(m["id"] == "hub-8" for m in fake.state()["members"])
    said = [c for c in fake.state()["calls"] if c[0] == "remove" and len(c) > 1]
    assert said[0] == ["remove", "--id", "4", "--generation", "1", "--accept-loss"], said
    assert len(said) == (2 if before else 1), said
    assert no_provider == ["hub-8"]


@pytest.mark.parametrize("before", [False, True])
def test_a_hub_that_goes_out_of_reach_later_is_not_removed_without_the_word(fake, no_provider, before):
    fake.members(member("hub-1", "1"), away_hub(), before=before)
    with pytest.raises(run.Failed) as e:
        remove(fake)
    assert "does not answer" in str(e.value) and "asks for your word" in str(e.value), e.value
    assert [c for c in fake.state()["calls"] if c[0] == "remove"] == []
    assert "disable --now oy.service" not in fake.log() and no_provider == []


def test_a_hub_that_answers_is_not_asked_for(fake, no_provider, monkeypatch, capsys):
    fake.members(member("hub-1", "1"), member("hub-8", "4"))
    asked, go = command(fake, monkeypatch, terminal=False)
    go()
    assert asked == [] and "does not answer" not in capsys.readouterr().out
    assert ["remove", "--id", "4", "--generation", "1"] in fake.state()["calls"]


def test_the_voter_that_leads_removes(fake, monkeypatch):
    roles = {"hub-1": "follower", "hub-4": "leader"}
    s = fake.settings
    voters = [n for n in s.nodes if n.role == "voter" and not n.planned and n.id != "hub-8"]
    roles = {n.id: "leader" if n is voters[-1] else "follower" for n in voters}

    class Asked:
        values = {}

        def run(self, plan):
            self.values["leads"] = roles[plan[0].node.id]
    assert addnode.leader_of(s, s.node("hub-8"), None, Asked()) is voters[-1]
    assert addnode.leader_of(s, s.node("hub-8"), voters[0].id, Asked()) is voters[0], "--from is the operator's"
    roles = dict.fromkeys(roles, "follower")
    assert addnode.leader_of(s, s.node("hub-8"), None, Asked()) is voters[0]


def test_a_leader_that_changed_is_looked_for_again(fake, no_provider, monkeypatch):
    monkeypatch.setattr(addnode, "LEAD_POLL", 0)
    fake.members(member("hub-1", "1"), member("hub-8", "4"), elsewhere=3)
    remove(fake)
    calls = [c[0] for c in fake.state()["calls"]]
    assert calls.count("remove") == 4 and calls.count("leader-handoff") == 4, calls
    assert no_provider == ["hub-8"]
    fake.members(member("hub-1", "1"), member("hub-8", "4"), elsewhere=99)
    with pytest.raises(run.Failed, match="leads the mesh"):
        remove(fake)
    assert [c[0] for c in fake.state()["calls"]].count("remove") == 5
    assert no_provider == ["hub-8"], "nothing more done"


def stopped(fake):
    return "disable --now oy.service" in fake.log() or "disable --now oy.socket" in fake.log()


@pytest.mark.parametrize("after", [[], ["oy: Murmur: " + steps.REMOVED_SAID, "oy: not restarting: this node needs the operator"]])
def test_a_removed_hub_that_still_hands_over_is_waited_for(fake, no_provider, after):
    """Then it ends by itself; its socket may have it started again, which is refused."""
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["answers"] * 4, says=HANDS_OVER, at_end=THROUGH + after)
    remove(fake)
    out = fake.log()
    assert out.count(f"sleep {steps.VOTER_WAIT_POLL}\n") == 4, out
    assert out.index(f"sleep {steps.VOTER_WAIT_POLL}") < out.index("systemctl disable --now oy.socket"), out
    assert no_provider == ["hub-8"]


LEFT = {**HANDS_OVER, "handover_pending": None}
NO_WORD = {k: v for k, v in LEFT.items() if k != "leaving"}
ROWS = ["oy: Murmur node stopped: " + steps.REMOVED_SAID + "; 7 rows in this data dir were not handed over: too late"]


@pytest.mark.parametrize("runs, says, at_end, why", [
    (["answers"] * 99, HANDS_OVER, [], "7 rows left"),
    (["answers"] * 99, LEFT, [], "does not say that it is through"),  # before it begins, or the others take nothing more
    (["answers"] * 99, NO_WORD, [], "does not say that it is through"),
    ([], None, [], "its hub does not answer"),  # crashed, its socket out of reach, refused at its start
    ([], None, ["thread 'main' panicked at src/x.rs:1:1:"], "its hub does not answer"),
    ([], None, ROWS, "its hub ended, and says: 7 rows in this data dir were not handed over: too late"),
    ([], None, ["oy: " + steps.REMOVED_SAID, "oy: not restarting: this node needs the operator"], "its hub does not answer"),
    ([], None, [*THROUGH, "oy: listening on the socket from systemd"], "its hub does not answer"),  # one before it
], ids=["hands over", "says nothing", "an old status", "crashed", "panicked", "rows left", "refused at start", "a later start"])
def test_a_removed_hub_without_a_sure_sign_keeps_hub_and_server(fake, no_provider, runs, says, at_end, why):
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=runs, says=says, at_end=at_end)
    with pytest.raises(run.Failed) as e:
        remove(fake)
    msg = str(e.value)
    assert why in msg and "was not stopped" in msg and "journalctl -u oy" in msg and "handover_pending" in msg, msg
    assert "asks at a terminal for your word" in msg and "deleted at vultr (once it has handed over)" in msg, msg
    assert not stopped(fake) and "ufw delete" not in fake.log() and no_provider == []


@pytest.mark.parametrize("journal", ["rotated", "unreadable"])
def test_a_journal_that_says_nothing_is_no_sign(fake, no_provider, monkeypatch, journal):
    fake.members(member("hub-1", "1"), member("hub-8", "4"), journal=journal)  # it did end as a removed hub does
    with pytest.raises(run.Failed, match="nothing says that it handed over what only it holds"):
        remove(fake)
    assert not stopped(fake) and no_provider == []
    asked, go = command(fake, monkeypatch, terminal=False)
    with pytest.raises(SystemExit, match="nothing done"):
        go()
    assert not stopped(fake) and no_provider == []


def test_rows_a_hub_ended_with_are_given_up_only_at_the_operators_word(fake, no_provider, monkeypatch):
    fake.members(member("hub-1", "1"), at_end=ROWS)
    asked, go = command(fake, monkeypatch, terminal=False)
    with pytest.raises(SystemExit, match="7 rows in this data dir were not handed over.*lost for good.*nothing done"):
        go()
    assert not stopped(fake) and no_provider == []
    asked, go = command(fake, monkeypatch, terminal=True, typed="hub-8")
    go()
    assert len(asked) == 1 and stopped(fake) and no_provider == ["hub-8"]


def test_a_removed_hub_that_is_starting_again_is_waited_for(fake, no_provider):
    """It does not answer for a moment, then hands over the rest, then ends."""
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["no", "no", "answers", "answers"], says=HANDS_OVER)
    remove(fake)
    assert fake.log().count(f"sleep {steps.VOTER_WAIT_POLL}\n") == 4
    assert stopped(fake) and no_provider == ["hub-8"]


@pytest.mark.parametrize("active", [True, False])
def test_a_removed_hub_that_started_only_to_hand_over_is_waited_for(fake, no_provider, monkeypatch, active):
    """It answers nobody then, but says so in its journal. One that ended before it was through says no more."""
    hands_over = ["oy: removed from the mesh, handing over before it ends: 7 rows that no other node may have"]
    fake.members(member("hub-1", "1"), said=hands_over, runs=["no"] * 3, inactive=not active)
    asked, go = command(fake, monkeypatch, terminal=active is False, typed="hub-8")
    go()
    assert len(asked) == (0 if active else 1)
    assert fake.log().count(f"sleep {steps.VOTER_WAIT_POLL}\n") == (3 if active else 0)
    assert stopped(fake) and no_provider == ["hub-8"]


def test_a_hub_that_left_by_itself_is_through(fake, no_provider):
    fake.members(member("hub-1", "1"), at_end=[])
    marker = __import__("pathlib").Path(fake.settings.node("hub-8").data) / "murmur" / "left"
    marker.parent.mkdir(parents=True)
    marker.touch()
    remove(fake)
    assert stopped(fake) and no_provider == ["hub-8"]


def test_a_removed_hub_that_never_comes_back_is_asked_for(fake, no_provider, monkeypatch, capsys):
    """Removed already, and crashed before it was through: a repeat asks for the word, by its own question."""
    fake.members(member("hub-1", "1"), at_end=[])
    asked, go = command(fake, monkeypatch, terminal=False)
    with pytest.raises(SystemExit, match="is out of the mesh, and nothing says.*its hub does not answer.*nothing done"):
        go()
    assert not stopped(fake) and no_provider == []
    asked, go = command(fake, monkeypatch, terminal=True, typed="hub-8")
    go()
    assert len(asked) == 1 and stopped(fake) and no_provider == ["hub-8"]
    fake.members(member("hub-1", "1"))  # through: nothing to ask
    asked, go = command(fake, monkeypatch, terminal=False)
    go()
    assert asked == []


def test_the_word_does_not_count_for_a_hub_that_is_back(fake, no_provider):
    """It did not answer when the operator was asked, and does now: the ordinary way, and waited for."""
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["answers"] * 3, says=HANDS_OVER, elsewhere=1)
    go = lambda: addnode.removal(fake.settings, "hub-8", None, dry_run=False, timeout=30, log=lambda _: None, observer=Quiet(),  # noqa: E731
                                 accept_loss=True)
    go()
    said = [c for c in fake.state()["calls"] if c[0] == "remove"]
    assert said == [["remove", "--id", "4", "--generation", "1"]] * 2, said
    assert fake.log().count(f"sleep {steps.VOTER_WAIT_POLL}\n") == 3
    assert no_provider == ["hub-8"]
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["answers"] * 99, says=HANDS_OVER)
    with pytest.raises(run.Failed, match="7 rows left"):
        go()
    assert no_provider == ["hub-8"], "not a second time"


BROKE_OFF = ["hub-8: exit 255: Connection to hub-8 closed by remote host.", "hub-8: timed out"]


def breaks_off(monkeypatch, why, titles):
    """Each step of these titles ends with `why`, without a word of the hub's."""
    first = run.Runner.run

    def broken(self, plan):
        if any(st.title in titles for st in plan):
            raise run.Failed(why)
        return first(self, plan)
    monkeypatch.setattr(run.Runner, "run", broken)
    return lambda: monkeypatch.setattr(run.Runner, "run", first)


@pytest.mark.parametrize("word", [False, True])
@pytest.mark.parametrize("why", BROKE_OFF)
def test_a_wait_for_the_handover_that_breaks_off_keeps_the_server(fake, no_provider, monkeypatch, why, word):
    """The connection went, not the hub: it still hands over. Also with the word, which is for a server that does not
    answer. The same again goes on from there, and once it is through the rest is done, once."""
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["answers"] * 99, says=HANDS_OVER)
    go = lambda: addnode.removal(fake.settings, "hub-8", None, dry_run=False, timeout=30, log=lambda _: None, observer=Quiet(),  # noqa: E731
                                 accept_loss=word)
    whole = breaks_off(monkeypatch, why, ["hub-8 has handed over"])
    for _ in range(2):
        with pytest.raises(run.Failed, match="has handed over.*once it has handed over.*Repeat `oy-deploy remove hub-8`") as e:
            go()
        assert why in str(e.value) and not stopped(fake) and no_provider == []
    whole()
    fake.members(member("hub-1", "1"))
    go()
    assert stopped(fake) and no_provider == ["hub-8"]


@pytest.mark.parametrize("why", BROKE_OFF)
def test_a_server_that_does_not_answer_at_all_goes_at_the_operators_word_only(fake, no_provider, monkeypatch, why):
    fake.members(member("hub-1", "1"), at_end=[])
    breaks_off(monkeypatch, why, ["hub-8 has handed over", "has hub-8 handed over"])
    go = lambda word: addnode.removal(fake.settings, "hub-8", None, dry_run=False, timeout=30, log=lambda _: None,  # noqa: E731
                                      observer=Quiet(), accept_loss=word)
    with pytest.raises(run.Failed, match="once it has handed over"):
        go(False)
    assert not stopped(fake) and no_provider == []
    with pytest.raises(run.Failed, match="has handed over"):  # said, though the server is gone
        go(True)
    assert no_provider == ["hub-8"]


@pytest.mark.parametrize("why", BROKE_OFF)
@pytest.mark.parametrize("at", ["oy remove hub-8 (on hub-1)", "hub-8 no longer a voter (on hub-1)"])
def test_a_remove_that_breaks_off_earlier_stops_and_deletes_nothing(fake, no_provider, monkeypatch, why, at):
    fake.members(member("hub-1", "1"), member("hub-8", "4"))
    whole = breaks_off(monkeypatch, why, [at])
    with pytest.raises(run.Failed) as e:
        remove(fake)
    assert at in str(e.value) and why in str(e.value) and not stopped(fake) and no_provider == []
    whole()
    remove(fake)
    assert stopped(fake) and no_provider == ["hub-8"]


def test_the_word_does_not_count_once_the_hub_answered(fake, no_provider):
    """It answers, hands over, and is silent for a moment: waited for all the same."""
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["answers", "answers", "no", "answers"], says=HANDS_OVER)
    addnode.removal(fake.settings, "hub-8", None, dry_run=False, timeout=30, log=lambda _: None, observer=Quiet(), accept_loss=True)
    assert not fake.state()["runs"] and stopped(fake) and no_provider == ["hub-8"]
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["answers", "answers"] + ["no"] * 99, says=HANDS_OVER, at_end=[])
    with pytest.raises(run.Failed, match="once it has handed over"):
        addnode.removal(fake.settings, "hub-8", None, dry_run=False, timeout=30, log=lambda _: None, observer=Quiet(), accept_loss=True)
    assert no_provider == ["hub-8"], "not a second time"


@pytest.mark.parametrize("why", BROKE_OFF)
def test_a_refusal_of_the_handover_keeps_the_server_even_if_it_then_falls_silent(fake, no_provider, monkeypatch, why):
    """Its hub refused to be stopped because rows remain to hand over: never treated as a silent server, even if the
    probe right after breaks off."""
    fake.members(member("hub-1", "1"), member("hub-8", "4"), runs=["answers"] * 99, says=HANDS_OVER)
    breaks_off(monkeypatch, why, ["has hub-8 handed over"])
    with pytest.raises(run.Failed, match="refused: .*7 rows left.*once it has handed over"):
        addnode.removal(fake.settings, "hub-8", None, dry_run=False, timeout=30, log=lambda _: None, observer=Quiet(), accept_loss=True)
    assert not stopped(fake) and no_provider == []
