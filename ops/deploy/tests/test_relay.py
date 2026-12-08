"""[relay] (Oy spec 4.1 Relay): each ingress node's own tunnel and host name at Cloudflare (against recorded answers,
fake_api), its connector beside the main one and following it, YO_RELAY_DOMAIN in oy.env, the cache rule, and remove
taking all of it away again. No test calls an API or a node."""

import pytest

import fake_api
from oy_deploy import addnode, api, cloudflare, config, run, steps
from oy_deploy.cloudflare import API

PIN = "a" * 64
CF = {"account": "acc123", "zone": "example.org", "tunnel": "example", "token_command": ["false"],
      "routes": [{"hostname": "hub.example.org", "port": 8080}]}
TOKEN = "FAKE-relay-token-" + "x" * 40
ACCT = f"{API}/accounts/acc123/cfd_tunnel"
ZONE = f"{API}/zones/zone123"
CACHE = f"{ZONE}/rulesets/phases/http_request_cache_settings/entrypoint"


def settings(**relay):
    return config.parse({
        "mesh_name": "test", "operator_keys": [PIN], "cloudflare": CF,
        "ingress": {"token_command": ["false"], "hostname": "hub.example.org"},
        "relay": {"domain": "example.org", **relay},
        "node": [{"id": "hub-2", "zone": "fra", "ssh": "root@192.0.2.2", "ingress": True},
                 {"id": "hub-4", "zone": "nrt", "ssh": "root@192.0.2.4", "ingress": True},
                 {"id": "hub-7", "zone": "ord", "ssh": "root@192.0.2.7"}]})


def ok(result=None):
    return {"success": True, "errors": [], "result": result}


def client(dry_run=False):
    lines = []
    s = settings()
    return cloudflare.Client(s.cloudflare, log=lines.append, dry_run=dry_run, token="FAKE-token"), lines


def test_config_names_each_nodes_host_and_tunnel_and_refuses_what_cannot_work():
    s = settings()
    n = s.node("hub-2")
    assert (s.relay.host(n), s.relay.tunnel_name(s, n)) == ("hub-2.example.org", "example-hub-2")
    assert settings(tunnel="relay-").relay.tunnel_name(s, n) == "relay-hub-2"
    for bad, why in [({"domain": "example.net"}, "in the zone"), ({"unit": "cloudflared-oy"}, "another unit"),
                     ({"memory_max": "lots"}, "memory_max"), ({"metrics": 20}, "metrics"),
                     ({"domain": "Example.org"}, "in the zone|lowercase"), ({"nope": 1}, "nope"),
                     ({"domain": "r.example.org"}, "the shared host")]:
        with pytest.raises(SystemExit, match=why):
            settings(**bad)
    with pytest.raises(SystemExit, match="needs \\[cloudflare\\]"):
        config.parse({"mesh_name": "t", "operator_keys": [PIN], "relay": {"domain": "example.org"}})


def test_a_new_relay_is_made_routed_named_and_its_token_read(monkeypatch):
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **{
        f"GET {ACCT}?name=example-hub-2&is_deleted=false": ok([]),
        f"POST {ACCT}": ok({"id": "tun-r2"}),
        f"GET {ACCT}/tun-r2/configurations": ok({"config": {}}),
        f"PUT {ACCT}/tun-r2/configurations": ok(),
        f"GET {ZONE}/dns_records?name=hub-2.example.org": ok([]),
        f"POST {ZONE}/dns_records": ok(),
        f"GET {ACCT}/tun-r2/token": ok(TOKEN),
    })
    c, _ = client()
    assert c.relay("example-hub-2", "hub-2.example.org", "http://127.0.0.1:8080") == TOKEN
    writes = [(m, u.removeprefix(API), b) for m, u, b in fake.writes()]
    assert writes == [
        ("POST", "/accounts/acc123/cfd_tunnel", {"name": "example-hub-2", "config_src": "cloudflare"}),
        ("PUT", "/accounts/acc123/cfd_tunnel/tun-r2/configurations", {"config": {"ingress": [
            {"hostname": "hub-2.example.org", "service": "http://127.0.0.1:8080",
             "originRequest": {"keepAliveTimeout": 86400}},
            {"service": "http_status:404"}]}}),
        ("POST", "/zones/zone123/dns_records", {"type": "CNAME", "name": "hub-2.example.org",
                                                 "content": "tun-r2.cfargotunnel.com", "proxied": True, "ttl": 1,
                                                 "comment": "oy-deploy: tunnel example-hub-2"}),
    ]


def test_a_relay_as_configured_writes_nothing_and_anothers_name_is_never_taken(monkeypatch):
    rule = {"hostname": "hub-2.example.org", "service": "http://127.0.0.1:8080",
            "originRequest": {"keepAliveTimeout": 86400}}
    answers = {
        f"GET {ACCT}?name=example-hub-2&is_deleted=false": ok([{"id": "tun-r2", "name": "example-hub-2"}]),
        f"GET {ACCT}/tun-r2/configurations": ok({"config": {"ingress": [rule, {"service": "http_status:404"}]}}),
        f"GET {ZONE}/dns_records?name=hub-2.example.org": ok([{"id": "d1", "type": "CNAME", "name": "hub-2.example.org",
                                                               "content": "tun-r2.cfargotunnel.com", "proxied": True}]),
        f"GET {ACCT}/tun-r2/token": ok(TOKEN),
    }
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **answers)
    c, _ = client()
    assert c.relay("example-hub-2", "hub-2.example.org", "http://127.0.0.1:8080") == TOKEN
    assert fake.writes() == []
    # The name points elsewhere (another tunnel, a server): refused, nothing written.
    answers[f"GET {ZONE}/dns_records?name=hub-2.example.org"] = ok([{"id": "d1", "type": "CNAME",
                                                                     "name": "hub-2.example.org",
                                                                     "content": "other.cfargotunnel.com"}])
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **answers)
    with pytest.raises(api.Failed, match="not to tunnel example-hub-2"):
        client()[0].relay("example-hub-2", "hub-2.example.org", "http://127.0.0.1:8080")
    assert fake.writes() == []


def test_the_dry_run_makes_nothing(monkeypatch):
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **{
        f"GET {ACCT}?name=example-hub-2&is_deleted=false": ok([])})
    c, lines = client(dry_run=True)
    assert c.relay("example-hub-2", "hub-2.example.org", "http://127.0.0.1:8080") == ""
    assert fake.writes() == []
    assert any(line.startswith(f"POST {ACCT}") for line in lines)


def test_a_relay_goes_with_its_name_connections_and_tunnel_and_again_is_nothing(monkeypatch):
    answers = {
        f"GET {ACCT}?name=example-hub-2&is_deleted=false": ok([{"id": "tun-r2", "name": "example-hub-2"}]),
        f"GET {ZONE}/dns_records?name=hub-2.example.org": ok([{"id": "d1", "type": "CNAME", "name": "hub-2.example.org",
                                                               "content": "tun-r2.cfargotunnel.com"}]),
        f"DELETE {ZONE}/dns_records/d1": ok(), f"DELETE {ACCT}/tun-r2/connections": ok(), f"DELETE {ACCT}/tun-r2": ok(),
    }
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **answers)
    c, _ = client()
    c.relay_gone("example-hub-2", "hub-2.example.org")
    assert [(m, u.removeprefix(API)) for m, u, _ in fake.writes()] == [
        ("DELETE", "/zones/zone123/dns_records/d1"), ("DELETE", "/accounts/acc123/cfd_tunnel/tun-r2/connections"),
        ("DELETE", "/accounts/acc123/cfd_tunnel/tun-r2")]
    # Gone already: nothing more; a record of someone else's is left alone.
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **{
        f"GET {ACCT}?name=example-hub-2&is_deleted=false": ok([]),
        f"GET {ZONE}/dns_records?name=hub-2.example.org": ok([{"id": "d9", "type": "A", "name": "hub-2.example.org", "content": "192.0.2.9"}])})
    c, lines = client()
    assert c.relay_gone("example-hub-2", "hub-2.example.org") == 0
    assert fake.writes() == [] and any("left, by hand" in line for line in lines)


def test_the_cache_rule_is_made_set_and_left_alone_with_others(monkeypatch):
    hosts = ["hub-4.example.org", "hub-2.example.org"]
    want = {"ref": "oy_relay_no_cache_example",
            "description": "oy-deploy (example): the relay hosts never cached (Oy spec 4.1 Relay)",
            "expression": '(http.host in {"hub-2.example.org" "hub-4.example.org"})', "action": "set_cache_settings",
            "action_parameters": {"cache": False}, "enabled": True}
    # No ruleset yet in the phase (404): made with the one rule.
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **{
        f"GET {CACHE}": api.Failed(f"GET {CACHE}: 404 could not find entrypoint ruleset"), f"PUT {CACHE}": ok()})
    assert client()[0].relay_cache(hosts) == 1
    assert fake.writes() == [("PUT", CACHE, {"rules": [want]})]
    # The shared host's own rule there (by hand): ours added beside it, theirs untouched.
    theirs = {"id": "r-hand", "expression": '(http.host in {"hub.example.org"})', "action": "set_cache_settings"}
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **{
        f"GET {CACHE}": ok({"id": "rs1", "rules": [theirs]}), f"POST {ZONE}/rulesets/rs1/rules": ok()})
    assert client()[0].relay_cache(hosts) == 1
    assert fake.writes() == [("POST", f"{ZONE}/rulesets/rs1/rules", want)]
    # Ours there with another node: set; as configured: nothing; no hosts left: taken out.
    old = {**want, "id": "r-ours", "expression": '(http.host in {"hub-2.example.org"})'}
    # Another network's in the same zone (its own tunnel, its own reference): never touched.
    other = {**want, "id": "r-other", "ref": "oy_relay_no_cache_example_dev"}
    fake = fake_api.install(monkeypatch, "cloudflare-ids", **{
        f"GET {CACHE}": ok({"id": "rs1", "rules": [theirs, other, old]}), f"PATCH {ZONE}/rulesets/rs1/rules/r-ours": ok(),
        f"DELETE {ZONE}/rulesets/rs1/rules/r-ours": ok()})
    assert client()[0].relay_cache(hosts) == 1
    assert fake.writes() == [("PATCH", f"{ZONE}/rulesets/rs1/rules/r-ours", want)]
    fake.calls.clear()
    fake.answers[f"GET {CACHE}"] = ok({"id": "rs1", "rules": [theirs, {**want, "id": "r-ours"}]})
    assert client()[0].relay_cache(hosts) == 0 and fake.writes() == []
    assert client()[0].relay_cache([]) == 1
    assert fake.writes() == [("DELETE", f"{ZONE}/rulesets/rs1/rules/r-ours", None)]


def test_the_connector_follows_the_main_one_and_is_light():
    s = settings()
    unit = steps.relay_unit(s, s.node("hub-2"))
    for line in ["BindsTo=cloudflared-oy.service", "PartOf=cloudflared-oy.service", "After=network-online.target cloudflared-oy.service",
                 "WantedBy=cloudflared-oy.service", "MemoryMax=64M", "--metrics 127.0.0.1:20242",
                 "LoadCredential=token:/etc/cloudflared/cloudflared-oy-relay.token", "ExecStartPre=+"]:
        assert line in unit, line
    plan = steps.relay_plan(s, s.node("hub-2"))
    assert [st.stdin and st.stdin[0] for st in plan] == ["secret", "text", None]
    assert plan[0].stdin == ("secret", "relay-token")
    assert "systemctl enable -q cloudflared-oy-relay" in plan[1].script
    assert "systemctl restart cloudflared-oy-relay" in plan[1].script, "a changed unit takes effect"
    assert plan[2].script.startswith("umask 077"), "oy.env's copy never readable by others"
    assert "YO_RELAY_DOMAIN=example.org" in plan[2].script and "/etc/yo/oy.env" in plan[2].script
    assert TOKEN not in "".join(st.script for st in plan), "the token only on stdin"


def test_remove_takes_the_relay_connector_off_before_the_member_goes():
    s = settings()
    n = s.node("hub-2")
    plan = steps.remove_plan(s, s.node("hub-4"), n)
    titles = [st.title for st in plan]
    assert titles[:2] == ["out of rotation", "hub-2's relay connector off"]
    off = plan[1].script
    assert "systemctl disable --now cloudflared-oy-relay" in off and "YO_RELAY_DOMAIN" in off
    # Without [relay] nothing of it.
    plain = config.parse({"mesh_name": "test", "operator_keys": [PIN], "ingress": {"token_command": ["false"]},
                          "node": [{"id": "hub-2", "zone": "fra", "ssh": "root@192.0.2.2", "ingress": True},
                                   {"id": "hub-4", "zone": "nrt", "ssh": "root@192.0.2.4"}]})
    assert "hub-2's relay connector off" not in [st.title for st in steps.remove_plan(plain, plain.node("hub-4"),
                                                                                       plain.node("hub-2"))]


def test_off_takes_the_node_side_first_then_cloudflares_and_keeps_the_others_cached(monkeypatch):
    s = settings()
    done = []

    class Client:
        def __init__(self, *a, **k):
            pass

        def relay_gone(self, tunnel, host):
            done.append(("gone", tunnel, host))

        def relay_cache(self, hosts):
            done.append(("cache", tuple(hosts)))

    monkeypatch.setattr(cloudflare, "Client", Client)
    monkeypatch.setattr(run.Runner, "run", lambda self, plan: done.append(("node", plan[0].node.id, plan[0].title)))
    addnode.relay_off(s, ["hub-2"], dry_run=False, timeout=5, log=lambda *_: None)
    assert done == [("node", "hub-2", "hub-2's relay connector off"), ("gone", "example-hub-2", "hub-2.example.org"),
                    ("cache", ("hub-4.example.org",))]
    with pytest.raises(SystemExit, match="name the nodes"):
        addnode.relay_off(s, [], dry_run=False, timeout=5)


def test_relay_for_every_ingress_node_then_the_cache_rule(monkeypatch):
    """`oy-deploy relay`: Cloudflare's side then the node's, node by node (the token only to its node, on stdin), the
    cache rule last over every ingress node's host."""
    s = settings()
    made, ran = [], []

    class Client:
        def __init__(self, *a, **k):
            pass

        def relay(self, tunnel, host, service):
            made.append((tunnel, host, service))
            return f"token-of-{tunnel}-" + "x" * 40

        def relay_cache(self, hosts):
            made.append(("cache", tuple(hosts)))

    def run_plan(self, plan):
        ran.append((plan[0].node.id, self.secrets["relay-token"], [st.title for st in plan]))

    monkeypatch.setattr(cloudflare, "Client", Client)
    monkeypatch.setattr(run.Runner, "run", run_plan)
    addnode.relay(s, [], dry_run=False, timeout=5, log=lambda *_: None)
    assert made == [("example-hub-2", "hub-2.example.org", "http://127.0.0.1:8080"),
                    ("example-hub-4", "hub-4.example.org", "http://127.0.0.1:8080"),
                    ("cache", ("hub-2.example.org", "hub-4.example.org"))]
    assert [(node, token.split("-x")[0]) for node, token, _ in ran] == [
        ("hub-2", "token-of-example-hub-2"), ("hub-4", "token-of-example-hub-4")]
    with pytest.raises(SystemExit, match="has no ingress"):
        addnode.relay(s, ["hub-7"], dry_run=False, timeout=5)
