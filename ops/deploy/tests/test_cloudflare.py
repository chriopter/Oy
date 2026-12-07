"""Cloudflare through its API (cloudflare.py): every call against recorded answers (fixtures/api.json), the dry run's
planned calls as a snapshot (fixtures/cloudflare-dry-run.txt)."""

from pathlib import Path

import pytest

import fake_api
from oy_deploy import api, cloudflare
from oy_deploy.cloudflare import API

WELL_KNOWN = "^/\\.well-known/(apple-app-site-association|assetlinks\\.json)$"
SNAPSHOT = Path(__file__).parent / "fixtures" / "cloudflare-dry-run.txt"
RAW = {
    "account": "acc123", "zone": "example.org", "tunnel": "example",
    "token_command": ["false"],
    "access": {"emails": ["owner@example.org"], "session": "24h"},
    "routes": [  # as the recorded tunnel has them (fixtures/api.json, real shapes), in another order
        {"hostname": "hub.example.org", "port": 8080, "keepalive": 86400},
        {"hostname": "example.org", "path": WELL_KNOWN, "port": 8080, "keepalive": 86400},
        {"hostname": "dev.example.org", "port": 8090, "keepalive": 86400},
        {"hostname": "api.example.org", "port": 8095, "keepalive": 86400},
        {"hostname": "a.example.org", "port": 8081, "access": True},
    ],
}


def client(dry_run=False):
    lines = []
    return cloudflare.Client(cloudflare.parse_cloudflare(RAW), log=lines.append, dry_run=dry_run, token="FAKE-token"), lines


def test_a_fresh_account_gets_access_first_then_routes_and_dns(monkeypatch):
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-empty")
    c, _ = client()
    assert c.sync() == 7
    puts = [(m, u.removeprefix(API), b) for m, u, b in fake.writes()]
    assert puts[0][:2] == ("POST", "/accounts/acc123/access/apps")
    app = puts[0][2]
    assert (app["domain"], app["session_duration"], app["type"]) == ("a.example.org", "24h", "self_hosted")
    assert app["policies"] == [{"name": "Only me", "decision": "allow", "precedence": 1, "session_duration": "24h",
                                "include": [{"email": {"email": "owner@example.org"}}]}]
    assert puts[1] == ("PUT", "/accounts/acc123/cfd_tunnel/tun-1111/configurations", {"config": {"ingress": [
        {"hostname": "hub.example.org", "service": "http://127.0.0.1:8080", "originRequest": {"keepAliveTimeout": 86400}},
        {"hostname": "example.org", "path": WELL_KNOWN, "service": "http://127.0.0.1:8080",
         "originRequest": {"keepAliveTimeout": 86400}},
        {"hostname": "dev.example.org", "service": "http://127.0.0.1:8090", "originRequest": {"keepAliveTimeout": 86400}},
        {"hostname": "api.example.org", "service": "http://127.0.0.1:8095", "originRequest": {"keepAliveTimeout": 86400}},
        {"hostname": "a.example.org", "service": "http://127.0.0.1:8081"},
        {"service": "http_status:404"}]}})
    assert [b["name"] for m, u, b in puts[2:]] == ["hub.example.org", "example.org", "dev.example.org", "api.example.org",
                                                   "a.example.org"]
    assert all(b["content"] == "tun-1111.cfargotunnel.com" and b["proxied"] for m, u, b in puts[2:])
    assert fake.tokens == {"FAKE-token"}


def test_no_route_before_its_access_app(monkeypatch):
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-empty", **{
        f"POST {API}/accounts/acc123/access/apps": {"success": False, "errors": [{"code": 10000}]}})
    with pytest.raises(api.Failed, match="10000"):
        client()[0].sync()
    assert [m for m, _, _ in fake.writes()] == ["POST"], "neither the routes nor DNS once Access failed"


def test_the_dry_run_reads_and_prints_the_writes_only(monkeypatch):
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-empty")
    c, lines = client(dry_run=True)
    assert c.sync() == 7
    assert fake.writes() == []
    assert "\n".join(lines) + "\n" == SNAPSHOT.read_text()


def test_as_configured_nothing_is_written(monkeypatch):
    """The recorded account (real shapes): its rules in another order than the config's (each hostname its own, so
    the same), the apex's MX and TXT beside its CNAME, a reusable policy: nothing to write."""
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done")
    c, lines = client()
    assert c.sync() == 0 and fake.writes() == []
    assert lines == ["a.example.org: Access app as configured", "tunnel example: 5 routes as configured",
                     "DNS: 5 hostnames to the tunnel"]


def test_rules_of_one_hostname_keep_their_order_and_a_wildcard_every_place():
    one, two = {"hostname": "x.example.org", "path": "^/a", "service": "s"}, {"hostname": "x.example.org", "service": "s"}
    other, last = {"hostname": "y.example.org", "service": "s"}, {"service": "http_status:404"}
    assert cloudflare.same_rules([one, two, other, last], [other, one, two, last])
    assert not cloudflare.same_rules([one, two, other, last], [two, one, other, last])
    wild = {"hostname": "*.example.org", "service": "s"}
    assert not cloudflare.same_rules([wild, other, last], [other, wild, last])
    assert not cloudflare.same_rules([other, last], [last, other])


def test_the_recorded_drift_access_is_put_back_keeping_the_apps_own_settings(monkeypatch):
    """Recorded: the app's sessions 730h, not the configured 24h. The PUT (a whole replacement) keeps the app's name,
    identity providers and cookie settings, and its reusable policy by reference (the account's: never changed)."""
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", "cloudflare-drift", **{
        f"PUT {API}/accounts/acc123/access/apps/app-1": {"success": True, "result": {}}})
    c, lines = client()
    assert c.access() == 1
    (m, u, body), = fake.writes()
    assert (m, u) == ("PUT", f"{API}/accounts/acc123/access/apps/app-1")
    assert body["session_duration"] == "24h" and body["name"] == "a" and body["allowed_idps"] == ["FAKE-idp-1"]
    assert body["auto_redirect_to_identity"] is True and body["destinations"] == [{"type": "public", "uri": "a.example.org"}]
    assert body["policies"] == [{"id": "pol-1", "precedence": 1}]
    assert not {"id", "uid", "aud", "created_at", "updated_at", "self_hosted_domains"} & set(body)


def test_a_changed_route_keeps_cloudflares_own_settings_and_the_catch_all(monkeypatch):
    raw = dict(RAW, routes=[dict(RAW["routes"][0], keepalive=600), *RAW["routes"][1:],
                            {"hostname": "new.example.org", "port": 8096}])
    config_url = f"GET {API}/accounts/acc123/cfd_tunnel/tun-1111/configurations"
    recorded = fake_api.RECORDED["cloudflare-done"][config_url]
    rules = [dict(r, originRequest={**r.get("originRequest", {}), "connectTimeout": 10})
             if r.get("hostname") == "hub.example.org" else r for r in recorded["result"]["config"]["ingress"]]
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        config_url: {**recorded, "result": {**recorded["result"], "config": {**recorded["result"]["config"],
                                                                            "ingress": rules}}},
        f"PUT {API}/accounts/acc123/cfd_tunnel/tun-1111/configurations": {"success": True, "result": {}},
        f"GET {API}/zones/zone123/dns_records?name=new.example.org": {"success": True, "result": []},
        f"POST {API}/zones/zone123/dns_records": {"success": True, "result": {}}})
    lines = []
    c = cloudflare.Client(cloudflare.parse_cloudflare(raw), log=lines.append, token="t")
    assert c.sync() == 2
    (_, _, body), dns = fake.writes()
    ingress = body["config"]["ingress"]
    assert ingress[0]["originRequest"] == {"keepAliveTimeout": 600, "connectTimeout": 10}
    assert ingress[5] == {"hostname": "new.example.org", "service": "http://127.0.0.1:8096"}
    assert ingress[-1] == {"service": "http_status:404"} and body["config"]["warp-routing"] == {"enabled": False}
    assert "tunnel example: routes ~hub.example.org +new.example.org" in lines
    assert dns[2]["name"] == "new.example.org"


def test_a_route_gone_from_the_config_goes(monkeypatch):
    raw = dict(RAW, routes=RAW["routes"][:1] + RAW["routes"][2:])
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        f"PUT {API}/accounts/acc123/cfd_tunnel/tun-1111/configurations": {"success": True, "result": {}}})
    lines = []
    cloudflare.Client(cloudflare.parse_cloudflare(raw), log=lines.append, token="t").routes()
    assert [r.get("hostname") for r in fake.writes()[0][2]["config"]["ingress"]] == [
        "hub.example.org", "dev.example.org", "api.example.org", "a.example.org", None]
    assert lines == ["tunnel example: routes -example.org" + WELL_KNOWN]


def test_dns_proxied_on_and_never_another_tunnels_or_record(monkeypatch):
    host = f"GET {API}/zones/zone123/dns_records?name=hub.example.org"
    cname = {"id": "rec-0", "type": "CNAME", "name": "hub.example.org", "content": "tun-1111.cfargotunnel.com",
             "proxied": False}
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        host: {"success": True, "result": [cname]},
        f"PATCH {API}/zones/zone123/dns_records/rec-0": {"success": True, "result": {}}})
    c, _ = client()
    assert c.dns() == 1
    assert fake.writes() == [("PATCH", f"{API}/zones/zone123/dns_records/rec-0", {"proxied": True})]
    for record, message in (({**cname, "content": "tun-2222.cfargotunnel.com"}, "a CNAME to tun-2222"),
                            ({"id": "rec-0", "type": "A", "name": "hub.example.org", "content": "192.0.2.1"},
                             "a A record is there")):
        fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done",
                                **{host: {"success": True, "result": [record]}})
        with pytest.raises(api.Failed, match=message):
            client()[0].dns()
        assert fake.writes() == []


def test_every_page_is_read(monkeypatch):
    first = f"GET {API}/zones/zone123/dns_records?name=hub.example.org"
    fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        first: {"success": True, "result": [], "result_info": {"page": 1, "total_pages": 2}},
        first + "&page=2": {"success": True, "result": [{"id": "r", "type": "CNAME", "name": "hub.example.org",
                                                         "content": "tun-1111.cfargotunnel.com", "proxied": True}],
                            "result_info": {"page": 2, "total_pages": 2}}})
    assert client()[0].dns() == 0


def test_access_with_other_people_or_session_is_put_back(monkeypatch):
    apps = f"GET {API}/accounts/acc123/access/apps?domain=a.example.org"
    recorded = fake_api.RECORDED["cloudflare-done"][apps]
    other = {**recorded, "result": [{**recorded["result"][0], "session_duration": "720h"}]}
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        apps: other, f"PUT {API}/accounts/acc123/access/apps/app-1": {"success": True, "result": {}}})
    c, _ = client()
    assert c.access() == 1
    assert fake.writes()[0][2]["session_duration"] == "24h"
    app = recorded["result"][0]
    for extra in ({"self_hosted_domains": ["a.example.org", "b.example.org"]},
                  {"destinations": [{"type": "public", "uri": "a.example.org"}, {"type": "public", "uri": "b.example.org/x"}]},
                  {"destinations": [{"type": "private", "hostname": "a.internal"}]}):
        fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done",
                                **{apps: {**recorded, "result": [{**app, "session_duration": "1h", **extra}]}})
        with pytest.raises(api.Failed, match="covers more than a.example.org"):
            client()[0].access()
        assert fake.writes() == []
    assert cloudflare.only({**app, "destinations": [{"type": "public", "uri": "a.example.org/*"}]}, "a.example.org")


def test_a_paths_own_app_beside_the_hostnames_is_refused(monkeypatch):
    apps = f"GET {API}/accounts/acc123/access/apps?domain=a.example.org"
    recorded = fake_api.RECORDED["cloudflare-done"][apps]
    child = {"id": "app-2", "name": "a public path", "domain": "a.example.org/public", "type": "self_hosted",
             "destinations": [{"type": "public", "uri": "a.example.org/public"}],
             "policies": [{"decision": "bypass", "include": [{"everyone": {}}]}]}
    other = {"id": "app-3", "name": "another host", "domain": "aa.example.org", "type": "self_hosted"}
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        apps: {**recorded, "result": [*recorded["result"], child, other]}})
    with pytest.raises(api.Failed, match="2 Access apps on it .*a public path"):
        client()[0].sync()
    assert fake.writes() == [] and not any("configurations" in u for _, u, _ in fake.calls), "no route then"
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        apps: {**recorded, "result": [*recorded["result"], other]}})
    assert client()[0].access() == 0, "an app of another hostname the filter matched too is not one of them"


def test_a_policy_with_its_own_longer_session_is_put_back(monkeypatch):
    apps = f"GET {API}/accounts/acc123/access/apps?domain=a.example.org"
    recorded = fake_api.RECORDED["cloudflare-done"][apps]
    app = recorded["result"][0]
    longer = {**app, "policies": [{**app["policies"][0], "session_duration": "720h"}]}
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
        apps: {**recorded, "result": [longer]},
        f"PUT {API}/accounts/acc123/access/apps/app-1": {"success": True, "result": {}}})
    assert client()[0].access() == 1
    assert fake.writes()[0][2]["policies"][0]["session_duration"] == "24h"


def test_access_with_a_public_path_is_put_back_to_the_whole_hostname(monkeypatch):
    apps = f"GET {API}/accounts/acc123/access/apps?domain=a.example.org"
    recorded = fake_api.RECORDED["cloudflare-done"][apps]
    app = recorded["result"][0]
    assert client()[0].as_configured({**app, "destinations": [{"type": "public", "uri": "a.example.org",
                                                                "mcp_server_id": None}]}, "a.example.org")
    for dests in ([{"type": "public", "uri": "a.example.org", "behavior": "public", "path_pattern": "/*"}],
                  [{"type": "public", "uri": "a.example.org/admin"}]):
        fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", **{
            apps: {**recorded, "result": [{**app, "destinations": dests}]},
            f"PUT {API}/accounts/acc123/access/apps/app-1": {"success": True, "result": {}}})
        assert client()[0].access() == 1
        assert fake.writes()[0][2]["destinations"] == [{"type": "public", "uri": "a.example.org"}]


def test_a_leaving_nodes_connector_is_cleaned_up_by_its_id_only(monkeypatch):
    path = f"{API}/accounts/acc123/cfd_tunnel/tun-1111/connections"
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-connections")
    c, lines = client()
    assert c.connector_gone("hub-8", "conn-a", {"192.0.2.5"}) == 1, "by its id, whatever the addresses"
    assert fake.writes() == [("DELETE", f"{path}?client_id=conn-a", None)]
    assert c.connector_gone("hub-8", "conn-z", set()) == 0 and lines[-1] == "hub-8: its connector conn-z is gone at Cloudflare"
    fake.calls.clear()
    assert c.connector_gone("hub-7", "", {"192.0.2.77"}) == 0
    assert lines[-1] == "hub-7: no connector from its addresses at Cloudflare"
    for shared in ({"192.0.2.5"}, {"2001:db8::4"}):  # without its id never by address: it may be another node's
        with pytest.raises(api.Failed, match="id unknown and conn-[ab] connected from its addresses"):
            c.connector_gone("hub-8", "", shared)
    assert fake.writes() == []


def test_an_api_error_and_a_missing_token_are_failures(monkeypatch):
    fake_api.install(monkeypatch, **{f"GET {API}/zones?name=example.org": {"success": False, "errors": [{"code": 9109}]}})
    with pytest.raises(api.Failed, match="9109"):
        client()[0].zone_id()
    monkeypatch.delenv(cloudflare.TOKEN_ENV, raising=False)
    with pytest.raises(api.Failed, match="false exit 1"):
        cloudflare.parse_cloudflare(RAW).token()
    monkeypatch.setenv(cloudflare.TOKEN_ENV, "FAKE-from-env")
    assert cloudflare.parse_cloudflare(RAW).token() == "FAKE-from-env"


def test_add_dry_run_plans_cloudflare_after_the_final_check(monkeypatch):
    from oy_deploy import addnode, provider
    from test_addnode import network
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-empty")
    monkeypatch.setattr(provider.Vultr, "find", lambda self, node_id: None)
    s = network(cloudflare=RAW)
    monkeypatch.setenv(cloudflare.TOKEN_ENV, "FAKE-cloudflare-token")
    lines = []
    a = addnode.Add(s, "hub-8", dry_run=True, log=lines.append)
    assert "cloudflare: tunnel example's routes, DNS and Access as configured" in a.summary()
    a.run()
    assert fake.writes() == []
    final = next(i for i, x in enumerate(lines) if x.startswith("# [check] final check"))
    planned = [x for x in lines[final:] if x.startswith(("PUT ", "POST "))]
    assert planned == SNAPSHOT.read_text().splitlines()


def test_rotate_off_cleans_up_its_connector_after_the_node_steps(monkeypatch):
    from oy_deploy import addnode, run
    from test_addnode import network
    fake = fake_api.install(monkeypatch, "cloudflare-ids", "cloudflare-done", "cloudflare-connections")
    monkeypatch.setenv(cloudflare.TOKEN_ENV, "FAKE-cloudflare-token")
    s = network(cloudflare=RAW)
    s.node("hub-8").ssh = "root@192.0.2.4"
    ran = []
    monkeypatch.setattr(run.Runner, "run", lambda self, plan: ran.extend(st.title for st in plan))
    monkeypatch.setattr(addnode, "node_connector", lambda s, n, server, dry_run: ("conn-a", {"192.0.2.4"}))
    addnode.rotate(s, "hub-8", False, dry_run=False, timeout=1, log=lambda _: None)
    assert ran == ["out of rotation (rotate on later)", "final check"]
    assert [m for m, _, _ in fake.writes()] == ["DELETE"]
    fake.calls.clear()
    addnode.rotate(s, "hub-8", True, dry_run=False, timeout=1, log=lambda _: None)
    assert fake.writes() == [] and not any("connections" in u for _, u, _ in fake.calls)


@pytest.mark.parametrize("change, message", [
    ({"zone": ""}, "account"),
    ({"routes": [{"hostname": "hub.example.com", "port": 1}]}, "not in the zone"),
    ({"access": {}}, "needs \\[cloudflare.access\\] emails"),
    ({"access": {"emails": ["x"], "who": 1}}, "unknown keys who"),
    ({"routes": [{"hostname": "hub.example.org"}]}, "port"),
])
def test_config_checks(change, message):
    with pytest.raises(SystemExit, match=message):
        cloudflare.parse_cloudflare({**RAW, **change})
