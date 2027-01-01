import re
import tomllib
from pathlib import Path

import pytest

from oy_deploy import config

RAW = {
    "mesh_name": "test",
    "operator_keys": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
    "murmur": {"redundancy": 5},
    "limits": {"new_contacts_per_day": 7},
    "modules": {"support": True},
    "node": [
        {"id": "hub-1", "zone": "eu", "ssh": "root@192.0.2.10"},
        {"id": "hub-6", "zone": "us", "ssh": "admin@192.0.2.20", "mesh": "198.51.100.2:7400"},
    ],
}


def settings():
    return config.parse(RAW)


def test_defaults():
    s = settings()
    one, two = s.nodes
    assert one.mesh == "hub-1:7400" and one.mesh_listen == "0.0.0.0:7400"
    assert not one.sudo and two.sudo and not config.Node("hub-8", "x", "local").sudo


def test_root_example():
    s = config.load(str(Path(__file__).resolve().parents[3] / "oy-deploy.example.toml"))
    assert len(s.nodes) == s.voters == 3
    assert s.limits["accounts_per_ip_per_day"] == 100
    assert s.limits["requests_per_ip_minute"] == 12_000
    assert s.operator_key_command == ["op", "read", "op://Example/Operator/signing-key"]
    assert s.apps[0].sections() == [] and s.apps[0].files() == ["server.cert", "zk.params"]
    assert s.apps[0].table()["limits"] == {"group_size": 20}
    for i, n in enumerate(s.nodes, 11):
        assert n.mesh == n.mesh_listen == f"100.64.0.{i}:7400"
        assert n.ssh == f"root@100.64.0.{i}"


def test_secret_references_match_commands():
    ref = "op://Example/Network keys/Section/Key"
    cmd = ["op", "read", ref]
    s = config.parse(dict(operator_key=ref, service_seed=ref, tailscale_auth_key=ref,
                          provider={"vultr": dict(token=ref, tags=["sample"])},
                          backup=dict(remote="local", recipients="sample", offsite_conf=ref),
                          ingress=dict(token=ref),
                          cloudflare=dict(account="abc", zone="example.org", tunnel="sample", token=ref,
                                          routes=[dict(hostname="hub.example.org", port=8080)])))
    assert s.operator_key_command == s.service_seed_command == s.tailscale_auth_key_command == cmd
    assert s.providers["vultr"].token_command == s.backup.offsite_conf_command == cmd
    assert s.ingress.token_command == s.cloudflare.token_command == cmd


@pytest.mark.parametrize("ref", ["plain", "op://item", "op://a/b/c\nextra", ["cmd"], None])
def test_bad_reference_never_printed(ref):
    with pytest.raises(SystemExit, match="expected op://") as error:
        config.parse({"operator_key": ref})
    assert str(ref) not in str(error.value)


def test_connector_source():
    node = dict(id="hub-1", zone="eu", tailscale_ip="100.64.0.11", ingress=True)
    raw = dict(node=[node], ingress={"token_from": "hub-1"})
    assert config.parse(raw).ingress.token_command == [
        "ssh", "root@100.64.0.11", "cat /etc/cloudflared/cloudflared-oy.token"]
    for change in (dict(ingress=False), dict(planned=True)):
        with pytest.raises(SystemExit, match="token_from"):
            config.parse({**raw, "node": [{**node, **change}]})
    with pytest.raises(SystemExit, match="token_from"):
        config.parse({**raw, "ingress": dict(token_from="hub-1", token="op://a/b/c")})
    with pytest.raises(SystemExit, match="one credential source"):
        config.parse(dict(operator_key="op://a/b/c", operator_key_command=["other"]))


def test_tailnet_address():
    n = dict(id="hub-1", zone="eu", tailscale_ip="100.64.0.11")
    assert config.parse({"mesh_port": 7410, "node": [n]}).nodes[0].mesh_listen == "100.64.0.11:7410"
    for change in (dict(ssh="x"), dict(mesh="x"), dict(mesh_listen="x"), dict(tailscale_ip="0.0.0.0")):
        with pytest.raises(SystemExit, match="tailscale_ip"):
            config.parse({"node": [{**n, **change}]})
    with pytest.raises(SystemExit, match="tailscale_ip"):
        config.parse({"tailscale": False, "node": [n]})


def test_node_defaults_match_explicit_nodes(tmp_path):
    path = tmp_path / "cluster.toml"
    path.write_text("""
[node_defaults]
listen = "127.0.0.1:8090"
service = "oy-dev"
data = "/var/lib/oy-dev"
etc = "/etc/oy-dev"
bin = "/opt/oy-dev"
run_as = "oy-dev"

[[node]]
id = "hub-1"
zone = "eu"
[[node]]
id = "hub-2"
zone = "us"
listen = "127.0.0.1:8091"
""")
    actual = config.load(str(path))
    common = dict(service="oy-dev", data="/var/lib/oy-dev", etc="/etc/oy-dev", bin="/opt/oy-dev", run_as="oy-dev")
    expected = config.parse({"node": [
        dict(common, id="hub-1", zone="eu", listen="127.0.0.1:8090"),
        dict(common, id="hub-2", zone="us", listen="127.0.0.1:8091"),
    ]})
    assert actual == expected


def test_node_defaults_keep_explicit_false_and_validate_inherited_settings():
    raw = {"node_defaults": {"ingress": True}, "node": [{"id": "hub-1", "zone": "eu", "ingress": False}]}
    assert not config.parse(raw).nodes[0].ingress
    with pytest.raises(SystemExit, match="needs an .*ingress"):
        config.parse({**raw, "node": RAW["node"]})
    with pytest.raises(SystemExit, match=r"no \[provider\.missing\]"):
        config.parse({**RAW, "node_defaults": {"provider": "missing", "plan": "small"}})
    assert settings().nodes[0].provider == ""


def test_node_snippets_preserve_overrides():
    from oy_deploy import addnode, cli
    defaults = dict(ingress=True, provider="missing", service="other", run_as="svc")
    node = dict(id="hub-1", zone="eu", ingress=False, provider="", service="oy", run_as="",
                mesh_listen="192.0.2.1:7400")
    s = config.parse({"node_defaults": defaults, "node": [node]})
    for snippet in (cli.snippet, addnode.snippet):
        entry = tomllib.loads(snippet(s.nodes[0], s.node_defaults))
        assert config.parse({"node_defaults": defaults, **entry}).nodes == s.nodes


@pytest.mark.parametrize("defaults", [
    "bad", {"ingress": "false"}, {"plan": 1}, {"typo": "x"},
    *[{key: "x"} for key in ("id", "number", "zone", "role", "region", "ssh", "mesh", "mesh_listen", "planned")],
])
def test_invalid_node_defaults_rejected_even_without_nodes(defaults):
    with pytest.raises(SystemExit, match="node_defaults"):
        config.parse({"node_defaults": defaults})


@pytest.mark.parametrize("node", [
    {"id": "node-1", "zone": "eu", "ssh": "x"},
    {"id": "hub-1024", "zone": "eu", "ssh": "x"},
    {"id": "hub-1", "zone": "EU!", "ssh": "x"},
    {"id": "hub-1", "zone": "eu", "ssh": "x", "reboot": "04:30"},  # no fixed reboot times: oy-deploy reboot
])
def test_rejects_bad_nodes(node):
    with pytest.raises(SystemExit):
        config.parse({"node": [node]})


def test_hub_toml():
    s = settings()
    hub = tomllib.loads(config.hub_toml(s, s.nodes[0]))
    assert hub["listen"] == "127.0.0.1:8080"
    assert hub["limits"] == {"accounts_per_ip_per_day": 10, "new_contacts_per_day": 7,
                             "storage_per_user": 1073741824}
    assert hub["mail"] == {"enabled": True} and hub["support"] == {"enabled": True}
    assert hub["push"] == {"enabled": False}
    assert "node" not in hub and "tables" not in hub  # Oy only


def test_murmur_toml_matches_repo_tables():
    s = settings()
    new = config.fill(s, config.Node(id="hub-3", zone="asia", ssh="root@192.0.2.30"), 2)
    m = tomllib.loads(config.murmur_toml(s, new, s.nodes + [new]))
    assert m["node"] == {"id": "hub-3", "zone": "asia", "listen": "0.0.0.0:7400",
                         "data_dir": "/var/lib/yo/murmur", "key": "node.key"}
    assert m["cluster"] == {"mesh": "test", "operator_keys": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                            "seeds": ["hub-1:7400", "198.51.100.2:7400"], "redundancy": 5}
    assert "tables" not in m  # Oy's tables are built into oy; no parity of the operator's


def test_unit_passes_every_key_as_credential():
    n = settings().nodes[0]
    u = config.unit(n)
    for key, var in config.KEYS.items():
        assert f"LoadCredential={key}:/etc/yo/{key}" in u and f"{var}=%d/{key}" in u
    assert "ExecStart=/opt/yo/oy --config /etc/yo/hub.toml" in u and "User=yo" in u
    assert "EnvironmentFile=-/run/oy-deploy/join.env" in u


def test_a_hub_that_never_comes_up_stops_instead_of_looping():
    """8 Dec: a hub.toml the hub refused looped 72 restarts. The start limit is [Unit]'s (in [Service] systemd ignores
    it); the restarts in a row wait longer, so a passing fault is ridden out before the limit ends a real one. Both are
    oy-deploy's drop-in (over any hub unit, also a hand-written one), never the base unit: once there, never twice."""
    n = settings().nodes[0]
    unit, service = config.restart_dropin(n).split("\n[Service]\n", 1)
    assert "\n[Unit]\n" in unit and "StartLimitIntervalSec=900" in unit and "StartLimitBurst=10" in unit
    assert "StartLimit" not in service and "RestartSteps=5" in service and "RestartMaxDelaySec=60" in service
    base = config.unit(n)
    assert "StartLimit" not in base and "RestartSteps" not in base and "RestartMaxDelaySec" not in base
    for line in ("Restart=always", "RestartSec=2", "RestartPreventExitStatus=78"):
        assert f"\n{line}\n" in base


def test_unit_trusts_cloudflared_unless_the_network_says_not():
    s = settings()
    assert "Environment=YO_TRUST_CLOUDFLARE=1" in config.unit(s.nodes[0], s)
    off = config.parse({**RAW, "trust_cloudflare": False})
    assert "YO_TRUST_CLOUDFLARE" not in config.unit(off.nodes[0], off)


def test_unit_does_not_restart_a_node_murmur_refused_for_good():
    u = config.unit(settings().nodes[0])
    assert "Restart=always" in u and "RestartPreventExitStatus=78" in u


def test_config_lookup(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OY_DEPLOY_CONFIG", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert config.load().nodes == []
    (tmp_path / "oy-deploy.toml").write_text('[[node]]\nid = "hub-0"\nzone = "eu"\nssh = "local"\n')
    assert config.load().nodes[0].id == "hub-0"
    with pytest.raises(SystemExit):
        config.load("missing.toml")


def test_paths_are_relative_to_the_config_file(tmp_path, monkeypatch):
    hub = tmp_path / "oy-hub"
    hub.mkdir()
    (hub / "yo.toml").write_text('tables = "murmur-tables.toml"\n[[node]]\nid = "hub-1"\nzone = "eu"\n'
                                 'ssh = "local"\n[[app]]\nname = "yo"\n'
                                 'section = ["../yo/yo.oy-app.toml", "extra.toml"]\nkeys = "keys/yo"\n'
                                 '[[app]]\nname = "todo"\nsection = "/abs/todo.toml"\nkeys = "~/k"\n')
    monkeypatch.chdir(tmp_path)  # anywhere but the config's directory
    monkeypatch.setenv("HOME", str(tmp_path))
    s = config.load(str(hub / "yo.toml"))
    assert s.nodes[0].id == "hub-1"
    assert s.tables == str(hub / "murmur-tables.toml")
    assert s.apps[0].sections() == [str(hub / "../yo/yo.oy-app.toml"), str(hub / "extra.toml")]
    assert s.apps[0].keys == str(hub / "keys/yo")
    assert s.apps[1].section == "/abs/todo.toml" and s.apps[1].keys == str(tmp_path / "k")
    with pytest.raises(SystemExit):
        config.load(str(hub))  # a directory is no config


def test_one_file_holds_the_apps_values_and_the_secrets_references(tmp_path):
    (tmp_path / "yo.oy-app.toml").write_text('[apps.yo]\nlink = false\nmin_build = []\n[apps.yo.push]\n'
                                             'enabled = true\nalert = "Hi"\n')
    (tmp_path / "yo.toml").write_text(
        'mesh_name = "yo"\n[[node]]\nid = "hub-1"\nzone = "eu"\nssh = "local"\n'
        '[[app]]\nname = "yo"\nsection = "yo.oy-app.toml"\nkeys = "k"\n'
        '[apps.yo]\nlink = true\n[apps.yo.push]\napns_topic = "app.example"\n'
        '[apps.todo]\nlink = true\n'  # no [[app]] todo: not served, not rendered
        '[secrets.operator_key]\nop = "document X, vault Private"\n')
    s = config.load(str(tmp_path / "yo.toml"))
    assert [a.name for a in s.apps] == ["yo"]
    assert s.apps[0].table() == {"link": True, "min_build": [],
                                 "push": {"enabled": True, "alert": "Hi", "apns_topic": "app.example"}}
    hub = tomllib.loads(config.hub_toml(s, s.nodes[0]))
    assert list(hub["apps"]) == ["yo"] and hub["apps"]["yo"]["push"]["apns_topic"] == "app.example"
    # Without any [[app]], [apps.*] changes nothing: the legacy path's hub.toml.
    (tmp_path / "plain.toml").write_text('[[node]]\nid = "hub-1"\nzone = "eu"\nssh = "local"\n[apps.yo]\nlink = true\n')
    plain = config.load(str(tmp_path / "plain.toml"))
    assert plain.apps == [] and "apps" not in tomllib.loads(config.hub_toml(plain, plain.nodes[0]))


def test_an_apps_sections_merge_in_order(tmp_path):
    (tmp_path / "app.toml").write_text('min_build = []\nlink = false\n[names]\nmin = 3\nattest = false\n'
                                       '[push]\nenabled = true\napns_topic = "app.example"\nalert = "Hi"\n')
    (tmp_path / "net.toml").write_text('min_build = ["ios/1"]\n[names]\nattest = true\n'
                                       '[push]\napns_key_id = "KEYID"\n[attestation]\nenabled = true\n')
    app = config.App(name="yo", section=[str(tmp_path / "app.toml"), str(tmp_path / "net.toml")], keys="k")
    assert app.table() == {"min_build": ["ios/1"], "link": False, "names": {"min": 3, "attest": True},
                           "push": {"enabled": True, "apns_topic": "app.example", "alert": "Hi",
                                    "apns_key_id": "KEYID"},
                           "attestation": {"enabled": True}}


def test_an_apps_section_may_be_the_table_itself(tmp_path):
    (tmp_path / "app.toml").write_text('[apps.yo]\nlink = false\n[apps.yo.push]\nenabled = true\nalert = "Hi"\n')
    (tmp_path / "net.toml").write_text('[apps.yo]\nlink = true\n[apps.yo.push]\napns_topic = "t"\n')
    app = config.App(name="yo", section=[str(tmp_path / "app.toml"), str(tmp_path / "net.toml")], keys="k")
    assert app.table() == {"link": True, "push": {"enabled": True, "alert": "Hi", "apns_topic": "t"}}
    other = config.App(name="todo", section=str(tmp_path / "app.toml"), keys="k")
    with pytest.raises(SystemExit):
        other.table()  # another app's table


def test_mesh_and_operator_keys_are_checked():
    with pytest.raises(SystemExit, match="64 hex"):
        config.parse({"operator_keys": ["not-a-pin"]})
    with pytest.raises(SystemExit, match="mesh"):
        config.parse({"mesh_name": "Has Spaces"})
    with pytest.raises(SystemExit, match="a list"):
        config.parse({"operator_key_command": "op read op://x"})
    s = config.parse({"node": [{"id": "hub-1", "zone": "eu", "ssh": "root@192.0.2.10"}]})
    with pytest.raises(SystemExit, match="set mesh_name"):
        config.murmur_toml(s, s.nodes[0], s.nodes)
    s.mesh_name = "test"
    with pytest.raises(SystemExit, match="operator_keys"):
        config.trust(s)
    assert 'operator_keys = []' in config.murmur_toml(s, s.nodes[0], s.nodes)  # a first node may come first


FIXTURES = Path(__file__).parent / "fixtures"
# The mesh the fixtures are rendered for (fixtures/*-rendered.toml): three zones, nothing of the operator's.
NEUTRAL = {
    "mesh_name": "test",
    "operator_keys": ["ab" * 32],
    "node": [
        {"id": "hub-1", "zone": "eu", "ssh": "root@192.0.2.10"},
        {"id": "hub-6", "zone": "asia", "ssh": "root@192.0.2.20"},
        {"id": "hub-3", "zone": "us", "ssh": "root@192.0.2.30"},
    ],
}


def rendered(raw: dict) -> str:
    s = config.parse(raw)
    return config.murmur_toml(s, s.nodes[0], s.nodes)


def effective(text: str, oy: str | None = None):
    """A node's murmur.toml as Murmur reads it, alone (Config::from_toml, release-8's whole file) or with Oy's tables
    (Config::from_parts: `oy`, the operator's parity over them): its voters, and each table's kind and parity."""
    m = tomllib.loads(text)
    c, t = m["cluster"], m.get("tables", {})
    app = tomllib.loads(oy) if oy else {}
    if oy:
        overrides = t
        t = {k: dict(v) for k, v in app["tables"].items() if isinstance(v, dict)} | {"default": app["tables"].get("default")}
        for name, o in overrides.items():
            if isinstance(o, dict) and "parity" in o:
                t[name]["parity"] = {**t[name].get("parity", {}), **o["parity"]}
        if "redundancy" not in c and "voters" not in c:
            c = {**c, "redundancy": app.get("redundancy")}
    default = t.get("default") if isinstance(t.get("default"), str) else None
    tables = {k: v for k, v in t.items() if isinstance(v, dict)}
    redundancy, voters = c.get("redundancy"), c.get("voters", 0)
    derived = voters == 0 or redundancy is not None or default is not None
    n = redundancy or voters or 3
    kinds = {k: v["type"] for k, v in tables.items()}
    base = {"nodes": config.copies(n), "zones": config.copies(n)} if derived else {}
    parity = {k: ({**base, **v["parity"]} if oy and "parity" in v else v.get("parity") or base)
              for k, v in tables.items() if v["type"] == "stray"}
    return voters or n, default or "local", kinds, parity


def test_a_node_s_murmur_toml_is_release_8s_in_effect():
    """Rendered for the same mesh, today's murmur.toml (Oy's lean table list, redundancy) and release-8's (voters,
    every table listed, parity written out) are one config to Murmur: the same voters, every table of release-8 the
    same kind, each stray table the same parity. A table listed now and not then is local, as release-8 made a
    table it did not list, but for the two stray ones of messages to several accounts, which it does not have. Also with the operator's `[murmur] redundancy = 3` (oy-hub's yo.toml)."""
    old_voters, old_default, old_kinds, old_parity = effective((FIXTURES / "murmur-release-8-rendered.toml").read_text())
    for raw in (NEUTRAL, {**NEUTRAL, "murmur": {"redundancy": 3}}):
        text = rendered(raw)
        assert text == (FIXTURES / "murmur-rendered.toml").read_text()  # what server/src/murmur.rs checks with Murmur
        voters, default, kinds, parity = effective(text, config.TABLES.read_text())
        for name in ("group_message", "group_body"):
            assert (kinds.pop(name), parity.pop(name)) == ("stray", {"nodes": 2, "zones": 2})
        assert (voters, parity) == (old_voters, old_parity) == (3, {t: {"nodes": 2, "zones": 2} for t in old_parity})
        for name, kind in old_kinds.items():
            assert kinds.get(name, default) == kind, name
        for name in kinds.keys() - old_kinds.keys():
            assert (kinds[name], old_default) == ("local", "local"), name
    assert len(rendered(NEUTRAL).splitlines()) < 40


def test_the_operator_sets_redundancy_and_parity_over_oy_s_and_never_a_type():
    s = config.parse({**NEUTRAL, "murmur": {"redundancy": 5, "parity": {"message_blob": {"nodes": 4}}}})
    assert s.voters == 5
    m = tomllib.loads(config.murmur_toml(s, s.nodes[0], s.nodes))
    assert m["cluster"]["redundancy"] == 5 and "voters" not in m["cluster"]
    assert m["tables"] == {"message_blob": {"parity": {"nodes": 4}}}  # the operator's only: the rest is Oy's
    assert effective(config.murmur_toml(s, s.nodes[0], s.nodes), config.TABLES.read_text())[3]["message_blob"] == \
        {"nodes": 4, "zones": 3}
    for murmur, says in [
        ({"parity": {"nope": {"nodes": 3}}}, "no such table in Oy's murmur.toml"),
        ({"parity": {"stat": {"nodes": 3}}}, "a local table in Oy's murmur.toml"),
        ({"parity": {"account": {"nodes": 3}}}, "no such table"),  # synced by default: not Oy's to give parity
        ({"parity": {"message": {"type": "local"}}}, "{ nodes = N, zones = N, share = 0.3 }"),
        ({"tables": {"message": {"type": "local"}}}, "[murmur] sets redundancy, parity and verify only"),
        ({"parity": {"message": {"nodes": 1}}}, "keeps fewer copies or zones than redundancy = 3 needs"),
        ({"redundancy": 0}, "at least 1"),
    ]:
        with pytest.raises(SystemExit, match=re.escape(says)):
            config.parse({**NEUTRAL, "murmur": murmur})
    with pytest.raises(SystemExit, match=re.escape("voters = N is now [murmur] redundancy = N")):
        config.parse({**NEUTRAL, "voters": 3})


def test_verify_is_written_only_when_the_operator_sets_it():
    """[murmur] verify (Murmur's [cluster] verify): not in the file unless set, so a node of an oy that knows no such
    key still reads it; "warn" or "enforce" as set; anything else refused."""
    assert "verify" not in rendered(NEUTRAL)
    for mode in ("warn", "enforce"):
        m = tomllib.loads(rendered({**NEUTRAL, "murmur": {"verify": mode}}))
        assert m["cluster"]["verify"] == mode
    with pytest.raises(SystemExit, match="warn.*enforce"):
        rendered({**NEUTRAL, "murmur": {"verify": "strict"}})
