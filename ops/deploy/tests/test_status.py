"""`status`: per node its oy version, its rotation (ingress nodes) and its server's monthly price (Vultr's plan list:
one call, recorded in fixtures/api.json)."""

import json

import fake_api
from oy_deploy import cli, config, run, steps


def test_version_from_oy_version():
    assert run.version("oy 0.6.3 (oy 1a2b3c4d5e6f) murmur 9f8e7d6c5b4a wire 2") == "0.6.3 (1a2b3c4)"
    assert run.version("oy 0.5.1-dirty (oy dd5d6cc-dirty) murmur x wire 2") == "0.5.1-dirty (dd5d6cc)"
    assert run.version("") == ""


def test_the_status_line_has_version_and_rotation(tmp_path, monkeypatch):
    hub = tmp_path / "oy"
    hub.write_text('#!/bin/sh\ncase "$1" in\n  --version) echo "oy 0.6.3 (oy 1a2b3c4d) murmur 9f wire 2" ;;\n'
                   '  status) echo \'{"role":"follower","lag":0}\' ;;\nesac\n')
    hub.chmod(0o755)
    systemctl = tmp_path / "systemctl"
    systemctl.write_text("#!/bin/sh\nexit 0\n")  # is-active: the connector runs
    systemctl.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    n = config.Node("hub-1", "local", "local", bin=str(hub), run_as="", listen="127.0.0.1:1")
    got = run.probe(n, "cloudflared-oy")
    assert got["version"] == "oy 0.6.3 (oy 1a2b3c4d) murmur 9f wire 2" and got["rotation"] == "on"
    assert "rotation" not in run.probe(n)
    assert f"[ -e {steps.ROTATION_OFF} ] && r=off" in steps.status_script(n, "cloudflared-oy")


def test_status_shows_version_rotation_and_price_with_one_call(tmp_path, monkeypatch, capsys):
    fake = fake_api.install(monkeypatch, "vultr-plans")
    cfg = tmp_path / "net.toml"
    cfg.write_text('mesh_name = "yo"\noperator_keys = ["' + "ab" * 32 + '"]\n'
                   '[provider.vultr]\ntoken_command = ["false"]\ntags = ["oy-prod"]\n'
                   '[ingress]\nunit = "cloudflared-oy"\n'
                   '[[node]]\nid = "hub-6"\nzone = "region-1"\nssh = "root@192.0.2.2"\nprovider = "vultr"\nregion = "region-1"\n'
                   'plan = "plan-large"\ningress = true\n'
                   '[[node]]\nid = "hub-8"\nzone = "region-2"\nssh = "root@192.0.2.4"\nprovider = "vultr"\nregion = "region-2"\n'
                   'plan = "plan-small"\n'
                   '[[node]]\nid = "hub-9"\nzone = "home"\nssh = "root@192.0.2.9"\n')
    seen = []

    def probe(n, unit=""):
        seen.append((n.id, unit))
        return {"reachable": True, "healthy": True, "status": {"role": "leader" if n.id == "hub-6" else "follower",
                                                                "lag": 0}, "version": "oy 0.6.3 (oy 1a2b3c4d) murmur x wire 2",
                **({"rotation": "off"} if unit else {})}
    monkeypatch.setattr(run, "probe", probe)
    monkeypatch.setattr(run, "ping", lambda n: 12.0)
    assert cli.main(["--config", str(cfg), "status"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].split() == ["node", "zone", "ping", "reach", "health", "role", "lag", "sync", "oy", "rotation", "$/month"]
    assert "0.6.3 (1a2b3c4)" in out[1] and out[1].split()[-2:] == ["off", "20.00"]
    assert out[2].split()[-2:] == ["-", "5.00"] and out[3].split()[-2:] == ["-", "-"]
    assert out[4].split() == ["total", "25.00"]
    assert [m for m, *_ in fake.calls] == ["GET"] and fake.tokens == {""}, "one call, no token"
    assert seen == [("hub-6", "cloudflared-oy"), ("hub-8", ""), ("hub-9", "")]
    assert cli.main(["--config", str(cfg), "status", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [(r["monthly"], r["rotation"], r["version"]) for r in rows] == [
        (20.0, "off", "0.6.3 (1a2b3c4)"), (5.0, "", "0.6.3 (1a2b3c4)"), (None, "", "0.6.3 (1a2b3c4)")]


def test_no_prices_is_a_note_not_a_failure(tmp_path, monkeypatch, capsys):
    from oy_deploy import api
    fake_api.install(monkeypatch, **{"GET https://api.vultr.com/v2/plans?per_page=500": api.Failed("GET: 503")})
    s = config.parse({"provider": {"vultr": {"tags": ["oy-prod"]}},
                      "node": [{"id": "hub-6", "zone": "region-1", "ssh": "root@192.0.2.2", "provider": "vultr",
                                "region": "region-1", "plan": "plan-large"}]})
    assert cli.monthly(s) == {}
    assert "no prices from vultr" in capsys.readouterr().err
