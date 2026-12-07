"""`promote` (oy grant through oy-deploy), the signing oy by its path, and ingress on the node that serves the
forwarded ports itself (release-8): plans only, no server, no SSH."""

import os

import pytest

from oy_deploy import cli, config, run, steps

PIN = "ab" * 32


def network(**extra):
    raw = {
        "mesh_name": "test", "operator_keys": [PIN], "murmur": {"redundancy": 3}, "tailscale": True, "binary": "oy",
        "ingress": {"token_command": ["true"], "forward": [8081, 8095], "forward_to": "hub-6",
                    "hostname": "hub.example.org"},
        "node": [
            {"id": "hub-1", "zone": "z1", "ssh": "root@hub-one", "mesh": "100.64.0.1:7400", "etc": "/etc/oy",
             "data": "/var/lib/oy"},
            {"id": "hub-8", "zone": "z2", "ssh": "root@hub-four", "mesh": "100.64.0.4:7400", "ingress": True},
            {"id": "hub-6", "zone": "z4", "ssh": "root@hub-two", "mesh": "100.64.0.2:7400", "role": "learner",
             "ingress": True},
        ],
    }
    raw.update(extra)
    return config.parse(raw)


def text(plan):
    return "\n".join(st.script for st in plan)


def test_promote_signs_here_and_applies_on_the_node_voter_then_the_replaced_one_learner():
    s = network()
    plan = steps.promote_plan(s, s.node("hub-6"), s.node("hub-1"), s.node("hub-6"))
    titles = [st.title for st in plan]
    assert titles.index("sign: hub-6 voter (here, operator key)") < titles.index("sign: hub-1 learner (here, operator key)")
    signs = [st for st in plan if st.title.startswith("sign:")]
    assert all(st.node.id == "operator" and st.stdin[1][0] == ("secret", "operator-key") for st in signs)
    assert "oy grant hub-6 voter --operator-key - " in signs[0].script and f"--pin {PIN}" in signs[0].script
    assert "oy grant hub-1 learner --operator-key - " in signs[1].script
    assert "--mesh test" in signs[0].script and "--via" not in signs[0].script
    applies = [st for st in plan if ", applied on " in st.title]
    assert [st.node.id for st in applies] == ["hub-6", "hub-6"]
    assert all("/opt/yo/oy grant --apply -" in st.script and st.stdin[0] == "value" for st in applies)
    # The member's own key id from itself; its markers from the member that applies (they go along unchanged).
    keys = [st for st in plan if st.title.endswith("'s key id")]
    assert [st.node.id for st in keys] == ["hub-6", "hub-1"]
    assert "MURMUR_CONFIG=/etc/oy/murmur.toml" in keys[1].script
    assert plan[-1].phase == "check" and "survives_zone_loss" in plan[-1].script


def test_promote_alone_has_no_learner_step_and_no_secret_on_a_command_line():
    s = network()
    plan = steps.promote_plan(s, s.node("hub-6"), None, s.node("hub-6"))
    assert not any("learner" in st.title for st in plan)
    assert "op read" not in text(plan) and "operator-key -" in text(plan)


def test_promote_dry_run_through_the_cli(capsys, monkeypatch):
    s = network()
    monkeypatch.setattr(cli.config, "load", lambda _: s)
    assert cli.main(["promote", "hub-6", "--replace", "hub-1", "--dry-run", "--plain"]) == 0
    out = capsys.readouterr().out
    assert "oy grant --apply -" in out and "oy grant hub-1 learner" in out
    with pytest.raises(SystemExit, match="itself"):
        cli.main(["promote", "hub-6", "--replace", "hub-6", "--dry-run"])


def test_the_signing_oy_is_the_file_here_by_its_path_not_a_name_on_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    s = network()
    assert steps.local_oy(s) == "oy"  # no such file here: as configured
    (tmp_path / "oy").write_bytes(b"")
    assert steps.local_oy(s) == os.path.join(str(tmp_path), "oy")
    assert f"{tmp_path}/oy authorize" in steps.sign(s, s.node("hub-6"))
    s = network(local_binary="/usr/local/bin/oy")
    assert steps.local_oy(s) == "/usr/local/bin/oy"


def test_the_node_that_serves_the_forwarded_ports_forwards_none_to_itself():
    s = network()
    n, to = s.node("hub-6"), s.node("hub-6")
    plan = steps.ingress_plan(s, n, to, rotate=False)
    assert not any("oy-forward-" in st.script or "oy-expose-" in st.script for st in plan)
    assert any(st.title == "cloudflared-oy.service" for st in plan)
    # Another ingress node passes them on to it, as before.
    other = steps.ingress_plan(s, s.node("hub-8"), to, rotate=False)
    assert any("oy-forward-8081" in st.script for st in other)
    assert any(st.node.id == "hub-6" and "oy-expose-8095" in st.script for st in other)


def test_dry_run_of_the_plan_needs_no_secret():
    s = network()
    run.Runner({}, dry_run=True, out=lambda *_: None).run(steps.promote_plan(s, s.node("hub-6"), s.node("hub-1"),
                                                                              s.node("hub-6")))
