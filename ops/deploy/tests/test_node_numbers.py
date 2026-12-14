"""Free node names (Oy 0.7.6): a node named other than hub-N carries its number (hub.toml node_number, the lowest ten
bits of its inbox ids), unique in the config and never one the mesh gave out before."""
import json
import subprocess
from types import SimpleNamespace

import pytest

from oy_deploy import addnode, config

BASE = """
tailscale = false
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
"""


def load(tmp_path, nodes):
    text = BASE + "".join(
        f'[[node]]\nid = "{i}"\nzone = "z{k}"\nssh = "root@192.0.2.{10 + k}"\nmesh = "192.0.2.{10 + k}:7400"\n'
        + (f"number = {num}\n" if num is not None else "")
        for k, (i, num) in enumerate(nodes))
    path = tmp_path / "oy-deploy.toml"
    path.write_text(text)
    return config.load(str(path))


def test_hub_n_needs_no_number_and_gets_no_node_number(tmp_path):
    s = load(tmp_path, [("hub-2", None), ("hub-4", 4)])
    assert [n.tag for n in s.nodes] == [2, 4]
    assert "node_number" not in config.hub_toml(s, s.node("hub-2"))
    assert "node_number" not in config.hub_toml(s, s.node("hub-4"))


def test_a_named_node_takes_its_number_into_hub_toml(tmp_path):
    s = load(tmp_path, [("hub-2", None), ("hub-fra", 8)])
    assert s.node("hub-fra").tag == 8
    assert "\nnode_number = 8\n" in config.hub_toml(s, s.node("hub-fra"))


@pytest.mark.parametrize("nodes, says", [
    ([("hub-2", None), ("hub-fra", None)], "needs its number (0 through 1023, never one a node of the mesh had): e.g. number = 3"),
    ([("hub-2", None), ("hub-nrt", 2)], "both number 2"),
    ([("hub-6", None), ("hub-nrt", 6)], "both number 6"),
    ([("hub-5", 6)], "number 6, but its name says 5"),
    ([("hub-fra", 1024)], "0 through 1023"),
    ([("hub-fra", -1)], "0 through 1023"),
])
def test_numbers_are_checked(tmp_path, nodes, says):
    with pytest.raises(SystemExit, match=says.replace("(", r"\(").replace(")", r"\)")):
        load(tmp_path, nodes)


def adder(s, node):
    a = addnode.Add.__new__(addnode.Add)
    a.s, a.n, a.src, a.dry_run = s, s.node(node), s.node("hub-2"), False
    a.logged = []
    a.log = a.logged.append
    return a


def answer(monkeypatch, status):
    def fake(argv, **kw):
        return SimpleNamespace(returncode=0, stdout=json.dumps(status) if status is not None else "", stderr="")
    monkeypatch.setattr(subprocess, "run", fake)


def test_add_refuses_a_number_the_mesh_gave_out(tmp_path, monkeypatch):
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6)])
    answer(monkeypatch, {"numbers": [{"number": 2, "node": "hub-2"}, {"number": 6, "node": "hub-6"}]})
    with pytest.raises(SystemExit, match="number 6 is hub-6's in the mesh .*number = 7"):
        adder(s, "hub-nrt").number_free()


def test_add_takes_a_free_number_and_its_own_again(tmp_path, monkeypatch):
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6)])
    answer(monkeypatch, {"numbers": [{"number": 2, "node": "hub-2"}]})
    a = adder(s, "hub-nrt")
    a.number_free()
    assert a.logged == ["number 6: free in the mesh"]
    answer(monkeypatch, {"numbers": [{"number": 6, "node": "hub-nrt"}]})  # an add repeated after its join
    adder(s, "hub-nrt").number_free()


def test_add_through_an_older_oy_says_it_did_not_check(tmp_path, monkeypatch):
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6)])
    answer(monkeypatch, {"role": "leader"})
    a = adder(s, "hub-nrt")
    a.number_free()
    assert "not checked" in a.logged[0]
