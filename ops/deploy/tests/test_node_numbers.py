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
        return SimpleNamespace(returncode=0 if status is not None else 255, stdout=json.dumps(status) if status is not None
                               else "", stderr="")
    monkeypatch.setattr(subprocess, "run", fake)


def test_add_refuses_a_number_the_mesh_gave_out(tmp_path, monkeypatch):
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6)])
    answer(monkeypatch, {"numbers": [{"number": 2, "node": "hub-2", "member": "1"}, {"number": 6, "node": "hub-6", "member": "9"}],
                         "members": [{"id": "hub-2", "member_id": "1"}]})
    with pytest.raises(SystemExit, match="number 6 is hub-6's in the mesh .*number = 7"):
        adder(s, "hub-nrt").number_free()


def test_add_takes_a_free_number_and_its_own_again(tmp_path, monkeypatch):
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6)])
    answer(monkeypatch, {"numbers": [{"number": 2, "node": "hub-2", "member": "1"}],
                         "members": [{"id": "hub-2", "member_id": "1"}]})
    a = adder(s, "hub-nrt")
    a.number_free()
    assert a.logged == ["number 6: free in the mesh"]
    # An add repeated after its join: the member that holds the number is the one of that name now.
    answer(monkeypatch, {"numbers": [{"number": 2, "node": "hub-2", "member": "1"},
                                     {"number": 6, "node": "hub-nrt", "member": "77"}],
                         "members": [{"id": "hub-2", "member_id": "1"}, {"id": "hub-nrt", "member_id": "77"}]})
    adder(s, "hub-nrt").number_free()
    # The name again, but as a new member (the old one removed): the number stays the old member's.
    answer(monkeypatch, {"numbers": [{"number": 2, "node": "hub-2", "member": "1"},
                                     {"number": 6, "node": "hub-nrt", "member": "77"}],
                         "members": [{"id": "hub-2", "member_id": "1"}]})
    with pytest.raises(SystemExit, match="number 6 is hub-nrt's in the mesh"):
        adder(s, "hub-nrt").number_free()


def test_a_named_node_needs_the_mesh_to_name_its_numbers(tmp_path, monkeypatch):
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6), ("hub-7", None)])
    for status in ({"role": "leader"}, None, {"numbers": None}):  # an Oy before 0.7.6, no answer, unreadable
        answer(monkeypatch, status)
        with pytest.raises(SystemExit, match="no numbers from hub-2"):
            adder(s, "hub-nrt").number_free()
    answer(monkeypatch, {"role": "leader"})  # a hub-N node through an older mesh: as before, said so
    a = adder(s, "hub-7")
    a.number_free()
    assert "not checked" in a.logged[0]


def test_a_name_twice_is_refused_and_snippets_keep_the_number(tmp_path):
    with pytest.raises(SystemExit, match="node hub-fra: in the config twice"):
        load(tmp_path, [("hub-fra", 7), ("hub-fra", 8)])
    s = load(tmp_path, [("hub-2", None), ("hub-fra", 0)])
    assert "\nnumber = 0\n" in addnode.snippet(s.node("hub-fra"))
    from oy_deploy import cli
    assert "\nnumber = 0\n" in cli.snippet(s.node("hub-fra"))
    assert "number" not in cli.snippet(s.node("hub-2"))


def test_flags_take_no_number_of_the_config(tmp_path):
    from oy_deploy import cli
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6)])
    with pytest.raises(SystemExit, match="both number 6"):
        cli.new_node(s, "root@192.0.2.50", "hub-6", "z9")
    with pytest.raises(SystemExit, match="needs its number"):
        cli.new_node(s, "root@192.0.2.50", "hub-ord", "z9")
    assert config.next_number(list(range(1, 1024))) == 0


def test_a_named_node_waits_for_every_member_on_0_7_6(tmp_path, monkeypatch):
    s = load(tmp_path, [("hub-2", None), ("hub-4", None), ("hub-nrt", 6)])
    answer(monkeypatch, {"numbers": [{"number": 2, "node": "hub-2", "member": "1"}],
                         "members": [{"id": "hub-2", "member_id": "1"}, {"id": "hub-4", "member_id": "2"}]})
    with pytest.raises(SystemExit, match="hub-4 claimed no number .* update every member first"):
        adder(s, "hub-nrt").number_free()


def test_a_copied_hub_toml_gets_the_new_node_s_own_number(tmp_path):
    from oy_deploy import steps
    s = load(tmp_path, [("hub-2", None), ("hub-nrt", 6)])
    plan = steps.node_files_from(s, s.node("hub-2"), s.node("hub-nrt"), s.nodes, "oy")
    write = next(st for st in plan if st.title == "hub.toml")
    script = write.script if hasattr(write, "script") else write.cmd
    assert "sed -e '/^node_number[[:space:]]*=/d' -e '1i node_number = 6'" in script
    plan = steps.node_files_from(s, s.node("hub-nrt"), s.node("hub-2"), s.nodes, "oy")
    write = next(st for st in plan if st.title == "hub.toml")
    script = write.script if hasattr(write, "script") else write.cmd
    assert "1i node_number" not in script and "/^node_number[[:space:]]*=/d" in script
