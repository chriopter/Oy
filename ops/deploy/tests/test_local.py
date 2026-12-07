"""`oy-deploy local`: its pieces here; the whole mesh with the real binaries (`oy`, `oy-client`) when they are built
(`cargo build -p oy-hub --bin oy -p oy-cli --bin oy-client`, or OY_BIN and OY_CLIENT_BIN), else skipped."""

import json
import os
import socket
import subprocess
from pathlib import Path

import pytest

from oy_deploy import cli, config, local

REPO = Path(__file__).resolve().parents[3]


def binary(var: str, name: str) -> str | None:
    p = os.environ.get(var) or str(REPO / "target" / "debug" / name)
    return p if Path(p).is_file() else None


OY, CLIENT = binary("OY_BIN", "oy"), binary("OY_CLIENT_BIN", "oy-client")


def test_the_directory_is_oy_local_then_xdg_then_home(monkeypatch, tmp_path):
    monkeypatch.setenv("OY_LOCAL", str(tmp_path / "x"))
    assert local.default_dir() == tmp_path / "x"
    monkeypatch.delenv("OY_LOCAL")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert local.default_dir() == tmp_path / "oy-local"
    monkeypatch.setenv("XDG_DATA_HOME", "relative")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert local.default_dir() == tmp_path / "home/.local/share/oy-local"


def test_a_node_s_config_is_its_own_ports_and_the_pin_and_no_tables():
    """The operator's part only: Oy's tables are built into oy."""
    text = local.murmur_toml("hub-2", 7401, "ab" * 32)
    assert 'id = "hub-2"' in text and 'listen = "127.0.0.1:7401"' in text
    assert f'operator_keys = ["{"ab" * 32}"]' in text and 'mesh = "local"' in text
    assert "redundancy = 3" in text and "[tables" not in text
    assert 'listen = "127.0.0.1:8081"' in local.oy_toml(8081) and "[apps.demo]" in local.oy_toml(8081)


def test_the_packaged_table_list_is_the_repo_s():
    """oy-deploy ships the repo's murmur.toml (Oy's tables) as oy_deploy/murmur.toml, to check an operator's parity
    against them from any directory; a change to the one is a change to the other (cp murmur.toml
    ops/deploy/oy_deploy/murmur.toml)."""
    assert config.PACKAGED_TABLES.read_text() == (REPO / "murmur.toml").read_text()


def test_a_port_another_node_or_program_has_is_skipped():
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        held.listen()
        port = held.getsockname()[1]
        assert local.free_port(port, set()) > port
    assert local.free_port(port, {port}) > port


def test_without_an_oy_binary_it_says_how_to_get_one(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.delenv("OY_BIN", raising=False)
    # Not the tools an operator's oy-deploy brought along on this machine (they would go first on PATH).
    monkeypatch.setattr(cli, "BUNDLED", tmp_path / "no-bundled-tools")
    assert cli.main(["local", "up", "--dir", str(tmp_path / "m")]) == 1
    assert "cargo install --locked --path server" in capsys.readouterr().err


def test_it_needs_no_network_config(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)  # no oy-deploy.toml anywhere near
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("OY_DEPLOY_CONFIG", raising=False)
    assert cli.main(["local", "status", "--dir", str(tmp_path / "none")]) == 0
    assert "no local mesh" in capsys.readouterr().out


def test_purge_deletes_only_a_local_mesh(tmp_path, capsys):
    other = tmp_path / "other"
    other.mkdir()
    (other / "keep.txt").write_text("mine")
    with pytest.raises(local.Error, match="holds no local mesh"):
        local.Local(other, "oy", out=lambda _: None).down(purge=True)
    assert (other / "keep.txt").exists()


def test_up_refuses_a_directory_that_holds_something_else(tmp_path):
    (tmp_path / "keep.txt").write_text("mine")
    with pytest.raises(local.Error, match="not empty"):
        local.Local(tmp_path, "oy", out=lambda _: None).up()


# CI's Rust job builds them and sets OY_LOCAL_E2E: there a missing binary fails instead of skipping.
@pytest.mark.skipif(not (OY and CLIENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy and oy-client built (cargo build)")
def test_a_local_mesh_grows_restarts_and_carries_a_message_across_nodes(tmp_path):
    lines: list[str] = []
    mesh = local.Local(tmp_path / "oy-local", OY, out=lines.append)
    env = {**os.environ, "XDG_DATA_HOME": str(tmp_path), "OY_LOCAL": str(tmp_path / "oy-local")}
    env.pop("OY_HUB", None)
    env.pop("OY_STATE", None)

    def client(*args) -> dict:
        r = subprocess.run([CLIENT, *args], capture_output=True, text=True, env=env, timeout=60)
        return json.loads(r.stdout)

    try:
        mesh.up()
        first = mesh.nodes()[0]
        assert (tmp_path / "oy-local" / "hub").read_text().strip() == mesh.url(first)
        assert client("alice", "register")["username"] == "alice"  # the hub from the local directory
        assert client("bob", "register")["ok"]
        assert (tmp_path / "oy-client" / "alice").is_dir(), "the state per account"
        assert client("alice", "send", "bob", "Oy!")["ok"]
        assert any(e.get("text") == "Oy!" for e in [ev.get("content", {}) for ev in client("bob", "sync")["events"]])

        mesh.add()
        second = mesh.nodes()[1]
        assert second["http"] != first["http"] and second["mesh"] != first["mesh"]
        lines.clear()
        mesh.report(as_json=True)
        rows = json.loads(lines[-1])
        assert [r["id"] for r in rows] == ["hub-1", "hub-2"]
        assert all(sorted(r["members"]) == ["hub-1", "hub-2"] for r in rows), rows
        assert client("carol", "register", "--node", "2")["ok"]
        assert (tmp_path / "oy-client" / "carol" / "hub").read_text().strip() == mesh.url(second), "remembered"
        assert client("carol", "send", "alice", "across")["ok"]  # through node 2, without naming it
        got = client("alice", "sync", "5")["events"]
        assert any(ev.get("content", {}).get("text") == "across" for ev in got), got

        mesh.down(purge=False)
        assert not any(mesh.pid(n) for n in mesh.nodes())
        mesh.up()  # both again, together: a majority of two
        lines.clear()
        mesh.report(as_json=True)
        assert sorted(json.loads(lines[-1])[0]["members"]) == ["hub-1", "hub-2"]
    finally:
        mesh.down(purge=True)
    assert not (tmp_path / "oy-local").exists()
