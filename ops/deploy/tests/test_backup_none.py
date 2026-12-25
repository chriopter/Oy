"""[backup] remote = "none": off site only. The node that leads copies app.db alone and uploads the off-site copy; the
others write a skip. No full archive, nothing kept in the spool but last.json."""
import json
import os
import shlex
import sqlite3
import subprocess
from pathlib import Path

import pytest

from oy_deploy import cli, config, steps
from test_backup_offsite import CFG, SCRIPT, needs_tools, setup

NONE = CFG.replace('remote = "local"', 'remote = "none"')


# As app.db is built: foreign keys, WITHOUT ROWID, AUTOINCREMENT, generated columns, a partial index, a trigger; one-time
# prekeys (kinds 2, 3).
APP = """
CREATE TABLE IF NOT EXISTS account(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS account_prekey(device_id BLOB NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  kind INTEGER NOT NULL, id INTEGER NOT NULL, key BLOB NOT NULL, PRIMARY KEY(device_id, kind, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS counted(n INTEGER PRIMARY KEY AUTOINCREMENT, "a ""name" TEXT);
CREATE TABLE IF NOT EXISTS made(a INTEGER, twice INTEGER AS (2 * a), b TEXT, thrice INTEGER AS (3 * a) STORED);
INSERT INTO made(a, b) VALUES(7, 'x');
CREATE INDEX IF NOT EXISTS counted_named ON counted("a ""name") WHERE "a ""name" IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS account_counted AFTER INSERT ON account BEGIN INSERT INTO counted("a ""name") VALUES(new.id); END;
INSERT OR IGNORE INTO account VALUES('a'),('b');
INSERT OR IGNORE INTO account_prekey SELECT a.id, k.value, n.value, zeroblob(1600)
  FROM account a, json_each('[0,1,2,3]') k, json_each('[1,2,3]') n WHERE k.value > 1 OR n.value = 1;
DELETE FROM counted WHERE n = 2;
PRAGMA user_version = 77;
PRAGMA application_id = 7;
"""


def cfg(tmp_path, text=NONE):
    (tmp_path / "pub").write_text("age1examplepublickey\n")
    path = tmp_path / "oy-deploy.toml"
    path.write_text(text.replace("PUB", str(tmp_path / "pub")).replace("KEY", str(tmp_path / "key"))
                    .replace("OFFSITE", "r2:yo-backups/oy"))
    return str(path)


def test_none_needs_offsite(tmp_path):
    path = cfg(tmp_path, NONE.replace('offsite = "OFFSITE"\n', ""))
    with pytest.raises(SystemExit, match="needs offsite"):
        config.load(path)


def test_none_renders_and_installs_the_offsite_credentials(tmp_path, capsys):
    s = config.load(cfg(tmp_path))
    assert s.backup.none and not s.backup.local
    env = s.backup.env(s.node("hub-1"))
    assert "OY_BACKUP_REMOTE='none'\n" in env and "OY_BACKUP_OFFSITE='r2:yo-backups/oy'\n" in env
    assert "KEEP_LOCAL" not in env
    plan = steps.backup_plan(s, s.node("hub-1"))
    assert [st.stdin for st in plan if "rclone.conf" in st.title] == [("secret", steps.OFFSITE_CONF)]
    assert cli.main(["--config", str(tmp_path / "oy-deploy.toml"), "backup", "install", "--dry-run"]) == 0
    assert "rm -f /etc/yo/rclone.conf" not in capsys.readouterr().out


def test_fetch_of_a_node_archive_is_refused(tmp_path):
    with pytest.raises(SystemExit, match="--offsite"):
        cli.main(["--config", cfg(tmp_path), "backup", "fetch", "hub-1", "--to", str(tmp_path / "x")])


def node(tmp_path, role, calls, **extra):
    """A node: murmur.toml with its data dir (a real app.db there), and `oy` as a stub for status and report."""
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    db = sqlite3.connect(data / "app.db")
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(APP)
    db.commit()  # left open: the WAL stays, as on a running node
    etc = tmp_path / "etc"
    etc.mkdir(exist_ok=True)
    (etc / "murmur.toml").write_text('[node]\nid = "hub-1"\ndata_dir = "../data"\n')
    (etc / "backup.age-recipients").write_text((tmp_path / "pub").read_text())
    stub = tmp_path / "oy"
    stub.write_text(f"""#!/bin/bash
if [ "$1" = report ]; then a=("${{@:2}}"); echo "${{a[*]:0:${{#a[@]}}-2}}" >> {calls}; exit 0; fi
if [ "$1" = --version ]; then echo "oy 9.9.9 (test)"; exit 0; fi
if [ "$1 $2" = "status --json" ]; then echo '{{"role":"{role}","lag":0}}'; exit 0; fi
exit 2
""")
    stub.chmod(0o755)
    spool = tmp_path / "spool"
    env = {"PATH": os.environ["PATH"], "OY_BIN": str(stub), "OY_ETC": str(etc), "OY_USER": "",
           "OY_BACKUP_SPOOL": str(spool), "OY_BACKUP_LOCK": str(tmp_path / "lock"), "OY_BACKUP_ENV": "/nonexistent",
           "OY_BACKUP_REMOTE": "none", "OY_BACKUP_OFFSITE": f":local:{tmp_path / 'r2'}/oy",
           "OY_BACKUP_MIN_FREE_MB": "0", "RCLONE_CONFIG": "/dev/null", **extra}
    return env, spool, db


@needs_tools
def test_a_follower_skips_and_cleans_a_full_archive_left_behind(tmp_path):
    setup(tmp_path)
    calls = tmp_path / "calls"
    env, spool, _db = node(tmp_path, "follower", calls)
    (spool / "out").mkdir(parents=True)
    (spool / "out" / "oy-hub-1-20261201T000000Z.tar.zst.age").write_bytes(b"x" * 1000)
    (spool / "other").mkdir()
    (spool / "other" / "keep").write_text("not the script's")
    (spool / "oy-hub-1-20261201T000000Z.tar.zst.age").write_bytes(b"x")
    (spool / "offsite-last.json").write_text('{"name":"oy-synced-20261201T000000Z-hub-1.tar.zst.age","at":"20261201T000000Z"}\n')
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert "skipped: this node is a follower" in r.stdout
    last = json.loads((spool / "last.json").read_text())
    assert last["name"] is None and last["remote"] == "none" and last["bytes"] == 0
    assert last["offsite"]["skipped"] == "follower"
    assert last["offsite"]["last_upload"]["name"].startswith("oy-synced-20261201")
    assert sorted(p.name for p in spool.iterdir()) == ["last.json", "offsite-last.json", "other"]
    assert (spool / "other" / "keep").is_file()
    assert calls.read_text().splitlines() == ["backup ok", "offsite skip follower"]
    assert not (tmp_path / "r2").exists()
    # oy-deploy backup status: a follower's skip is no stale backup
    assert cli.offsite_uploads(last["offsite"])


@needs_tools
def test_the_leader_uploads_app_db_alone(tmp_path):
    setup(tmp_path)
    calls = tmp_path / "calls"
    env, spool, db = node(tmp_path, "leader", calls)
    db.execute("INSERT INTO account VALUES('c')")
    db.commit()  # in the WAL only: the copy must see it
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert calls.read_text().splitlines() == ["backup ok", "offsite ok"]
    sent = sorted((tmp_path / "r2" / "oy" / "synced").iterdir())
    assert len(sent) == 1 and sent[0].name.startswith("oy-synced-") and sent[0].name.endswith("-hub-1.tar.zst.age")
    last = json.loads((spool / "last.json").read_text())
    assert last["name"] == sent[0].name and last["remote"] == "none" and last["bytes"] == sent[0].stat().st_size
    assert last["snapshot"]["accounts"] == 3 and last["snapshot"]["synced_only"] is True
    assert last["snapshot"]["version"] == "oy 9.9.9 (test)"
    assert last["offsite"]["role"] == "leader" and last["offsite"]["synced"]["accounts"] == 3
    assert last["offsite"]["synced"]["one_time_prekeys"] == 12 and last["offsite"]["synced"]["prekeys_kept"] == 4
    assert sorted(p.name for p in spool.iterdir()) == ["last.json", "offsite-last.json"]
    out = tmp_path / "x"
    out.mkdir()
    dec = subprocess.run(f"age -d -i {shlex.quote(str(tmp_path / 'key'))} {shlex.quote(str(sent[0]))} | zstd -d -q "
                         f"| tar -x -C {shlex.quote(str(out))}", shell=True, check=False)
    assert dec.returncode == 0
    assert sorted(p.name for p in (out / "snapshot").iterdir()) == ["app.db", "manifest.json", "restored-from-backup"]
    assert (out / "etc" / "murmur.toml").is_file()
    copy = sqlite3.connect(out / "snapshot" / "app.db")
    assert copy.execute("SELECT count(*) FROM account").fetchone()[0] == 3
    assert json.loads((out / "snapshot" / "manifest.json").read_text())["node"] == "hub-1"
    # All else as the node has it: every row, the schema, the numbers AUTOINCREMENT goes on from.
    assert copy.execute("SELECT DISTINCT kind FROM account_prekey ORDER BY 1").fetchall() == [(0,), (1,)]
    for sql in ("SELECT * FROM account ORDER BY 1", "SELECT * FROM account_prekey WHERE kind < 2 ORDER BY 1, 2, 3",
                "SELECT * FROM counted ORDER BY 1", "SELECT * FROM made", "SELECT * FROM sqlite_sequence",
                "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY 1, 2", "PRAGMA user_version",
                "PRAGMA application_id", "PRAGMA page_size"):
        assert copy.execute(sql).fetchall() == db.execute(sql).fetchall(), sql
    assert copy.execute("PRAGMA integrity_check").fetchall() == [("ok",)]


def test_the_script_leaves_out_the_prekeys_oy_backup_synced_does():
    rust = (Path(__file__).parents[3] / "server" / "src" / "backup.rs").read_text()
    kinds = rust.split("ONE_TIME_PREKEYS: [i64; 2] = [", 1)[1].split("]", 1)[0].replace(" ", "")
    assert f"kind IN ({kinds})" in SCRIPT.read_text()


@needs_tools
def test_the_leader_checks_room_for_app_db_twice(tmp_path):
    setup(tmp_path)
    calls = tmp_path / "calls"
    env, spool, _db = node(tmp_path, "leader", calls, OY_BACKUP_MIN_FREE_MB=str(1 << 40))
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 1 and "MiB needed; no backup" in r.stderr
    assert calls.read_text().splitlines() == ["backup fail the free-space check failed"]
    assert not (tmp_path / "r2").exists()


@needs_tools
def test_a_hub_that_does_not_answer_fails_the_offsite_copy(tmp_path):
    setup(tmp_path)
    calls = tmp_path / "calls"
    env, _spool, _db = node(tmp_path, "", calls)
    Path(env["OY_BIN"]).write_text(f'#!/bin/bash\nif [ "$1" = report ]; then a=("${{@:2}}"); echo "${{a[*]:0:${{#a[@]}}-2}}" >> {calls}; exit 0; fi\n'
                                   'echo "no hub" >&2; exit 1\n')
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 1
    lines = calls.read_text().splitlines()
    assert lines[0] == "backup fail the off-site copy failed" and lines[1].startswith("offsite fail the role check")


@pytest.mark.parametrize("offsite", [None, "r2/yo-backups/oy", "/var/backups/oy"])
def test_none_without_an_offsite_remote_is_refused_by_the_script(tmp_path, offsite):
    env = {"PATH": os.environ["PATH"], "OY_BACKUP_ENV": "/nonexistent", "OY_BACKUP_REMOTE": "none", "OY_ETC": str(tmp_path),
           "OY_BIN": "/bin/false", "OY_USER": "", **({"OY_BACKUP_OFFSITE": offsite} if offsite else {})}
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 1 and "needs OY_BACKUP_OFFSITE" in r.stderr
