"""remote = "local": the node keeps its newest backups, `backup pull` copies them here, checks and keeps them."""
import datetime
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from oy_deploy import cli, config, pull

SCRIPT = Path(__file__).resolve().parents[1] / "backup" / "oy-backup"
TOOLS = all(shutil.which(t) for t in ("age", "age-keygen", "zstd", "rsync"))
needs_tools = pytest.mark.skipif(not TOOLS, reason="needs age, zstd and rsync")

CFG = """
tailscale = false
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
[[node]]
id = "hub-1"
zone = "eu"
ssh = "SSH"
mesh = "192.0.2.10:7400"
data = "DATA"
[backup]
remote = "local"
recipients = "PUB"
identity = "KEY"
local_dir = "HERE"
min_free_gb = 0
"""


def setup(tmp_path, ssh="local"):
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("SSH", ssh).replace("DATA", str(tmp_path / "node")).replace("PUB", str(tmp_path / "pub"))
                    .replace("KEY", str(tmp_path / "key")).replace("HERE", str(tmp_path / "here")))
    if TOOLS:
        subprocess.run(["age-keygen", "-o", str(tmp_path / "key")], check=True, capture_output=True)
        pub = subprocess.run(["age-keygen", "-y", str(tmp_path / "key")], check=True, capture_output=True, text=True)
        (tmp_path / "pub").write_text(pub.stdout)
    else:
        (tmp_path / "pub").write_text("age1examplepublickey\n")
    return str(path)


def test_install_local_needs_no_rclone_and_removes_the_credentials(tmp_path, capsys):
    path = setup(tmp_path, ssh="root@192.0.2.10")
    assert cli.main(["--config", path, "backup", "install", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "apt-get -o DPkg::Lock::Timeout=900 install -yq age zstd;" in out and "rclone" not in out.replace("rm -f /etc/yo/rclone.conf", "")
    assert "rm -f /etc/yo/rclone.conf" in out
    assert f"#   OY_BACKUP_REMOTE='local:{tmp_path}/node/backup/out'" in out and "#   OY_BACKUP_KEEP_LOCAL=2" in out


def test_retention_keeps_hours_then_one_per_day():
    now = datetime.datetime(2026, 12, 20, 12, 0, tzinfo=datetime.UTC)
    names = [f"oy-hub-1-{now - datetime.timedelta(hours=h):%Y%m%dT%H%M%SZ}.tar.zst.age" for h in range(0, 20 * 24, 3)]
    gone = set(pull.expired(names + ["last-pull.json"], now, 24, 14))
    kept = [n for n in names if n not in gone]
    assert all(n in kept for n in names[:8])  # the last 24 h (every 3 h)
    old = [n for n in kept if now - pull.when(n) >= datetime.timedelta(hours=24)]
    days = [n.rsplit("-", 1)[1][:8] for n in old]
    assert len(days) == len(set(days)) and all(now - pull.when(n) < datetime.timedelta(days=14) for n in old)
    assert "last-pull.json" not in gone


def archive(tmp_path, out, stamp, manifest=None, broken=False):
    src = tmp_path / f"src-{stamp}-{len(list(tmp_path.glob('src-*')))}"
    (src / "snapshot").mkdir(parents=True)
    (src / "etc").mkdir()
    for f in ("app.db", "stray.db", "local.db"):
        (src / "snapshot" / f).write_bytes(os.urandom(4096))
    (src / "snapshot" / "manifest.json").write_text(json.dumps(manifest or {"accounts": 3, "messages": 1, "blobs": 0}))
    (src / "etc" / "server.cert").write_text("k")
    name = out / f"oy-hub-1-{stamp}.tar.zst.age"
    subprocess.run(f"tar -C {src} -cf - snapshot etc | zstd -q | age -R {tmp_path / 'pub'} -o {name}", shell=True,
                   check=True)
    if broken:  # flipped bytes in the middle: age's authentication fails
        data = bytearray(name.read_bytes())
        data[len(data) // 2] ^= 0xFF
        name.write_bytes(bytes(data))
    return name


def test_a_dry_run_pull_says_what_it_would_do_and_does_nothing(tmp_path, capsys):
    path = setup(tmp_path)
    s = config.load(path)
    out = Path(s.backup.out(s.node("hub-1")))
    out.mkdir(parents=True)
    now = datetime.datetime.now(datetime.UTC)
    new = f"oy-hub-1-{now - datetime.timedelta(hours=1):%Y%m%dT%H%M%SZ}.tar.zst.age"
    (out / new).write_bytes(b"x" * 10)
    # Nothing here yet: nothing is created.
    assert cli.main(["--config", path, "backup", "pull", "--dry-run"]) == 0
    assert f"{new} would be pulled" in capsys.readouterr().out
    assert not (tmp_path / "here").exists()
    # A copy here past retention and one already pulled: listed, none touched, no last-pull.json.
    here = tmp_path / "here" / "hub-1"
    here.mkdir(parents=True)
    old = f"oy-hub-1-{now - datetime.timedelta(days=30):%Y%m%dT%H%M%SZ}.tar.zst.age"
    (here / old).write_bytes(b"old")
    (here / new).write_bytes(b"x" * 10)
    before = sorted((p.name, p.read_bytes()) for p in here.iterdir())
    assert cli.main(["--config", path, "backup", "pull", "--dry-run"]) == 0
    said = capsys.readouterr().out
    assert f"{old} would be deleted here (retention)" in said and "would be pulled" not in said
    assert sorted((p.name, p.read_bytes()) for p in here.iterdir()) == before
    assert list((out).iterdir()) == [out / new]


@needs_tools
def test_pull_copies_checks_keeps_and_reports(tmp_path, capsys):
    path = setup(tmp_path)
    s = config.load(path)
    out = Path(s.backup.out(s.node("hub-1")))
    out.mkdir(parents=True)
    now = datetime.datetime.now(datetime.UTC)
    stamps = [f"{now - datetime.timedelta(hours=h):%Y%m%dT%H%M%SZ}" for h in (2, 1)]
    for st in stamps:
        archive(tmp_path, out, st)
    assert cli.main(["--config", path, "backup", "pull"]) == 0
    here = tmp_path / "here" / "hub-1"
    assert sorted(p.name for p in here.glob("oy-*")) == [f"oy-hub-1-{st}.tar.zst.age" for st in stamps]
    assert oct(here.stat().st_mode & 0o777) == "0o700" and oct((here.parent).stat().st_mode & 0o777) == "0o700"
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in here.glob("oy-*"))
    assert "decrypts: 3 accounts" in capsys.readouterr().out
    # nothing new: nothing copied again
    assert cli.main(["--config", path, "backup", "pull"]) == 0
    assert "pulled" not in capsys.readouterr().out
    # status: the newest copy here, an hour old: fine at --max-age 2, stale at 0.5
    assert cli.main(["--config", path, "backup", "status", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["local"]["newest"].endswith(f"{stamps[-1]}.tar.zst.age") and rows[0]["local"]["copies"] == 2
    assert cli.main(["--config", path, "backup", "status", "--max-age", "0.5"]) == 1
    # fetch takes the newest pulled copy and decrypts it
    assert cli.main(["--config", path, "backup", "fetch", "hub-1", "--to", str(tmp_path / "f")]) == 0
    assert (tmp_path / "f" / "etc" / "server.cert").read_text() == "k"


@needs_tools
def test_a_copy_that_does_not_decrypt_is_not_kept(tmp_path, capsys):
    path = setup(tmp_path)
    s = config.load(path)
    out = Path(s.backup.out(s.node("hub-1")))
    out.mkdir(parents=True)
    now = datetime.datetime.now(datetime.UTC)
    archive(tmp_path, out, f"{now:%Y%m%dT%H%M%SZ}", broken=True)
    assert cli.main(["--config", path, "backup", "pull"]) == 1
    assert "does not decrypt" in capsys.readouterr().err
    assert not list((tmp_path / "here" / "hub-1").glob("oy-*"))
    assert not list((tmp_path / "here" / "hub-1" / ".incoming").glob("oy-*"))
    # another key: the same
    other = tmp_path / "other"
    other.mkdir()
    subprocess.run(["age-keygen", "-o", str(other / "key")], check=True, capture_output=True)
    os.replace(other / "key", tmp_path / "key")
    (out / os.listdir(out)[0]).unlink()
    archive(tmp_path, out, f"{now:%Y%m%dT%H%M%SZ}")
    assert cli.main(["--config", path, "backup", "pull"]) == 1


@needs_tools
def test_the_free_space_guard_stops_a_pull(tmp_path, capsys):
    path = setup(tmp_path)
    p = Path(path)
    p.write_text(p.read_text().replace("min_free_gb = 0", "min_free_gb = 1000000"))
    s = config.load(path)
    out = Path(s.backup.out(s.node("hub-1")))
    out.mkdir(parents=True)
    archive(tmp_path, out, f"{datetime.datetime.now(datetime.UTC):%Y%m%dT%H%M%SZ}")
    assert cli.main(["--config", path, "backup", "pull"]) == 1
    assert "would leave less than" in capsys.readouterr().err


def node_script(tmp_path, keep=2, min_free_mb=0):
    """The node's script in local mode with a stand-in for `oy backup snapshot`."""
    etc, spool, out = tmp_path / "etc", tmp_path / "spool", tmp_path / "out"
    etc.mkdir(exist_ok=True)
    (etc / "murmur.toml").write_text('[node]\nid = "hub-1"\n')
    shutil.copy(tmp_path / "pub", etc / "backup.age-recipients")
    stub = tmp_path / "oy"
    stub.write_text('#!/bin/bash\n[ "$1 $2" = "backup snapshot" ] || exit 2\nmkdir -p "$3"\n'
                    'for f in app.db stray.db local.db; do head -c 2048 /dev/urandom > "$3/$f"; done\n'
                    'echo \'{"accounts":1,"messages":0,"blobs":0}\' > "$3/manifest.json"\n'
                    'echo \'{"node":"hub-1","accounts":1}\'\n')
    stub.chmod(0o755)
    env = {"PATH": os.environ["PATH"], "OY_BIN": str(stub), "OY_ETC": str(etc), "OY_USER": "",
           "OY_BACKUP_SPOOL": str(spool), "OY_BACKUP_LOCK": str(tmp_path / "lock"), "OY_BACKUP_ENV": "/nonexistent",
           "OY_BACKUP_REMOTE": f"local:{out}", "OY_BACKUP_KEEP_LOCAL": str(keep),
           "OY_BACKUP_INCIDENTS": "/nonexistent", "OY_BACKUP_MIN_FREE_MB": str(min_free_mb), "RCLONE_CONFIG": "/nonexistent"}
    return env, out, spool


@needs_tools
def test_the_node_keeps_its_newest_two_and_checks_the_disk_first(tmp_path):
    setup(tmp_path)
    env, out, spool = node_script(tmp_path)
    for _ in range(3):
        r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stderr
        subprocess.run(["sleep", "1.1"], check=True)
    names = sorted(p.name for p in out.iterdir())
    assert len(names) == 2 and all(n.startswith("oy-hub-1-") for n in names)
    last = json.loads((spool / "last.json").read_text())
    assert last["name"] == names[-1] and last["remote"] == f"local:{out}"
    assert not list(spool.glob("oy-*.tar.zst.age")) and not (spool / "work").exists()
    assert oct(out.stat().st_mode & 0o777) == "0o700"
    assert pull.verify(out / names[-1], str(tmp_path / "key"))["accounts"] == 1
    # The admin page's record of incidents, where this node has it; none (or one it cannot read) fails nothing.
    def members():
        newest = max(out.iterdir())
        tar = subprocess.run(f"age -d -i {tmp_path / 'key'} {newest} | zstd -dcq | tar -t", shell=True, capture_output=True, text=True, check=True)
        return tar.stdout.split()
    assert "admin/incidents.db" not in members()
    db = sqlite3.connect(tmp_path / "incidents.db")
    db.execute("CREATE TABLE incident (id INTEGER)")
    db.commit()
    for content, there in ((None, True), (b"no database", False)):
        if content:
            (tmp_path / "bad.db").write_bytes(content * 100)
        env["OY_BACKUP_INCIDENTS"] = str(tmp_path / ("bad.db" if content else "incidents.db"))
        subprocess.run(["sleep", "1.1"], check=True)
        r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stderr
        assert ("admin/incidents.db" in members()) is there
    names = sorted(p.name for p in out.iterdir())
    env["OY_BACKUP_MIN_FREE_MB"] = str(1 << 40)
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 1 and "MiB needed; no backup" in r.stderr
    assert sorted(p.name for p in out.iterdir()) == names
