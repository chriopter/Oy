"""[backup] offsite: each photo once (age-encrypted, by its SHA-256), the databases without photos; photos deleted off
site some days after they left the node; `backup fetch --offsite` puts a snapshot back together."""
import fcntl
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from oy_deploy import cli, config, steps

SCRIPT = Path(__file__).resolve().parents[1] / "backup" / "oy-backup"
TOOLS = all(shutil.which(t) for t in ("age", "age-keygen", "zstd", "rclone", "python3"))
needs_tools = pytest.mark.skipif(not TOOLS, reason="needs age, zstd, rclone")

CFG = """
tailscale = false
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
[[node]]
id = "hub-1"
zone = "eu"
ssh = "root@192.0.2.10"
mesh = "192.0.2.10:7400"
[backup]
remote = "local"
recipients = "PUB"
identity = "KEY"
offsite = "OFFSITE"
offsite_conf_command = ["printf", "[r2]\\\\ntype = local\\\\n"]
"""


def setup(tmp_path):
    subprocess.run(["age-keygen", "-o", str(tmp_path / "key")], check=True, capture_output=True)
    pub = subprocess.run(["age-keygen", "-y", str(tmp_path / "key")], check=True, capture_output=True, text=True)
    (tmp_path / "pub").write_text(pub.stdout)
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("PUB", str(tmp_path / "pub")).replace("KEY", str(tmp_path / "key"))
                    .replace("OFFSITE", f":local:{tmp_path / 'r2'}/oy"))
    return str(path)


def test_install_sends_the_offsite_credentials_from_the_command_only(tmp_path, capsys):
    (tmp_path / "pub").write_text("age1examplepublickey\n")
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("PUB", str(tmp_path / "pub")).replace("KEY", str(tmp_path / "key"))
                    .replace("OFFSITE", "r2:yo-backups/oy"))
    assert cli.main(["--config", str(path), "backup", "install", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "apt-get -o DPkg::Lock::Timeout=900 install -yq age zstd rclone python3" in out
    assert "install -D -m 0600 -o root -g root /dev/stdin /etc/yo/rclone.conf" in out
    assert "# stdin: offsite-rclone-conf (secret from the operator, not shown)" in out
    assert "rm -f /etc/yo/rclone.conf" not in out
    assert "#   OY_BACKUP_OFFSITE='r2:yo-backups/oy'" in out and "#   OY_BACKUP_BLOB_GONE_DAYS=7" in out
    assert "#   OY_BACKUP_OFFSITE_DELETE=1" in out
    s = config.load(str(path))
    plan = steps.backup_plan(s, s.node("hub-1"))
    assert [st.stdin for st in plan if "rclone.conf" in st.title] == [("secret", steps.OFFSITE_CONF)]


def test_offsite_delete_renders_into_backup_env(tmp_path, capsys):
    (tmp_path / "pub").write_text("age1examplepublickey\n")
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("PUB", str(tmp_path / "pub")).replace("KEY", str(tmp_path / "key"))
                    .replace("OFFSITE", "r2:yo-backups/oy") + "offsite_delete = false\n")
    s = config.load(str(path))
    assert s.backup.offsite_delete is False
    assert "OY_BACKUP_OFFSITE_DELETE=0\n" in s.backup.env(s.node("hub-1"))
    assert cli.main(["--config", str(path), "backup", "install", "--dry-run"]) == 0
    assert "#   OY_BACKUP_OFFSITE_DELETE=0" in capsys.readouterr().out


def template(tmp_path, photos):
    """A snapshot as `oy backup snapshot` writes one: stray.db (records, message_blob) and blobs/<slot>."""
    t = tmp_path / "template"
    shutil.rmtree(t, ignore_errors=True)
    (t / "blobs").mkdir(parents=True)
    db = sqlite3.connect(t / "stray.db")
    db.executescript("CREATE TABLE records(slot INTEGER PRIMARY KEY, id TEXT, blob INTEGER, deleted INTEGER, digest BLOB);"
                     "CREATE TABLE message_blob(id TEXT PRIMARY KEY);")
    for slot, data in photos.items():
        key = f"{slot:032x}"
        db.execute("INSERT INTO message_blob VALUES(?)", [key])
        db.execute("INSERT INTO records VALUES(?, ?, 1, NULL, ?)",
                   [slot, "message_blob\0" + key, hashlib.sha256(data).digest()])
        (t / "blobs" / str(slot)).write_bytes(data)
    db.commit()
    db.close()
    for f in ("app.db", "local.db"):
        (t / f).write_bytes(os.urandom(1024))
    (t / "manifest.json").write_text(json.dumps({"accounts": 1, "blobs": len(photos)}))
    return t


def run_node(tmp_path, gone_days=7, offsite_delete=None):
    etc = tmp_path / "etc"
    etc.mkdir(exist_ok=True)
    (etc / "murmur.toml").write_text('[node]\nid = "hub-1"\n')
    shutil.copy(tmp_path / "pub", etc / "backup.age-recipients")
    stub = tmp_path / "oy"
    stub.write_text(f'#!/bin/bash\n[ "$1 $2" = "backup snapshot" ] || exit 2\ncp -a {tmp_path / "template"} "$3"\n'
                    'echo \'{"node":"hub-1"}\'\n')
    stub.chmod(0o755)
    env = {"PATH": os.environ["PATH"], "OY_BIN": str(stub), "OY_ETC": str(etc), "OY_USER": "",
           "OY_BACKUP_SPOOL": str(tmp_path / "spool"), "OY_BACKUP_LOCK": str(tmp_path / "lock"),
           "OY_BACKUP_ENV": "/nonexistent", "OY_BACKUP_REMOTE": f"local:{tmp_path / 'out'}",
           "OY_BACKUP_OFFSITE": f":local:{tmp_path / 'r2'}/oy", "OY_BACKUP_BLOB_GONE_DAYS": str(gone_days),
           "OY_BACKUP_MIN_FREE_MB": "0", "RCLONE_CONFIG": "/dev/null"}
    if offsite_delete is not None:
        env["OY_BACKUP_OFFSITE_DELETE"] = "1" if offsite_delete else "0"
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    subprocess.run(["sleep", "1.1"], check=True)  # one name per second
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_tools
def test_photos_go_once_the_databases_every_time_and_a_fetch_restores_both(tmp_path, capsys):
    path = setup(tmp_path)
    photos = {13: os.urandom(3000), 27: os.urandom(5000), 31: os.urandom(100)}
    template(tmp_path, photos)
    first = run_node(tmp_path)["offsite"]
    assert (first["photos"], first["photos_uploaded"], first["photos_deleted"]) == (3, 3, 0)
    blobs = tmp_path / "r2" / "oy" / "hub-1" / "blobs"
    names = sorted(p.name for p in blobs.iterdir())
    assert names == sorted(f"{hashlib.sha256(d).hexdigest()}.age" for d in photos.values())
    for p in blobs.iterdir():  # encrypted: no photo's bytes there
        assert p.read_bytes().startswith(b"age-encryption.org/v1") and all(d not in p.read_bytes() for d in photos.values())
    second = run_node(tmp_path)["offsite"]
    assert (second["photos"], second["photos_uploaded"]) == (3, 0)
    dbs = sorted((tmp_path / "r2" / "oy" / "hub-1" / "db").iterdir())
    assert len(dbs) == 2
    listing = subprocess.run(f"age -d -i {tmp_path / 'key'} {dbs[-1]} | zstd -d -q | tar -t", shell=True, check=True,
                             capture_output=True, text=True).stdout.split()
    assert "snapshot/stray.db" in listing and "etc/murmur.toml" in listing
    assert not [n for n in listing if n.startswith("snapshot/blobs")]  # the photos are only under blobs/
    # one photo leaves the node: still off site for gone_days, then deleted
    del photos[27]
    template(tmp_path, photos)
    third = run_node(tmp_path)["offsite"]
    assert (third["photos"], third["photos_deleted"], third["photos_gone"]) == (2, 0, 1)
    assert len(list(blobs.iterdir())) == 3
    fourth = run_node(tmp_path, gone_days=0)["offsite"]
    assert (fourth["photos_deleted"], fourth["photos_gone"]) == (1, 0)
    assert len(list(blobs.iterdir())) == 2
    # the newest db archive and its photos, back together
    to = tmp_path / "fetched"
    assert cli.main(["--config", path, "backup", "fetch", "hub-1", "--offsite", "--to", str(to)]) == 0
    assert "photos: 2 of 2" in capsys.readouterr().out
    for slot, data in photos.items():
        assert (to / "snapshot" / "blobs" / str(slot)).read_bytes() == data
    assert sorted(p.name for p in to.iterdir()) == ["etc", "snapshot"]
    assert not list(Path("/tmp").glob("oy-offsite-*")), "the temporary credentials are gone"


@needs_tools
def test_a_photo_missing_off_site_is_reported_not_invented(tmp_path, capsys):
    path = setup(tmp_path)
    template(tmp_path, {5: b"x" * 50, 6: b"y" * 60})
    run_node(tmp_path)
    blobs = tmp_path / "r2" / "oy" / "hub-1" / "blobs"
    (blobs / f"{hashlib.sha256(b'x' * 50).hexdigest()}.age").unlink()
    assert cli.main(["--config", path, "backup", "fetch", "hub-1", "--offsite", "--to", str(tmp_path / "f")]) == 0
    assert "photos: 1 of 2 (1 not off site" in capsys.readouterr().out
    # the next backup uploads it again: whatever is missing there (also after the bucket's lifecycle rule) goes up
    again = run_node(tmp_path)["offsite"]
    assert again["photos_uploaded"] == 1 and len(list(blobs.iterdir())) == 2


@needs_tools
def test_offsite_delete_false_keeps_old_db_archives_and_gone_photos(tmp_path):
    setup(tmp_path)
    photos = {13: b"a" * 100, 27: b"b" * 120}
    template(tmp_path, photos)
    first = run_node(tmp_path, offsite_delete=False)["offsite"]
    assert (first["photos_uploaded"], first["photos_deleted"]) == (2, 0)
    db_dir = tmp_path / "r2" / "oy" / "hub-1" / "db"
    blobs = tmp_path / "r2" / "oy" / "hub-1" / "blobs"
    old_db = db_dir / "oy-hub-1-20200101T000000Z.tar.zst.age"
    old_db.write_bytes(b"old")
    gone_blob = blobs / f"{hashlib.sha256(photos.pop(27)).hexdigest()}.age"
    template(tmp_path, photos)
    # Switch off: neither the old db archive nor the gone photo past blob_gone_days is deleted.
    kept = run_node(tmp_path, gone_days=0, offsite_delete=False)["offsite"]
    assert (kept["photos_deleted"], kept["photos_gone"]) == (0, 1)
    assert old_db.exists() and gone_blob.exists() and len(list(blobs.iterdir())) == 2
    # A photo the bucket's lifecycle rule expired while still on the node still goes up again.
    still_blob = blobs / f"{hashlib.sha256(photos[13]).hexdigest()}.age"
    still_blob.unlink()
    reup = run_node(tmp_path, gone_days=0, offsite_delete=False)["offsite"]
    assert (reup["photos_uploaded"], reup["photos_deleted"]) == (1, 0)
    assert old_db.exists() and gone_blob.exists() and still_blob.exists()
    # Default (switch on): both the old db archive and the gone photo past blob_gone_days are deleted.
    default = run_node(tmp_path, gone_days=0)["offsite"]
    assert (default["photos_deleted"], default["photos_gone"]) == (1, 0)
    assert not old_db.exists() and not gone_blob.exists() and len(list(blobs.iterdir())) == 1


@needs_tools
def test_each_run_reports_its_result_for_the_admin_page(tmp_path):
    """`oy report` (the admin page's Problems): ok for the backup and its off-site copy at the end; a run that fails
    reports the step it failed in, and an off-site failure reports the off-site copy too."""
    setup(tmp_path)
    template(tmp_path, {13: b"a" * 100})
    calls = tmp_path / "reports.txt"
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "murmur.toml").write_text('[node]\nid = "hub-1"\n')
    shutil.copy(tmp_path / "pub", etc / "backup.age-recipients")
    stub = tmp_path / "oy"
    stub.write_text(f'#!/bin/bash\nif [ "$1" = report ]; then echo "$2 $3 $4" >> {calls}; exit 0; fi\n'
                    f'[ "$1 $2" = "backup snapshot" ] || exit 2\ncp -a {tmp_path / "template"} "$3"\necho \'{{}}\'\n')
    stub.chmod(0o755)
    env = {"PATH": os.environ["PATH"], "OY_BIN": str(stub), "OY_ETC": str(etc), "OY_USER": "",
           "OY_BACKUP_SPOOL": str(tmp_path / "spool"), "OY_BACKUP_LOCK": str(tmp_path / "lock"),
           "OY_BACKUP_ENV": "/nonexistent", "OY_BACKUP_REMOTE": f"local:{tmp_path / 'out'}",
           "OY_BACKUP_OFFSITE": f":local:{tmp_path / 'r2'}/oy", "OY_BACKUP_MIN_FREE_MB": "0", "RCLONE_CONFIG": "/dev/null"}
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert calls.read_text().splitlines() == ["backup ok --config", "offsite ok --config"]
    calls.unlink()
    db_dir = tmp_path / "r2" / "oy" / "hub-1" / "db"
    db_dir.chmod(0o500)  # the off-site copy cannot be written
    try:
        subprocess.run(["sleep", "1.1"], check=True)  # one name per second
        r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    finally:
        db_dir.chmod(0o700)
    assert r.returncode != 0
    assert calls.read_text().splitlines() == ["backup fail the off-site copy failed", "offsite fail the upload failed"]


@needs_tools
def test_a_report_never_holds_up_a_backup_and_a_setup_failure_is_reported(tmp_path):
    """A hub that does not answer (not even to TERM): the report is killed (OY_BACKUP_REPORT_TIMEOUT, then 5 s), the
    backup is done all the same. A run that fails before it starts (no public key to encrypt to, a lock that cannot be
    opened) reports that too; another backup running is no failure and reports nothing."""
    setup(tmp_path)
    template(tmp_path, {13: b"a" * 100})
    calls = tmp_path / "reports.txt"
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "murmur.toml").write_text('[node]\nid = "hub-1"\n')
    stub = tmp_path / "oy"
    stub.write_text(f'#!/bin/bash\nif [ "$1" = report ]; then echo "$2 $3 $4" >> {calls}; trap "" TERM; sleep 30; exit 0; fi\n'
                    f'[ "$1 $2" = "backup snapshot" ] || exit 2\ncp -a {tmp_path / "template"} "$3"\necho \'{{}}\'\n')
    stub.chmod(0o755)
    env = {"PATH": os.environ["PATH"], "OY_BIN": str(stub), "OY_ETC": str(etc), "OY_USER": "",
           "OY_BACKUP_SPOOL": str(tmp_path / "spool"), "OY_BACKUP_LOCK": str(tmp_path / "lock"),
           "OY_BACKUP_ENV": "/nonexistent", "OY_BACKUP_REMOTE": f"local:{tmp_path / 'out'}",
           "OY_BACKUP_MIN_FREE_MB": "0", "RCLONE_CONFIG": "/dev/null", "OY_BACKUP_REPORT_TIMEOUT": "1"}
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False, timeout=20)
    assert r.returncode == 1 and "no age public key" in r.stderr
    assert calls.read_text().splitlines() == ["backup fail the setup check failed"]
    calls.unlink()
    shutil.copy(tmp_path / "pub", etc / "backup.age-recipients")
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False, timeout=20)
    assert r.returncode == 0, r.stderr
    assert calls.read_text().splitlines() == ["backup ok --config"]
    assert json.loads((tmp_path / "spool" / "last.json").read_text())["name"].startswith("oy-hub-1-")
    calls.unlink()
    with open(tmp_path / "lock", "w") as held:  # another backup runs
        fcntl.flock(held, fcntl.LOCK_EX)
        r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False, timeout=20)
    assert r.returncode == 1 and "another backup is running" in r.stderr
    assert not calls.exists()
    env["OY_BACKUP_LOCK"] = str(tmp_path / "no-such-dir" / "lock")
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False, timeout=20)
    assert r.returncode != 0
    assert calls.read_text().splitlines() == ["backup fail the lock failed"]
