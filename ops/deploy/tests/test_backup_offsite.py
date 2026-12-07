"""[backup] offsite: the mesh's synced state only (app.db and etc; no photos, no envelopes), from the node that leads
the mesh, the others skip; `backup fetch --offsite` brings the newest back for a restore."""
import datetime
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
    assert "#   OY_BACKUP_OFFSITE='r2:yo-backups/oy'" in out and "BLOB_GONE" not in out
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
    """A snapshot as `oy backup snapshot` writes one: app.db, stray.db (records, message_blob), local.db, blobs/<slot>,
    the manifest and the marker."""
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
    (t / "restored-from-backup").write_text("never a data dir\n")
    return t


def stub_oy(tmp_path, role="leader", calls=None, report_extra=""):
    """`oy`: `backup snapshot` copies the template, `backup synced` its app.db, manifest and marker (the real one also
    leaves out the one-time prekeys: server/src/backup.rs), `status --json` says the role ("" for a hub that does not
    answer), `report` writes its words to `calls`."""
    stub = tmp_path / "oy"
    report = (f'if [ "$1" = report ]; then echo "$2 $3 $4" >> {calls}; {report_extra}exit 0; fi\n' if calls else
              'if [ "$1" = report ]; then exit 0; fi\n')
    status = (f'if [ "$1 $2" = "status --json" ]; then echo \'{{"role":"{role}","lag":0}}\'; exit 0; fi\n' if role else
              'if [ "$1" = status ]; then echo "no hub here" >&2; exit 1; fi\n')
    synced = ('if [ "$1 $2" = "backup synced" ]; then mkdir -p "$4" && cp "$3/app.db" "$3/manifest.json" '
              '"$3/restored-from-backup" "$4/" && echo \'{"accounts":1,"one_time_prekeys":0}\'; exit 0; fi\n')
    stub.write_text(f'#!/bin/bash\n{report}{status}{synced}[ "$1 $2" = "backup snapshot" ] || exit 2\n'
                    f'cp -a {tmp_path / "template"} "$3"\necho \'{{"node":"hub-1"}}\'\n')
    stub.chmod(0o755)
    return stub


def node_env(tmp_path, node="hub-1", offsite_delete=None, **extra):
    etc = tmp_path / f"etc-{node}"
    etc.mkdir(exist_ok=True)
    (etc / "murmur.toml").write_text(f'[node]\nid = "{node}"\n')
    shutil.copy(tmp_path / "pub", etc / "backup.age-recipients")
    env = {"PATH": os.environ["PATH"], "OY_BIN": str(tmp_path / "oy"), "OY_ETC": str(etc), "OY_USER": "",
           "OY_BACKUP_SPOOL": str(tmp_path / f"spool-{node}"), "OY_BACKUP_LOCK": str(tmp_path / f"lock-{node}"),
           "OY_BACKUP_ENV": "/nonexistent", "OY_BACKUP_REMOTE": f"local:{tmp_path / 'out' / node}",
           "OY_BACKUP_OFFSITE": f":local:{tmp_path / 'r2'}/oy", "OY_BACKUP_MIN_FREE_MB": "0",
           "RCLONE_CONFIG": "/dev/null", **extra}
    if offsite_delete is not None:
        env["OY_BACKUP_OFFSITE_DELETE"] = "1" if offsite_delete else "0"
    return env


def run_node(tmp_path, node="hub-1", role="leader", offsite_delete=None):
    stub_oy(tmp_path, role)
    r = subprocess.run(["bash", str(SCRIPT)], env=node_env(tmp_path, node, offsite_delete), capture_output=True,
                       text=True, check=False)
    assert r.returncode == 0, r.stderr
    subprocess.run(["sleep", "1.1"], check=True)  # one name per second
    return json.loads(r.stdout.strip().splitlines()[-1])


def listing(tmp_path, archive):
    return subprocess.run(f"age -d -i {tmp_path / 'key'} {archive} | zstd -d -q | tar -t", shell=True, check=True,
                          capture_output=True, text=True).stdout.split()


@needs_tools
def test_the_leader_uploads_the_synced_state_only_and_a_fetch_restores_it(tmp_path, capsys):
    path = setup(tmp_path)
    photos = {13: os.urandom(3000), 27: os.urandom(5000)}
    template(tmp_path, photos)
    first = run_node(tmp_path)
    assert first["offsite"]["role"] == "leader" and first["offsite"]["name"].startswith("oy-synced-")
    assert first["offsite"]["synced"] == {"accounts": 1, "one_time_prekeys": 0}
    # The node's own backup (pulled by the operator) is whole: photos and envelopes in it.
    whole = listing(tmp_path, next((tmp_path / "out" / "hub-1").iterdir()))
    assert "snapshot/stray.db" in whole and "snapshot/blobs/13" in whole
    run_node(tmp_path)
    synced = tmp_path / "r2" / "oy" / "synced"
    archives = sorted(synced.iterdir())
    assert len(archives) == 2 and sorted(p.name for p in (tmp_path / "r2" / "oy").iterdir()) == ["synced"]
    names = listing(tmp_path, archives[-1])
    assert {"snapshot/app.db", "snapshot/manifest.json", "snapshot/restored-from-backup", "etc/murmur.toml"} <= set(names)
    assert not [n for n in names if n.startswith(("snapshot/stray.db", "snapshot/local.db", "snapshot/blobs"))]
    for p in archives:  # encrypted: no photo's bytes there
        assert p.read_bytes().startswith(b"age-encryption.org/v1") and all(d not in p.read_bytes() for d in photos.values())
    # The mesh's newest, whoever wrote it, back here: etc/ and snapshot/app.db, what `restore --backup` takes.
    to = tmp_path / "fetched"
    assert cli.main(["--config", path, "backup", "fetch", "--offsite", "--to", str(to)]) == 0
    assert "synced state only" in capsys.readouterr().out
    assert sorted(p.name for p in to.iterdir()) == ["etc", "snapshot"]
    assert (to / "snapshot" / "app.db").read_bytes() == (tmp_path / "template" / "app.db").read_bytes()
    assert not (to / "snapshot" / "stray.db").exists()
    assert not list(Path("/tmp").glob("oy-offsite-*")), "the temporary credentials are gone"
    # A node id is not taken: the off-site copy is the mesh's.
    with pytest.raises(SystemExit):
        cli.main(["--config", path, "backup", "fetch", "hub-1", "--offsite", "--to", str(tmp_path / "f2")])


@needs_tools
def test_a_node_that_does_not_lead_skips_and_keeps_its_last_upload(tmp_path):
    setup(tmp_path)
    template(tmp_path, {5: b"x" * 50})
    led = run_node(tmp_path, "hub-1")["offsite"]
    skipped = run_node(tmp_path, "hub-1", role="follower")["offsite"]
    assert skipped["skipped"] == "follower" and "name" not in skipped
    assert skipped["last_upload"]["name"] == led["name"]
    other = run_node(tmp_path, "hub-2", role="learner")["offsite"]
    assert other["skipped"] == "learner" and other["last_upload"] is None
    assert len(list((tmp_path / "r2" / "oy" / "synced").iterdir())) == 1
    # A new leader uploads beside the old one's archives; the names sort by time whichever node wrote them.
    run_node(tmp_path, "hub-2")
    names = sorted(p.name for p in (tmp_path / "r2" / "oy" / "synced").iterdir())
    assert len(names) == 2 and names[-1].endswith("-hub-2.tar.zst.age")


@needs_tools
def test_offsite_delete_false_keeps_old_archives_and_the_default_keeps_the_retention(tmp_path):
    setup(tmp_path)
    template(tmp_path, {13: b"a" * 100})
    synced = tmp_path / "r2" / "oy" / "synced"
    run_node(tmp_path, offsite_delete=False)
    old = synced / "oy-synced-20200101T000000Z-hub-9.tar.zst.age"  # an old leader's, years ago
    old.write_bytes(b"old")
    run_node(tmp_path, "hub-1", offsite_delete=False)
    assert old.exists() and len(list(synced.iterdir())) == 3
    run_node(tmp_path, "hub-1")  # default: retention over the mesh's archives, whichever node wrote them
    assert not old.exists() and len(list(synced.iterdir())) == 3


@needs_tools
def test_each_run_reports_its_result_for_the_admin_page(tmp_path):
    """`oy report` (the admin page's Problems): ok for the backup and its off-site copy at the end, a skip from a node
    that does not lead; a run that fails reports the step it failed in, and an off-site failure the off-site copy too,
    also when the node's role cannot be read."""
    setup(tmp_path)
    template(tmp_path, {13: b"a" * 100})
    calls = tmp_path / "reports.txt"
    env = node_env(tmp_path)

    def run(role):
        stub_oy(tmp_path, role, calls)
        subprocess.run(["sleep", "1.1"], check=True)  # one name per second
        return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)

    r = run("leader")
    assert r.returncode == 0, r.stderr
    assert calls.read_text().splitlines() == ["backup ok --config", "offsite ok --config"]
    calls.unlink()
    r = run("follower")
    assert r.returncode == 0, r.stderr
    assert calls.read_text().splitlines() == ["backup ok --config", "offsite skip follower"]
    calls.unlink()
    synced = tmp_path / "r2" / "oy" / "synced"
    synced.chmod(0o500)  # the off-site copy cannot be written
    try:
        r = run("leader")
    finally:
        synced.chmod(0o700)
    assert r.returncode != 0
    assert calls.read_text().splitlines() == ["backup fail the off-site copy failed", "offsite fail the upload failed"]
    calls.unlink()
    r = run("")  # the hub does not say its role
    assert r.returncode != 0
    assert calls.read_text().splitlines() == ["backup fail the off-site copy failed", "offsite fail the role check failed"]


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


def test_an_older_config_with_blob_gone_days_still_loads(tmp_path):
    (tmp_path / "pub").write_text("age1examplepublickey\n")
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("PUB", str(tmp_path / "pub")).replace("KEY", str(tmp_path / "key"))
                    .replace("OFFSITE", "r2:yo-backups/oy") + "blob_gone_days = 7\n")
    s = config.load(str(path))
    assert "BLOB_GONE" not in s.backup.env(s.node("hub-1"))


TWO = """
tailscale = false
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
[[node]]
id = "hub-1"
zone = "eu"
ssh = "local"
data = "DATA/hub-1"
[[node]]
id = "hub-2"
zone = "us"
ssh = "local"
data = "DATA/hub-2"
[backup]
remote = ":local:DATA/remote"
recipients = "DATA/pub"
offsite = "r2:yo-backups/oy"
offsite_conf_command = ["true"]
"""


def test_status_checks_the_mesh_s_upload_whoever_made_it(tmp_path, capsys):
    """`backup status hub-1` for a node that does not lead: the mesh's newest upload is the other node's."""
    (tmp_path / "pub").write_text("age1examplepublickey\n")
    path = tmp_path / "two.toml"
    path.write_text(TWO.replace("DATA", str(tmp_path)))
    now = datetime.datetime.now(datetime.UTC)
    hour = f"{now - datetime.timedelta(minutes=30):%Y%m%dT%H%M%SZ}"
    old = f"{now - datetime.timedelta(hours=30):%Y%m%dT%H%M%SZ}"

    def last(node, offsite):
        d = tmp_path / node / "backup"
        d.mkdir(parents=True, exist_ok=True)
        (d / "last.json").write_text(json.dumps({"name": f"oy-{node}-{hour}.tar.zst.age", "at": hour, "bytes": 1,
                                                 "remote": "x", "offsite": offsite}))

    last("hub-1", {"skipped": "follower", "role": "follower", "last_upload": None})
    last("hub-2", {"name": f"oy-synced-{hour}-hub-2.tar.zst.age", "role": "leader", "bytes": 1,
                   "last_upload": {"name": f"oy-synced-{hour}-hub-2.tar.zst.age", "at": hour}})
    assert cli.main(["--config", str(path), "backup", "status", "hub-1"]) == 0
    assert "skipped (follower)" in capsys.readouterr().out
    # The leader's last upload a day ago, the follower never: the mesh's copy is stale.
    last("hub-2", {"skipped": "follower", "role": "follower",
                   "last_upload": {"name": f"oy-synced-{old}-hub-2.tar.zst.age", "at": old}})
    assert cli.main(["--config", str(path), "backup", "status", "hub-1"]) == 1
    assert "STALE  newest upload: 30.0 h ago" in capsys.readouterr().out
