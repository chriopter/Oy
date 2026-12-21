"""oy-deploy backup install|now|status|fetch and restore."""
import shutil
import subprocess

import pytest

from oy_deploy import cli, config, steps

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
remote = "storagebox:oy"
recipients = "RECIPIENTS"
identity = "IDENTITY"
rclone_conf = "RCLONE"
"""


def setup(tmp_path, remote="storagebox:oy"):
    (tmp_path / "pub").write_text("age1examplepublickey\n")
    (tmp_path / "rclone.conf").write_text("[storagebox]\ntype = sftp\n")
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG.replace("RECIPIENTS", str(tmp_path / "pub")).replace("IDENTITY", str(tmp_path / "key"))
                    .replace("RCLONE", str(tmp_path / "rclone.conf")).replace("storagebox:oy", remote))
    return str(path)


def test_a_dev_node_has_its_own_units(tmp_path):
    """The dev hub Oy took over in place beside live (service = "oy-dev"): its backup, admin and restarts are its own."""
    path = setup(tmp_path)
    text = open(path).read().replace('mesh = "192.0.2.10:7400"', 'mesh = "192.0.2.10:7410"\nservice = "oy-dev"\n'
                                     'etc = "/etc/oy-dev"\ndata = "/var/lib/oy-dev"\nrun_as = "yo-dev"\n'
                                     'listen = "127.0.0.1:8090"')
    open(path, "w").write(text)
    s = config.load(path)
    n = s.node("hub-1")
    scripts = "\n".join(st.script + (st.stdin[1] if st.stdin and st.stdin[0] == "text" else "")
                        for st in steps.backup_plan(s, n) + steps.admin_plan([steps.Env(s, n)]) + steps.update_plan(n, "oy", "0" * 64, alone=False))
    assert "oy-dev-backup.timer" in scripts and "After=network-online.target oy-dev.service" in scripts
    assert 'unit = "oy-dev.service"' in scripts and 'data = "/var/lib/oy-dev/murmur"' in scripts
    assert "systemctl restart oy-dev\n" in scripts and "OY_ETC=/etc/oy-dev OY_USER=yo-dev" in scripts
    assert "oy-backup.timer" not in scripts and "oy.service" not in scripts.replace("oy-dev.service", "")


def test_install_sends_only_the_public_key_and_enables_the_timer(tmp_path, capsys):
    path = setup(tmp_path)
    assert cli.main(["--config", path, "backup", "install", "--dry-run"]) == 0
    out = capsys.readouterr().out
    s = config.load(path)
    plan = steps.backup_plan(s, s.node("hub-1"))
    files = [st.stdin[1] for st in plan if st.stdin and st.stdin[0] == "file"]
    assert str(tmp_path / "pub") in files and str(tmp_path / "rclone.conf") in files
    assert str(tmp_path / "key") not in out, "the private key never goes to a node"
    assert "apt-get -o DPkg::Lock::Timeout=900 install -yq age zstd rclone" in out
    assert "/opt/yo/oy-backup" in out and "/etc/yo/backup.age-recipients" in out
    assert "install -D -m 0600 -o root -g root /dev/stdin /etc/yo/rclone.conf" in out
    assert "#   OY_BACKUP_REMOTE='storagebox:oy'" in out and "#   OY_BACKUP_KEEP_DAYS=14" in out and "#   OY_BACKUP_KEEP_HOURS=24" in out
    assert "OnCalendar=hourly" in out and "Persistent=true" in out
    assert "systemctl enable --now oy-backup.timer" in out
    assert "OY_USER=yo" in out and "OY_BACKUP_SPOOL=/var/lib/yo/backup" in out


def test_add_installs_backups_with_backup_configured(tmp_path):
    s = config.load(setup(tmp_path))
    new = config.fill(s, config.Node(id="hub-6", zone="eu", ssh="root@192.0.2.20", mesh="192.0.2.20:7400"), 1)
    plan = steps.add_plan(s, s.node("hub-1"), new, "oy")
    assert [st.title for st in plan][-1] == "oy-backup.timer, enabled"
    assert all(st.node.id == "hub-6" for st in plan if st.phase == "backup")


def test_no_backup_section_is_an_error(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text('[[node]]\nid = "hub-1"\nzone = "eu"\nssh = "root@192.0.2.10"\n')
    with pytest.raises(SystemExit):
        cli.main(["--config", str(path), "backup", "install", "--dry-run"])


def fake_backup(tmp_path):
    b = tmp_path / "restore"
    (b / "etc" / "yo").mkdir(parents=True)
    (b / "snapshot").mkdir()
    for f in ("hub.key", "server.cert", "zk.params", "ohttp.key", "oy.env", "murmur.toml", "hub.toml", "backup.env",
              "rclone.conf", "backup.age-recipients"):
        (b / "etc" / f).write_text(f)
    (b / "etc" / "yo" / "server.cert").write_text("app cert")
    (b / "snapshot" / "app.db").write_text("")
    return b


def test_restore_makes_a_new_first_node_and_never_a_data_dir(tmp_path, capsys):
    path = setup(tmp_path)
    b = fake_backup(tmp_path)
    assert cli.main(["--config", path, "restore", "--backup", str(b), "--ssh", "root@192.0.2.30", "--id", "hub-10",
                     "--zone", "eu", "--dry-run"]) == 0
    out = capsys.readouterr().out
    s = config.load(path)
    n = config.fill(s, config.Node(id="hub-10", zone="eu", ssh="root@192.0.2.30"), 1)
    plan = steps.restore_plan(s, n, b, "snap.tar", "oy")
    titles = [st.title for st in plan]
    for f in ("server.cert", "zk.params", "ohttp.key", "oy.env", "yo/server.cert"):
        assert f"from the backup: {f}" in titles, f
    for f in ("hub.key", "hub.toml", "murmur.toml", "backup.env", "rclone.conf", "backup.age-recipients"):
        assert f"from the backup: {f}" not in titles, f  # the new node's own, or from the config
    assert "install -D -m 0600 -o root -g root /dev/stdin /etc/yo/server.cert" in out
    assert "install -D -m 0640 -o root -g yo /dev/stdin /etc/yo/yo/server.cert" in out
    # a new node: its own id, no seeds, an empty data dir, the snapshot only through export + migrate
    assert 'id = "hub-10"' in out and "#   seeds = []" in out
    assert "exists; a restore makes a new first node from an empty one" in out
    i = out.index("backup export /var/lib/yo/restore/snapshot /var/lib/yo/restore/export")
    assert out.index("migrate --from /var/lib/yo/restore/export/yo-hub.sqlite") > i
    assert not any("node.key" in st.script or "synchronized.db" in st.script for st in plan)
    assert not any("node.key" in st.stdin[1] for st in plan if st.stdin and st.stdin[0] == "file")
    assert titles[-1] == "oy-backup.timer, enabled" and "start" in titles
    # a backup without the hub key, which no hub has any more: the same plan
    (b / "etc" / "hub.key").unlink()
    assert [st.title for st in steps.restore_plan(s, n, b, "snap.tar", "oy")] == titles


def test_restore_refuses_a_directory_that_is_no_backup(tmp_path):
    path = setup(tmp_path)
    with pytest.raises(SystemExit):
        cli.main(["--config", path, "restore", "--backup", str(tmp_path), "--ssh", "root@192.0.2.30", "--id",
                  "hub-10", "--zone", "eu", "--dry-run"])


@pytest.mark.skipif(not all(shutil.which(t) for t in ("rclone", "age", "age-keygen", "zstd")),
                    reason="needs rclone, age and zstd")
def test_fetch_takes_the_latest_and_decrypts_it_here(tmp_path, capsys):
    remote = tmp_path / "remote"
    (remote / "hub-1").mkdir(parents=True)
    path = setup(tmp_path, remote=f":local:{remote}")
    subprocess.run(["age-keygen", "-o", str(tmp_path / "key")], check=True, capture_output=True)
    pub = subprocess.run(["age-keygen", "-y", str(tmp_path / "key")], check=True, capture_output=True, text=True)
    (tmp_path / "pub").write_text(pub.stdout)
    (tmp_path / "rclone.conf").write_text("")
    for stamp, body in (("20261201T010000Z", "old"), ("20261203T020000Z", "new")):
        src = tmp_path / f"src-{body}"
        (src / "snapshot").mkdir(parents=True)
        (src / "etc").mkdir()
        (src / "snapshot" / "manifest.json").write_text(f'{{"which":"{body}"}}')
        (src / "etc" / "server.cert").write_text(body)
        name = remote / "hub-1" / f"oy-hub-1-{stamp}.tar.zst.age"
        subprocess.run(f"tar -C {src} -cf - snapshot etc | zstd -q | age -R {tmp_path / 'pub'} -o {name}",
                       shell=True, check=True)
    out = tmp_path / "fetched"
    assert cli.main(["--config", path, "backup", "fetch", "hub-1", "--to", str(out)]) == 0
    assert (out / "etc" / "server.cert").read_text() == "new"
    assert '"new"' in capsys.readouterr().out
    with pytest.raises(SystemExit):  # never into a directory with something in it
        cli.main(["--config", path, "backup", "fetch", "hub-1", "--to", str(out)])
