#!/usr/bin/env python3
"""Backup round trip: a running Oy node under load, backed up by ops/deploy/backup/oy-backup (snapshot, zstd, age, rclone,
retention), then restored the only way there is: decrypt, `oy backup export`, `oy migrate` into a NEW node (new id,
new key, new mesh) with the keys from the backup, compared row by row with the original, and used by Yo main's CLI.

Usage: roundtrip.py WORKDIR OY_BIN YO_CLI_BIN OY_MURMUR_TOML BACKUP_SCRIPT TOOLS_BIN [REMOTE RCLONE_CONFIG]
  TOOLS_BIN: a directory with age, age-keygen and rclone (zstd and tar from the system).
  REMOTE: an rclone remote path to test against (e.g. "vultr:BUCKET/roundtrip-test", emptied at the end); default a
  local directory in WORKDIR.
One line per check, a JSON summary at the end; exit 1 at the first failed check."""

import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

W, OY, YO, MURMUR_TOML, SCRIPT, TOOLS = (Path(a).resolve() for a in sys.argv[1:7])
REMOTE = sys.argv[7] if len(sys.argv) > 7 else f":local:{W / 'remote'}"
RCLONE_CONFIG = sys.argv[8] if len(sys.argv) > 8 else "/dev/null"
SUMMARY = {"checks": 0}
PATH = f"{TOOLS}:{os.environ.get('PATH', '/usr/bin')}"
JPEG = bytes.fromhex(
    "ffd8ffdb004300080606070605080707070909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837"
    "292c30313434341f27393d38323c2e333432ffc0000b080001000101011100ffc4001f000001050101010101010000000000000000"
    "0102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191"
    "a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a6364"
    "65666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5"
    "c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f00fbd3ffd9")


def step(text):
    print(f"== {text}", flush=True)


def check(ok, what):
    SUMMARY["checks"] += 1
    if not ok:
        print(f"FAILED: {what}", flush=True)
        sys.exit(1)
    print(f"   ok: {what}", flush=True)


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(cmd, env=None, cwd=None, ok=True, input=None, text=True):
    r = subprocess.run([str(c) for c in cmd], env=env, cwd=cwd, capture_output=True, text=text, input=input)
    if ok and r.returncode != 0:
        print(f"command failed ({r.returncode}): {cmd}\n{r.stdout}\n{r.stderr}", flush=True)
        sys.exit(1)
    return r


def wait_http(url, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return True
        except Exception:
            time.sleep(0.2)
    return False


class Keys:
    """A network's keys, made by oy's own tools, in an /etc/yo-like directory."""

    def __init__(self, d):
        self.d = d
        d.mkdir(parents=True)
        tool = lambda *a: run([OY, *a], cwd=d).stdout.strip()
        self.root = tool("trust-root", "new", "root.key")
        tool("trust-root", "server", "root.key", "1", "server.cert")
        self.zk = tool("zk", "new", "zk.params")
        (d / "ohttp-pq.key").write_bytes(os.urandom(32))
        self.ohttp = ",".join((tool("ohttp", "new", "ohttp.key", "1"),
                               tool("ohttp", "public", "ohttp-pq.key", "3", "--mlkem1024")))
        (d / "root.key").rename(W / "root.key")  # the trust root stays offline, never on a node


def node_env(etc):
    return {"YO_SERVER_CERT_FILE": str(etc / "server.cert"),
            "YO_ZK_PARAMS_FILE": str(etc / "zk.params"), "YO_OHTTP_KEY_FILE": str(etc / "ohttp.key"),
            "YO_OHTTP_PQ_KEY_FILE": str(etc / "ohttp-pq.key"),
            "YO_ADMIN_TOKEN": "roundtrip-admin", "PATH": PATH}


class Cli:
    def __init__(self, name, keys, url):
        self.name, self.keys, self.url = name, keys, url
        self.state = W / "clients" / name

    def __call__(self, *args, ok=True):
        env = {"YO_STATE": str(self.state), "YO_HUB": self.url,
               "YO_TRUST_ROOTS": self.keys.root, "YO_ZK_PARAMS": self.keys.zk, "YO_OHTTP_KEYS": self.keys.ohttp,
               "YO_JSON": "1", "HOME": str(W), "PATH": PATH}
        r = run([YO, *args], env=env, ok=False)
        if ok and r.returncode != 0:
            print(f"yo {args} as {self.name}: {r.returncode}\n{r.stdout}\n{r.stderr}", flush=True)
            sys.exit(1)
        out = r.stdout.strip() or r.stderr.strip()
        try:
            return json.loads(out) if out and "\n" not in out else [json.loads(l) for l in out.splitlines() if l]
        except json.JSONDecodeError:
            return out


def murmur_toml(path, ident, peer, data_dir):
    template = MURMUR_TOML.read_text()
    path.write_text(f'[node]\nid = "{ident}"\nzone = "eu"\nlisten = "127.0.0.1:{peer}"\ndata_dir = "{data_dir}"\n'
                    f'key = "node.key"\n\n[cluster]\nmesh = "roundtrip"\noperator_keys = []\nredundancy = 3\nseeds = []\n\n'
                    + template[template.index("\n[tables") + 1:])


PROCS = []


def start(etc, extra, log):
    http_port = port()
    env = {**node_env(etc), "MURMUR_CONFIG": str(etc / "murmur.toml"), "YO_LISTEN": f"127.0.0.1:{http_port}",
           "YO_DB": str(W / "unused.sqlite"), **extra}
    proc = subprocess.Popen([str(OY)], env=env, cwd=etc, stdout=subprocess.DEVNULL, stderr=open(log, "w"))
    PROCS.append(proc)
    return proc, f"http://127.0.0.1:{http_port}"


def stop(proc):
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=60)


def rclone(*args, input=None):
    return run(["rclone", *args], env={"PATH": PATH, "RCLONE_CONFIG": RCLONE_CONFIG}, input=input).stdout


def remote_names(node="hub-1"):
    r = run(["rclone", "lsf", "--files-only", f"{REMOTE}/{node}"], env={"PATH": PATH, "RCLONE_CONFIG": RCLONE_CONFIG},
            ok=False)
    if r.returncode != 0 and "directory not found" in r.stderr:
        return []  # a local remote without the directory yet; an S3 prefix lists empty
    if r.returncode != 0:
        print(f"rclone lsf failed: {r.stderr}", flush=True)
        sys.exit(1)
    return sorted(r.stdout.split())


def backup(etc, spool, remote, recipients, extra=None):
    env = {"PATH": PATH, "OY_BIN": str(OY), "OY_ETC": str(etc), "OY_USER": "", "OY_BACKUP_SPOOL": str(spool),
           "OY_BACKUP_LOCK": str(W / "backup.lock"), "OY_BACKUP_ENV": str(W / "no-backup.env"),
           "OY_BACKUP_REMOTE": remote, "OY_BACKUP_RECIPIENTS": str(recipients),
           "RCLONE_CONFIG": RCLONE_CONFIG, **(extra or {})}
    r = run(["bash", SCRIPT], env=env)
    return json.loads(r.stdout.strip().splitlines()[-1]), r.stdout


FIRST_BUILD = 202612240000


def several_accounts(data, devices):
    """Messages to several accounts, written into the stopped node's stray.db as the hub stores them (db/shared.rs), for no
    app here sends one: three for all of `devices` (hex), of which one has lost its body, and a body no row names. And the
    first build that reads them, as a node with the section writes it. What a restore hands out of them, as `waiting`
    reads it."""
    out = {}
    b64 = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")
    con = sqlite3.connect(data / "stray.db")
    top = max(int(r[0]) for r in con.execute("SELECT id FROM message"))
    now = int(time.time() * 1000)

    def put(table, i, row):
        cols = ",".join(row)
        con.execute(f"INSERT INTO {table}(id,{cols}) VALUES(?{',?' * len(row)})", (str(i), *row.values()))
        con.execute("INSERT INTO records(id,addr,value,blob) VALUES(?1||char(0)||?2,?1||char(0)||?2,'',0)", (table, str(i)))

    for n in range(4):
        body, i = os.urandom(975), top + 100 * (n + 1)
        if n != 2:
            put("group_body", i, {"from_node": "hub-1", "received_at": now, "body": b64(body)})
        for k, device in enumerate(devices if n != 3 else []):
            part = os.urandom(48)
            put("group_message", i + k + 1, {
                "from_node": "hub-1", "to_node": "hub-1", "device": device, "received_at": now + k,
                "least": FIRST_BUILD, "body": str(i), "part": b64(part)})
            if n != 2:
                out[str(i + k + 1)] = (device, b64(b"\x22" + part + body), now + k)
    con.commit()
    con.close()
    return out


def rows(db, table, order, skip=()):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    cols = [r[1] for r in con.execute(f"PRAGMA table_info({table})") if r[1] not in skip]
    data = con.execute(f"SELECT {','.join(cols)} FROM {table} ORDER BY {order}").fetchall()
    con.close()
    return data


def group_send(etc, want, timeout=90):
    """Whether the running node of `etc` comes to say `want` of group sending (`oy status`)."""
    end = time.time() + timeout
    while time.time() < end:
        r = run([OY, "status", "--json"], env={"MURMUR_CONFIG": str(etc / "murmur.toml"), "PATH": PATH}, cwd=etc, ok=False)
        said = (json.loads(r.stdout).get("group_send") or {}).get("says") if r.returncode == 0 else r.stderr
        if said == want:
            return True
        time.sleep(1)
    print(f"   it says {said!r}, not {want!r}", flush=True)
    return False


def restore(name, remote, identity, dest):
    """What the operator does: fetch, decrypt with the key only they have, unpack."""
    dest.mkdir(parents=True)
    rclone("copyto", f"{remote}/hub-1/{name}", str(dest / name))
    plain = subprocess.run(f"age -d -i {identity} {dest / name} | zstd -d -q | tar -x -C {dest}", shell=True,
                           env={"PATH": PATH}, capture_output=True, text=True)
    check(plain.returncode == 0, f"{name}: decrypted with the operator's key and unpacked {plain.stderr.strip()}")
    return dest


SYNCED = (("account", "id"), ("account_key", "key"), ("account_name", "app, kind, value"),
          ("name_reserved", "app, skeleton"), ("account_device", "id"), ("account_device_gone", "id"),
          ("account_prekey", "device_id, kind, id"), ("account_backup", "user_id"),
          ("account_contact_key", "user_id"), ("account_attestation", "user_id"), ("account_storage", "user_id"),
          ("account_profile", "user_id"), ("grp", "id"), ("grp_gone", "id"), ("grp_change", "id"),
          ("account_slot_gone", "user_id, number"),
          ("account_device_removed", "user_id, device_key"), ("account_device_proof", "user_id, device_key"),
          ("support", "id"))


def main():
    if W.exists():
        shutil.rmtree(W)
    W.mkdir(parents=True)
    atexit_kill = lambda: [p.kill() for p in PROCS if p.poll() is None]  # noqa: E731
    import atexit
    atexit.register(atexit_kill)

    step("1. the operator's age key (stays with the operator); the node gets only the public key")
    identity = W / "operator" / "backup-key.txt"
    identity.parent.mkdir()
    run(["age-keygen", "-o", identity], env={"PATH": PATH})
    recipients = W / "etc" / "backup.age-recipients"
    keys = Keys(W / "etc")
    recipients.write_text(run(["age-keygen", "-y", identity], env={"PATH": PATH}).stdout)
    check(recipients.read_text().startswith("age1"), "the node's recipients file is a public key")

    step("2. one Oy node (a new mesh), accounts and data by Yo main's CLI")
    etc = W / "etc"
    murmur_toml(etc / "murmur.toml", "hub-1", port(), str(W / "var" / "murmur"))
    (W / "var").mkdir()
    node, url = start(etc, {"YO_MURMUR_NEW_MESH": "1"}, W / "hub-1.log")
    check(wait_http(url + "/", 120), "hub-1 serves")
    alice, bob, carol = (Cli(n, keys, url) for n in ("alice", "bob", "carol"))
    names = {"alice": "AliceRoundTrip", "bob": "BobRoundTrip", "carol": "CarolRoundTrip"}
    for c in (alice, bob, carol):
        c("signup", names[c.name], "--human")
    for a, b in ((alice, "bob"), (bob, "alice"), (carol, "alice"), (alice, "carol"), (bob, "carol"), (carol, "bob")):
        a("friends", "add", names[b])
    group = alice("groups", "create", "Backup", names["bob"], names["carol"])
    gid = group.get("id") or group.get("group")
    for c in (bob, carol):
        c("sync")
        c("groups", "accept", gid, ok=False)
    photo = W / "photo.jpg"
    photo.write_bytes(JPEG)
    alice("send", names["bob"], "--photo", str(photo))
    alice_key = alice("recovery", "show").get("recovery_key")
    check(bool(alice_key), "alice has a recovery key (her backup record is on the node)")

    step("3. backups while the node is under load (Yos, photos, group Yos from two senders at once)")
    remote, spool = REMOTE, W / "var" / "backup"
    check(not remote_names(), f"{REMOTE}/hub-1 is empty at the start")
    stop_load = threading.Event()
    sent = {"n": 0}

    def load(sender, to, every_photo):
        i = 0
        while not stop_load.is_set():
            i += 1
            if i % every_photo == 0:
                sender("send", to, "--photo", str(photo), ok=False)
            else:
                sender("send", to, ok=False)
            sent["n"] += 1

    # Daemons: a failed check ends the script, and with it the load.
    threads = [threading.Thread(target=load, args=(alice, names["bob"], 5), daemon=True),
               threading.Thread(target=load, args=(carol, f"group:{gid}", 7), daemon=True)]
    for t in threads:
        t.start()
    under_load = []
    for i in range(3):
        time.sleep(2)
        before = sent["n"]
        last, _ = backup(etc, spool, remote, recipients)
        under_load.append(last)
        check(sent["n"] > before, f"backup {i + 1} under load: {last['name']} "
                                  f"({last['snapshot']['messages']} envelopes, {last['snapshot']['blobs']} photos, "
                                  f"{sent['n'] - before} sends during it)")
        time.sleep(1.1)  # one name per second
    stop_load.set()
    for t in threads:
        t.join()
    SUMMARY["sends_under_load"] = sent["n"]

    step("3b. group sending on, and messages to several accounts wait (one without its body, one body without a row)")
    stop(node)
    section = (f'[mail]\nenabled = true\n\n[apps.yo]\nlink = true\nserver_certificate = "{etc / "server.cert"}"\nzk_params = "{etc / "zk.params"}"\n'
               f'[apps.yo.group_send]\nios = {FIRST_BUILD}\nandroid = {FIRST_BUILD}\n')
    (etc / "hub.toml").write_text(section)  # beside its murmur.toml, as on a server
    node, url = start(etc, {"YO_CONFIG": str(etc / "hub.toml")}, W / "hub-1-section.log")
    check(wait_http(url + "/", 120), "hub-1 serves with the section")
    check(group_send(etc, "group sending is on"), "group sending is on")
    stop(node)
    with sqlite3.connect(W / "var" / "murmur" / "app.db") as con:
        readers = [r[0].hex() for r in con.execute(
            "SELECT d.id FROM account_device d JOIN account_name n ON n.user_id=d.user_id "
            "WHERE n.spelling IN (?,?) OR n.value IN (?,?)", (names["bob"], names["carol"]) * 2)]
    check(len(readers) == 2, "bob's and carol's devices")
    shared = several_accounts(W / "var" / "murmur", readers)
    node, url = start(etc, {"YO_CONFIG": str(etc / "hub.toml")}, W / "hub-1-again.log")
    check(wait_http(url + "/", 120), f"hub-1 serves with {len(shared)} of them waiting, and 2 without a body")
    for c in (alice, bob, carol):
        c.url = url

    step("4. retention: hourly for 24 h, then the last of each day for 14 days")
    now = datetime.now(timezone.utc)
    fakes = W / "fakes"
    fakes.mkdir()
    made = []
    for h in range(1, 20 * 24, 5):  # every 5 hours for 20 days
        t = now - timedelta(hours=h)
        f = fakes / f"oy-hub-1-{t:%Y%m%dT%H%M%SZ}.tar.zst.age"
        f.write_bytes(b"old")
        made.append(t)
    (fakes / "unrelated-file").write_bytes(b"keep")
    rclone("copy", str(fakes), f"{REMOTE}/hub-1")
    final, out = backup(etc, spool, remote, recipients)
    left = remote_names()
    kept = [t for t in made if f"oy-hub-1-{t:%Y%m%dT%H%M%SZ}.tar.zst.age" in left]
    recent = [t for t in made if now - t < timedelta(hours=24)]
    check(all(t in kept for t in recent), f"every backup of the last 24 h kept ({len(recent)})")
    old_kept = [t for t in kept if now - t >= timedelta(hours=24)]
    days = [t.strftime("%Y%m%d") for t in old_kept]
    check(len(days) == len(set(days)), "older ones: one per day")
    check(all(now - t < timedelta(days=14) for t in old_kept), "nothing older than 14 days")
    expect_days = {t.strftime("%Y%m%d") for t in made if timedelta(hours=24) <= now - t < timedelta(days=14)}
    expect_days -= {t.strftime("%Y%m%d") for t in recent}
    check(set(days) == expect_days, f"each of those days still has one ({len(days)} days)")
    check(all(u["name"] in left for u in under_load) and final["name"] in left, "the real backups are all kept")
    check("unrelated-file" in left, "files not named like a backup are left alone")
    check(sorted(p.name for p in spool.iterdir()) == sorted(["last.json", final["name"]]),
          "the spool keeps the last backup (encrypted) and last.json, nothing in plain")
    raw = (spool / final["name"]).read_bytes()
    check(raw.startswith(b"age-encryption.org/v1") and b"SQLite format" not in raw, "the file is age-encrypted")

    step("5. the node is stopped (its data is the reference); the backup never contains node state")
    stop(node)
    ref = W / "var" / "murmur"
    got = restore(final["name"], remote, identity, W / "operator" / "restore")
    snap = got / "snapshot"
    names_in = sorted(p.name for p in snap.iterdir())
    check(names_in == ["app.db", "blobs", "local.db", "manifest.json", "restored-from-backup", "stray.db"],
          f"snapshot holds the databases, photos, manifest and marker only: {names_in}")
    check(not list(got.rglob("node.key")) and not list(got.rglob("synchronized.db")),
          "no node.key and no Raft state anywhere in the backup")
    for k in ("server.cert", "zk.params", "ohttp.key", "ohttp-pq.key", "murmur.toml", "backup.age-recipients"):
        check((got / "etc" / k).read_bytes() == (etc / k).read_bytes(), f"etc/{k} in the backup, identical")
    for db in ("app.db", "local.db", "stray.db"):
        r = sqlite3.connect(snap / db).execute("PRAGMA integrity_check").fetchone()[0]
        check(r == "ok", f"{db}: integrity_check ok")

    step("6. a snapshot is no data dir: a node pointed at it refuses to start (exit 78)")
    bad = W / "bad-etc"
    shutil.copytree(got / "etc", bad)
    murmur_toml(bad / "murmur.toml", "hub-1", port(), str(snap))
    proc, _ = start(bad, {}, W / "refused.log")
    code = proc.wait(timeout=60)
    check(code == 78, f"refused for good: exit {code}")

    step("7. restore: oy backup export, then oy migrate into a NEW node (hub-2: new key, new mesh)")
    export = W / "operator" / "export"
    r = run([OY, "backup", "export", snap, export], env={"PATH": PATH})
    exported = json.loads(r.stdout)
    print("   export:", r.stdout.strip(), flush=True)
    new_etc = W / "new-etc"
    shutil.copytree(got / "etc", new_etc)
    murmur_toml(new_etc / "murmur.toml", "hub-2", port(), str(W / "new-var" / "murmur"))
    (W / "new-var").mkdir()
    run([OY, "migrate", "--from", export / "yo-hub.sqlite"],
        env={**node_env(new_etc), "MURMUR_CONFIG": str(new_etc / "murmur.toml")}, cwd=new_etc)
    new = W / "new-var" / "murmur"
    check((new / "node.key").read_bytes() != (ref / "node.key").read_bytes(), "the new node has a key of its own")

    step("8. row by row: the restored node against the original as it stopped")
    def devices(d):
        """account_device as the hub reads it (db.rs): the device's activity from local.device_activity first."""
        con = sqlite3.connect(f"file:{d / 'app.db'}?mode=ro", uri=True)
        con.execute(f"ATTACH 'file:{d / 'local.db'}?mode=ro' AS l")
        return con.execute(
            "SELECT d.id,d.user_id,d.device_key,d.auth_key,d.push_platform,d.push_token,d.created_at,"
            "coalesce(a.last_seen_at,d.last_seen_at),coalesce(a.app,d.app),d.registration_id,d.number,d.prekey_max,"
            "CASE WHEN a.app IS NULL THEN d.version ELSE a.version END,coalesce(a.ohttp_at,d.ohttp_at) "
            "FROM account_device d LEFT JOIN l.device_activity a ON a.id=d.id ORDER BY d.id").fetchall()

    a, b = devices(ref), devices(new)
    check(len(a) > 0 and a == b, f"account_device as the hub reads it (with the device activity): {len(a)} identical")
    for table, order in SYNCED:
        if table == "account_device":
            continue
        a = rows(ref / "app.db", table, order, skip=("home_node",))
        b = rows(new / "app.db", table, order, skip=("home_node",))
        check(a == b, f"{table}: {len(a)} rows identical")
    homes = {r[0] for r in sqlite3.connect(new / "app.db").execute("SELECT DISTINCT home_node FROM account_device")}
    check(homes == {"hub-2"}, f"every device's home is the new node: {homes}")
    for table, order in (("diag", "id"),):
        check(rows(ref / "local.db", table, order) == rows(new / "local.db", table, order), f"{table}: identical")
    msg = lambda d: sorted((r[0], r[1], r[2].rstrip("="), r[3]) for r in sqlite3.connect(d / "stray.db").execute(  # noqa
        "SELECT m.id, m.device, m.envelope, m.received_at FROM message m JOIN records r "
        "ON r.id='message'||char(0)||m.id WHERE r.deleted IS NULL"))
    a, b = msg(ref), msg(new)
    check(len(a) > 0 and sorted(a + [(i, *rest) for i, rest in shared.items()]) == b,
          f"message: {len(a)} waiting envelopes identical (id, device, bytes, time), and {len(shared)} of messages to "
          "several accounts, whole")
    check(exported["messages"] == len(b) and exported["skipped"] >= 2, "counted, those without a body as skipped")
    con = sqlite3.connect(new / "app.db")
    builds = con.execute("SELECT app, platform, node, build FROM group_first_build ORDER BY platform").fetchall()
    con.close()
    check(builds == [("yo", p, "hub-2", FIRST_BUILD) for p in ("android", "ios")], f"the first builds that read them: {builds}")

    def blobs(d):
        con = sqlite3.connect(d / "stray.db")
        out = {}
        for key, slot, user, size, rec, at, done in con.execute(
                "SELECT b.id, r.slot, b.user_id, b.size, b.recipients, b.created_at, "
                "(SELECT count(*) FROM blob_done x WHERE x.blob_id=b.id) FROM message_blob b JOIN records r "
                "ON r.id='message_blob'||char(0)||b.id WHERE r.blob=1 AND r.deleted IS NULL"):
            if rec - done > 0:
                out[key] = (user, size, rec - done, at, hashlib.sha256((d / "blobs" / str(slot)).read_bytes()).hexdigest())
        return out

    a, b = blobs(ref), blobs(new)
    check(len(a) > 0 and a == b, f"message_blob: {len(a)} photos identical (meta, fetches left, file sha256)")
    SUMMARY["restored"] = exported

    step("9. the restored node serves the apps as before (Yo main's CLI, same keys)")
    # Its hub.toml came with the backup, and a node reads the one beside its murmur.toml: first without the section.
    section = new_etc / "hub.toml"
    whole = section.read_text().replace(str(etc), str(new_etc))
    section.write_text(whole[:whole.index("[apps.yo.group_send]")])
    node2, url2 = start(new_etc, {"YO_CONFIG": str(section)}, W / "hub-2.log")
    check(wait_http(url2 + "/", 120), "hub-2 serves")
    for c in (alice, bob, carol):
        c.url = url2
    events = bob("sync", "--wait", "5")
    text = json.dumps(events)
    check('"photo"' in text, "bob gets the photos that waited in his inbox")
    carol("sync", "--wait", "5")
    left = {r[0] for r in msg(new)}
    check(set(shared) <= left, "the messages to several accounts still wait: this app does not say that it reads them")
    check(group_send(new_etc, "group sending is off: no app here has the section"),
          "without the section: off, not that it never was")
    bob("send", names["alice"])
    got_alice = alice("sync", "--wait", "5")
    got_alice = got_alice if isinstance(got_alice, list) else [got_alice]
    check(any(e.get("type") == "message" for e in got_alice if isinstance(e, dict)), "a new Yo after the restore")
    alice("send", names["bob"], "--photo", str(photo))
    check('"photo"' in json.dumps(bob("sync", "--wait", "5")), "a new photo after the restore")
    again = Cli("alice-again", keys, url2)
    r = again("signin", "--recovery-key", alice_key, ok=False)
    check("AliceRoundTrip" in json.dumps(r), f"alice signs in with her recovery key: {json.dumps(r)[:160]}")
    stop(node2)
    section.write_text(whole)
    node2, url2 = start(new_etc, {"YO_CONFIG": str(section)}, W / "hub-2-section.log")
    check(wait_http(url2 + "/", 120), "hub-2 serves with the section")
    check(group_send(new_etc, "group sending is on"), "group sending comes on by itself")
    check(set(shared) <= {r[0] for r in msg(new)}, "and they wait still")
    stop(node2)

    step("10. every backup taken under load restores too")
    for i, last in enumerate(under_load):
        d = restore(last["name"], remote, identity, W / "operator" / f"load-{i}")
        e = W / "operator" / f"load-{i}-export"
        r = run([OY, "backup", "export", d / "snapshot", e], env={"PATH": PATH})
        m = W / f"load-{i}-etc"
        shutil.copytree(d / "etc", m)
        murmur_toml(m / "murmur.toml", f"hub-{10 + i}", port(), str(W / f"load-{i}-var" / "murmur"))
        (W / f"load-{i}-var").mkdir()
        run([OY, "migrate", "--from", e / "yo-hub.sqlite"], env={**node_env(m), "MURMUR_CONFIG": str(m / "murmur.toml")},
            cwd=m)
        check(True, f"under-load backup {i + 1}: exported {r.stdout.strip()} and migrated")
    if len(sys.argv) > 7:
        rclone("purge", f"{REMOTE}/hub-1")
        check(not remote_names(), f"the test's objects deleted from {REMOTE}")
    print(json.dumps(SUMMARY), flush=True)


if __name__ == "__main__":
    main()
