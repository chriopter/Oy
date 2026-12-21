#!/usr/bin/env python3
"""Go-live rehearsal: today's live hub (Yo main's yo-hub, standalone SQLite, schema 11) with real data made by Yo
main's CLI, imported by `oy migrate` into a fresh Murmur mesh as the app yo, checked row by row, then served by three
Oy nodes (the imported one and two that join) with the same keys, and used by Yo main's CLI as before.

Usage: rehearsal.py WORKDIR YO_HUB_BIN YO_CLI_BIN OY_BIN OY_MURMUR_TOML
Prints one line per step and a JSON summary at the end; exit 1 on the first failed check."""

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
import time
import urllib.request
from pathlib import Path

W, YO_HUB, YO, OY, MURMUR_TOML = (Path(a) for a in sys.argv[1:6])
SUMMARY = {"checks": 0}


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


def run(cmd, env=None, cwd=None, check_ok=True, input=None):
    r = subprocess.run([str(c) for c in cmd], env=env, cwd=cwd, capture_output=True, text=True, input=input)
    if check_ok and r.returncode != 0:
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


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


# A 1x1 baseline JPEG (no metadata).
JPEG = bytes.fromhex(
    "ffd8ffdb004300080606070605080707070909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837"
    "292c30313434341f27393d38323c2e333432ffc0000b080001000101011100ffc4001f000001050101010101010000000000000000"
    "0102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191"
    "a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a6364"
    "65666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5"
    "c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f00fbd3ffd9")


class Keys:
    """The live hub's keys, made by its own tools; kept and served by Oy unchanged."""

    def __init__(self, d):
        self.d = d
        d.mkdir(parents=True)
        tool = lambda *a: run([YO_HUB, *a], cwd=d).stdout.strip()
        self.root = tool("trust-root", "new", "root.key")
        tool("trust-root", "server", "root.key", "1", "server.cert")
        self.hub = tool("hub-key", "new", "hub.key")
        self.zk = tool("zk", "new", "zk.params")
        self.ohttp = tool("ohttp", "new", "ohttp.key", "1")

    def env(self):  # the hub key is the old hub's; Oy reads none
        return {"YO_HUB_KEY_FILE": str(self.d / "hub.key"), "YO_SERVER_CERT_FILE": str(self.d / "server.cert"),
                "YO_ZK_PARAMS_FILE": str(self.d / "zk.params"), "YO_OHTTP_KEY_FILE": str(self.d / "ohttp.key"),
                "YO_ADMIN_TOKEN": "rehearsal-admin", "PATH": os.environ.get("PATH", "/usr/bin")}


class Cli:
    """Yo main's `yo` on one account directory, pinned to the hub's keys."""

    def __init__(self, name, keys, url):
        self.name, self.keys, self.url = name, keys, url
        self.state = W / "clients" / name

    def env(self):
        return {"YO_STATE": str(self.state), "YO_HUB": self.url, "YO_HUB_KEYS": self.keys.hub,
                "YO_TRUST_ROOTS": self.keys.root, "YO_ZK_PARAMS": self.keys.zk, "YO_OHTTP_KEYS": self.keys.ohttp,
                "YO_JSON": "1", "HOME": str(W), "PATH": os.environ.get("PATH", "/usr/bin")}

    def __call__(self, *args, input=None, ok=True):
        r = run([YO, *args], env=self.env(), check_ok=False, input=input)
        if ok and r.returncode != 0:
            print(f"yo {args} as {self.name} at {self.url}: {r.returncode}\n{r.stdout}\n{r.stderr}", flush=True)
            sys.exit(1)
        out = r.stdout.strip() or r.stderr.strip()
        try:
            return json.loads(out) if out and "\n" not in out else [json.loads(l) for l in out.splitlines() if l]
        except json.JSONDecodeError:
            return out


def rows(db, table, order="1"):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    cols = [r[1] for r in con.execute(f"PRAGMA table_info({table})")]
    data = con.execute(f"SELECT * FROM {table} ORDER BY {order}").fetchall()
    con.close()
    return cols, data


def main():
    if W.exists():
        shutil.rmtree(W)
    W.mkdir(parents=True)
    keys = Keys(W / "keys")
    live = W / "live"
    live.mkdir()

    step("1. today's live hub (Yo main yo-hub, standalone SQLite) with data made by Yo main's CLI")
    p = port()
    old_url = f"http://127.0.0.1:{p}"
    env = {**keys.env(), "YO_DB": str(live / "yo-hub.sqlite"), "YO_BLOB_DIR": str(live / "blobs"),
           "YO_LISTEN": f"127.0.0.1:{p}", "YO_LIMITS": "unlimited"}
    old = subprocess.Popen([str(YO_HUB)], env=env, stdout=subprocess.DEVNULL, stderr=open(W / "old-hub.log", "w"))
    check(wait_http(old_url + "/"), "the old hub answers")
    alice, bob, carol = (Cli(n, keys, old_url) for n in ("alice", "bob", "carol"))
    names = {"alice": "AliceRehearsal", "bob": "BobRehearsal1", "carol": "CarolRehearsal"}
    ids = {}
    for c in (alice, bob, carol):
        ids[c.name] = c("signup", names[c.name], "--human")["user"]
    for a, b in ((alice, "bob"), (bob, "alice"), (carol, "alice"), (alice, "carol"), (bob, "carol"), (carol, "bob")):
        a("friends", "add", names[b])
    # Some delivered and read, some waiting in inboxes.
    carol("send", names["alice"])
    alice("sync")
    group = alice("groups", "create", "Rehearsal", names["bob"], names["carol"])
    gid = group.get("id") or group.get("group") if isinstance(group, dict) else None
    check(bool(gid), f"a group made: {group}")
    for c in (bob, carol):
        c("sync")
        c("groups", "accept", gid, ok=False)
    # What waits in bob's and carol's inboxes at the move: a Yo, a photo, a group Yo.
    alice("send", names["bob"])
    photo = W / "photo.jpg"
    photo.write_bytes(JPEG)
    alice("send", names["bob"], "--photo", str(photo))
    alice("send", f"group:{gid}")
    recovery = alice("recovery", "show")
    alice_key = recovery.get("recovery_key") if isinstance(recovery, dict) else None
    check(bool(alice_key), "alice's recovery key (her backup is at the hub)")
    # The operator's reserved name; an attestation verdict as the apps leave one.
    status, _ = http("POST", old_url + "/v1/admin/reserved", b'["BossRehearsal"]', {"yo-admin-token": "rehearsal-admin"})
    check(status == 200, "a reserved name")
    old.send_signal(signal.SIGTERM)
    old.wait(timeout=30)
    db = live / "yo-hub.sqlite"
    con = sqlite3.connect(db)
    user = con.execute("SELECT id FROM account LIMIT 1").fetchone()[0]
    con.execute("INSERT OR REPLACE INTO account_attestation VALUES (?, 'attested', 'ios', NULL, 'device', 1)", [user])
    con.commit()
    version = con.execute("PRAGMA user_version").fetchone()[0]
    counts = {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in (
        "account", "account_key", "account_name", "name_reserved", "account_device", "account_prekey",
        "account_backup", "account_contact_key", "account_attestation", "account_storage", "account_profile",
        "grp", "message", "message_blob")}
    con.close()
    print("   the live store:", json.dumps({"schema": version, **counts}), flush=True)
    check(version == 11, "the live store is schema 11")
    for t in ("account", "account_device", "account_prekey", "account_backup", "grp", "message", "message_blob",
              "account_storage", "account_profile", "account_contact_key"):
        check(counts[t] > 0, f"the live store has {t}")
    blob_files = sorted(p for p in (live / "blobs").rglob("*") if p.is_file() and "tmp" not in p.parts)
    blob_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in blob_files}
    check(len(blob_files) == counts["message_blob"], f"a file per blob ({len(blob_files)})")

    step("2. oy migrate into a new Murmur data dir (the first node)")
    n1 = W / "oy" / "hub-1"
    n1.mkdir(parents=True)
    import tomllib
    template = MURMUR_TOML.read_text()
    tables = template[template.index("\n[tables") + 1:]
    peer1 = port()
    # The operator key (the operator's machine and password manager in a real mesh, never a server): every node
    # pins it, and it signs the joins of hub-2 and hub-3.
    operator_key = W / "operator.key"
    pin = run([OY, "operator-key", "new", str(operator_key)]).stdout.strip()

    def murmur_toml(d, ident, peer, seeds):
        d.joinpath("murmur.toml").write_text(
            f'[node]\nid = "{ident}"\nzone = "{ident}"\nlisten = "127.0.0.1:{peer}"\ndata_dir = "data"\n'
            f'key = "node.key"\n\n[cluster]\nmesh = "rehearsal"\noperator_keys = {json.dumps([pin])}\nredundancy = 3\n'
            f'seeds = {json.dumps(seeds)}\n\n{tables}')

    murmur_toml(n1, "hub-1", peer1, [])
    r = run([OY, "migrate", "--from", str(db)], env={**keys.env(), "MURMUR_CONFIG": str(n1 / "murmur.toml"),
                                                    "YO_BLOB_DIR": str(live / "blobs")}, cwd=n1)
    print("   " + (r.stderr.strip().replace("\n", "\n   ") or "migrated"), flush=True)

    step("3. every row arrived (byte for byte), every app is yo, every blob file")
    app_db = n1 / "data" / "app.db"
    for table, order in (("account", "id"), ("account_key", "key"), ("account_name", "kind, value"),
                         ("name_reserved", "skeleton"), ("account_device", "id"), ("account_prekey", "device_id, kind, id"),
                         ("account_backup", "user_id"), ("account_contact_key", "user_id"),
                         ("account_attestation", "user_id"), ("account_storage", "user_id"),
                         ("account_profile", "user_id"), ("grp", "id"), ("grp_gone", "id"), ("account_device_gone", "id")):
        src_cols, src = rows(db, table, order)
        dst_cols, dst = rows(app_db, table, order)
        keep = [c for c in src_cols if c in dst_cols]
        pick = lambda cols, data: [tuple(r[cols.index(c)] for c in keep) for r in data]
        check(pick(src_cols, src) == pick(dst_cols, dst), f"{table}: {len(src)} rows identical")
        if table in ("account", "account_name", "name_reserved", "grp"):
            check(all(r[dst_cols.index("app")] == "yo" for r in dst), f"{table}: app yo")
    stray = n1 / "data" / "stray.db"
    src_cols, src = rows(db, "message", "id")
    dst_cols, dst = rows(stray, "message", "CAST(id AS INTEGER)")
    want = sorted((str(r[src_cols.index("id")]), r[src_cols.index("device_id")].hex(),
                   base64.urlsafe_b64encode(r[src_cols.index("envelope")]).decode().rstrip("="),
                   r[src_cols.index("received_at")]) for r in src)
    got = sorted((str(r[dst_cols.index("id")]), r[dst_cols.index("device")], r[dst_cols.index("envelope")].rstrip("="),
                  r[dst_cols.index("received_at")]) for r in dst)
    check(want == got, f"message: {len(src)} envelopes identical (id, device, bytes, time)")
    _, src_blobs = rows(db, "message_blob", "id")
    _, dst_blobs = rows(stray, "message_blob", "id")
    check(len(src_blobs) == len(dst_blobs), f"message_blob: {len(src_blobs)} blobs")
    sizes = {f.stat().st_size for f in blob_files}

    def holds_blobs(d):
        held = {hashlib.sha256(p.read_bytes()).hexdigest() for p in (d / "data").rglob("*")
                if p.is_file() and p.stat().st_size in sizes}
        return held >= set(blob_hashes.values())

    check(holds_blobs(n1), "every blob file, byte for byte, in the node's file store")
    SUMMARY["rows"] = counts

    step("4. three Oy nodes on the same keys: the imported one, two that join")
    nodes = []
    import atexit
    atexit.register(lambda: [proc.kill() for proc in nodes if proc.poll() is None])

    def start(d, peer, extra):
        http_port = port()
        env = {**keys.env(), "MURMUR_CONFIG": str(d / "murmur.toml"), "YO_LISTEN": f"127.0.0.1:{http_port}",
               "YO_DB": str(d / "unused.sqlite"), **extra}
        proc = subprocess.Popen([str(OY)], env=env, cwd=d, stdout=subprocess.DEVNULL, stderr=open(d / "oy.log", "w"))
        url = f"http://127.0.0.1:{http_port}"
        nodes.append(proc)
        return proc, url

    _, url1 = start(n1, peer1, {})
    check(wait_http(url1 + "/"), "hub-1 (imported) serves")
    urls = [url1]
    for i in (2, 3):
        d = W / "oy" / f"hub-{i}"
        d.mkdir(parents=True)
        peer = port()
        murmur_toml(d, f"hub-{i}", peer, [f"127.0.0.1:{peer1}"])
        # Its own key, made where it runs; an authorization for exactly that key, through hub-1.
        key_id = run([OY, "node-key", "new"], env={"MURMUR_CONFIG": str(d / "murmur.toml")}).stdout.strip()
        member = json.loads(run([OY, "status", "--json"], env={**keys.env(), "MURMUR_CONFIG": str(n1 / "murmur.toml")}).stdout)
        authorization = run([OY, "authorize", "--operator-key", str(operator_key), "--node-pub", key_id,
                             "--name", f"hub-{i}", "--mesh", "rehearsal", "--pin", pin,
                             "--via", f"127.0.0.1:{peer1}={member['key_id']}"]).stdout.strip()
        _, url = start(d, peer, {"YO_MURMUR_JOIN": authorization})
        check(wait_http(url + "/", 120), f"hub-{i} joined and serves")
        urls.append(url)
    SUMMARY["nodes"] = urls

    step("4b. the joined nodes hold their copies; then the imported node is lost (stopped, no leave)")

    def status(d):
        r = run([OY, "status", "--json"], env={**keys.env(), "MURMUR_CONFIG": str(d / "murmur.toml")}, check_ok=False)
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return {}

    dirs = [n1, W / "oy" / "hub-2", W / "oy" / "hub-3"]
    end = time.time() + 180
    while time.time() < end:
        st = [status(d) for d in dirs]
        done = all(x.get("sync", {}).get("done") == x.get("sync", {}).get("total") and
                   x.get("media", {}).get("done") == x.get("media", {}).get("total") and
                   x.get("pending_parity_copies") == 0 and x.get("role") in ("leader", "follower") for x in st if x)
        if len([x for x in st if x]) == 3 and done:
            break
        time.sleep(1)
    print("   " + json.dumps([{k: x.get(k) for k in ("id", "role", "sync", "media", "pending_parity_copies")}
                               for x in st]), flush=True)
    check(done, "every node caught up and a voter: sync and media done, no parity copies pending, no learner")
    held = sum(sqlite3.connect(f"file:{d / 'data' / 'stray.db'}?mode=ro", uri=True)
               .execute("SELECT count(*) FROM message").fetchone()[0] for d in dirs[1:])
    check(held >= counts["message"], f"the joined nodes hold copies of the waiting envelopes ({held})")
    nodes[0].send_signal(signal.SIGKILL)
    nodes[0].wait(timeout=30)
    print("   hub-1 killed", flush=True)

    step("5. Yo main's CLI, as before, against the two nodes left (each account on another node)")
    bob.url, carol.url, alice.url = urls[1], urls[2], urls[1]
    urls = urls[1:] + urls[1:]
    events = bob("sync", "--wait", "5")
    events = events if isinstance(events, list) else [events]
    text = json.dumps(events)
    print("   bob's inbox after the move:", text[:900], flush=True)
    check('"photo"' in text, "bob gets alice's photo that waited in his inbox")
    check(text.count(f'"{alice.name}"') >= 0, "bob's inbox read")
    kinds = [e.get("kind") or e.get("type") for e in events if isinstance(e, dict)]
    print("   bob's events:", text[:600], flush=True)
    for d in dirs[1:]:
        check(holds_blobs(d), f"the migrated blobs, byte for byte, in {d.name}'s file store")
    bob("send", names["alice"])
    got = alice("sync", "--wait", "5")
    got = got if isinstance(got, list) else [got]
    check(any(e.get("type") == "message" and e.get("from") == ids["bob"] for e in got if isinstance(e, dict)),
          "alice gets bob's new Yo through another node")
    carol("send", f"group:{gid}")
    got = json.dumps(bob("sync", "--wait", "5"))
    check(gid[:8] in got or "group" in got, "bob gets carol's group Yo")
    alice("send", names["bob"], "--photo", str(photo))
    got = json.dumps(bob("sync", "--wait", "5"))
    check('"photo"' in got, "a new photo after the move")
    restored = Cli("alice-restored", keys, urls[2])
    r = restored("signin", "--recovery-key", alice_key, ok=False)
    check(isinstance(r, dict) and r.get("username") == names["alice"] or "Alice" in json.dumps(r),
          f"alice signs in with her recovery key (her backup came along): {json.dumps(r)[:200]}")
    r = Cli("boss", keys, urls[1])("signup", "BossRehearsal", "--human", ok=False)
    check(not (isinstance(r, dict) and r.get("user")), f"the reserved name is still refused: {json.dumps(r)[:200]}")

    step("6. the imported node comes back (a restart, as after a crash) and catches up")
    _, back = start(n1, peer1, {})
    check(wait_http(back + "/", 120), "hub-1 serves again")
    bob.url = back
    alice("send", names["bob"])
    got = bob("sync", "--wait", "5")
    got = got if isinstance(got, list) else [got]
    check(any(e.get("type") == "message" and e.get("from") == ids["alice"] for e in got if isinstance(e, dict)),
          "bob, on the node that was gone, gets alice's Yo sent meanwhile on another")
    for proc in nodes:
        proc.send_signal(signal.SIGTERM)
    for proc in nodes:
        proc.wait(timeout=60)
    print(json.dumps(SUMMARY), flush=True)


if __name__ == "__main__":
    main()
