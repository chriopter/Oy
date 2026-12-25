#!/usr/bin/env python3
"""Restore a real backup into a fresh local mesh and check it.

Usage: restore-test.py BACKUP.tar.zst.age IDENTITY OY_BIN WORKDIR [--nodes N] [--synced-only [--client OY_CLIENT]]
                      [--keep]
  Decrypts BACKUP.tar.zst.age into WORKDIR (0700; refused if non-empty), exports the snapshot, migrates it into a new
  first node ("hub-1") on 127.0.0.1 with a throwaway operator key, checks the migrated app.db against the snapshot
  (every restored table, row by row, every column; device activity aside) and the envelopes that wait against stray.db
  (messages to several accounts each as the whole envelope its device gets; the first builds that read them),
  starts hub-1, joins N-1 more nodes, waits until caught up, checks GET /.well-known/yo-hub (200) on each, stops all
  nodes, and compares every joined node's app.db with hub-1 row by row on every restored table.
  Uses only the backup's key files — never oy.env, hub.toml, or push/admin/peer credentials: a test node sends no push
  and talks to no other server.
  The off-site copy (oy-synced-*.tar.zst.age: `oy backup synced`, the synced state without the one-time prekeys; no
  stray.db, local.db or photos) restores the same way; --synced-only makes one of a whole backup with `oy backup
  synced` and checks that the new mesh has every synced row (each device its signed and last-resort prekeys) and no
  envelope. With --client (oy-client, the reference app on libsignal): two test accounts on the restored mesh talk,
  its synced state goes through `oy backup synced` into one more new node, and there a brand-new account starts a
  session with one of them from its signed and last-resort prekeys alone (PQXDH, read by that account's client), the
  old session goes on, and the client refills its one-time prekeys at its next start (`oy-client maintain`).
  Always stops the nodes and deletes WORKDIR unless --keep. Run with python3 -I.
  Prints one line per check and a JSON summary at the end; exit 1 on the first failure."""

import argparse
import base64
from contextlib import closing
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

CORE_TABLES = ("account", "account_name", "grp", "account_device")
# Keep in step with server/src/backup.rs NOT_RESTORED.
NOT_RESTORED = frozenset({
    "attest_challenge", "device_link", "account_admit", "account_cleanup", "node_app", "node_feature", "node_relay",
    "node_dormant", "node_number", "device_fetched", "device_takes_earlier", "device_build", "group_first_build", "group_look", "device_push_gone", "device_dormant",
    "device_left_out", "account_ip_day", "name_short_day", "stat_mesh", "stat_mesh_day", "stat_mesh_minute", "stat_hist",
    "stat_hist_day", "mesh_diag_backfill", "ops_report", "service_instance", "service_claim", "service_guard",
    "service_hook",
})
# Export merges device activity from local.db, and migrate rewrites home_node; inbox_node is per-mesh routing.
DEVICE_SKIP_COLS = frozenset({"home_node", "inbox_node", "last_seen_at", "ohttp_at", "app", "version"})
MESH = "restore-test"
PATH = os.environ.get("PATH", "/usr/bin")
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
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd, env=None, cwd=None, ok=True):
    r = subprocess.run([str(c) for c in cmd], env=env, cwd=cwd, capture_output=True, text=True)
    if ok and r.returncode != 0:
        print(f"command failed ({r.returncode}): {cmd}\n{r.stdout}\n{r.stderr}", flush=True)
        sys.exit(1)
    return r


def wait_http(url, proc=None, timeout=120):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return True
        except Exception:
            time.sleep(0.2)
    return False


def http_status(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return str(e)


def decrypt_unpack(backup, identity, dest):
    """age -d -i IDENTITY BACKUP | zstd -d -q | tar -x -C dest, without a shell."""
    p_age = subprocess.Popen(["age", "-d", "-i", str(identity), str(backup)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p_zstd = subprocess.Popen(["zstd", "-d", "-q"], stdin=p_age.stdout,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p_tar = subprocess.Popen(["tar", "-x", "-C", str(dest)], stdin=p_zstd.stdout,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p_age.stdout.close()
    p_zstd.stdout.close()
    _, tar_err = p_tar.communicate()
    _, zstd_err = p_zstd.communicate()
    _, age_err = p_age.communicate()
    ok = p_age.returncode == 0 and p_zstd.returncode == 0 and p_tar.returncode == 0
    err = " ".join(e.decode(errors="replace").strip() for e in (age_err, zstd_err, tar_err) if e.strip())
    return ok, err


def open_ro(db):
    return sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)


def table_counts(con, skip=()):
    """Row counts for every non-internal table in SQLite connection con, except those in skip."""
    tables = sorted(
        r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
        if not r[0].startswith("sqlite_") and r[0] not in skip
    )
    return {t: con.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}


def compare_rows(want_con, got_con, table, skip=(), same_schema=False):
    """Compare rows of table ordered by all compared columns; missing columns fail."""
    want_cols = [r[1] for r in want_con.execute(f'PRAGMA table_info("{table}")')]
    got_cols = [r[1] for r in got_con.execute(f'PRAGMA table_info("{table}")')]
    got_set = set(got_cols)
    missing = [c for c in want_cols if c not in got_set]
    if missing:
        return False, f"missing columns: {missing}"
    if same_schema and got_set != set(want_cols):
        return False, f"extra columns: {[c for c in got_cols if c not in set(want_cols)]}"
    cols = [c for c in want_cols if c not in skip]
    if not cols:
        return False, "no columns"
    col_sql = ", ".join(f'"{c}"' for c in cols)
    q = f'SELECT {col_sql} FROM "{table}" ORDER BY {col_sql}'
    want = want_con.execute(q).fetchall()
    got = got_con.execute(q).fetchall()
    if got == want:
        return True, f"{len(got)} rows ({len(cols)} cols)"
    return False, f"row mismatch ({len(got)} vs {len(want)} rows, {len(cols)} cols)"


def waiting(stray, devices):
    """What a restore of the node's stray.db must hand out, {id: (device, envelope, time)}: the ordinary envelopes of
    `devices` (hex), and each message to several accounts as an envelope of its own (0x22, the account's part, the body
    all share); and how many of the latter have no body there, which are left out."""
    unb64 = lambda text: base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    alive = "EXISTS (SELECT 1 FROM records r WHERE r.id = '{0}' || char(0) || {1} AND r.deleted IS NULL)".format
    out, no_body = {}, 0
    for i, device, envelope, at in stray.execute(
            f"SELECT id, device, envelope, received_at FROM message m WHERE {alive('message', 'm.id')}"):
        if device in devices:
            out[i] = (device, unb64(envelope), at)
    ordinary = len(out)
    if not stray.execute("SELECT 1 FROM sqlite_master WHERE name = 'group_message'").fetchone():
        return out, ordinary, no_body  # a node of a release before
    for i, device, part, body, at in stray.execute(
            f"SELECT m.id, m.device, m.part, b.body, m.received_at FROM group_message m LEFT JOIN group_body b "
            f"ON b.id = m.body AND {alive('group_body', 'b.id')} WHERE {alive('group_message', 'm.id')}"):
        if device not in devices or i in out:
            continue
        if body is None:
            no_body += 1
            continue
        out[i] = (device, b"\x22" + unb64(part) + unb64(body), at)
    return out, ordinary, no_body


def first_builds(con):
    """The highest first build of each app's platform that reads messages to several accounts, over the nodes' rows."""
    if not con.execute("SELECT 1 FROM sqlite_master WHERE name = 'group_first_build'").fetchone():
        return []
    return con.execute("SELECT app, platform, max(build) FROM group_first_build GROUP BY 1, 2 ORDER BY 1, 2").fetchall()


def caught_up(st, n):
    if len(st) != n or sum(x.get("role") == "leader" for x in st) != 1:
        return False
    for x in st:
        sync = x.get("sync") or {}
        done_n, total_n = sync.get("done"), sync.get("total")
        if (x.get("lag") != 0
                or type(done_n) is not int or done_n <= 0 or done_n != total_n
                or len(x.get("members") or []) != n):
            return False
    return True


def node_env(etc):
    # Only the key files: never oy.env, hub.toml, or push/admin/peer credentials.
    env = {"YO_SERVER_CERT_FILE": str(etc / "server.cert"),
           "YO_ZK_PARAMS_FILE": str(etc / "zk.params"), "PATH": PATH}
    if (etc / "ohttp.key").is_file():
        env["YO_OHTTP_KEY_FILE"] = str(etc / "ohttp.key")
    if (etc / "ohttp-pq.key").is_file():
        env["YO_OHTTP_PQ_KEY_FILE"] = str(etc / "ohttp-pq.key")
    return env


def murmur_toml(path, ident, peer, pin, seeds):
    """Node + cluster murmur.toml; Oy's tables are built into oy."""
    path.write_text(
        f'[node]\nid = "{ident}"\nzone = "{ident}"\nlisten = "127.0.0.1:{peer}"\n'
        f'data_dir = "data"\nkey = "node.key"\n\n'
        f'[cluster]\nmesh = "{MESH}"\noperator_keys = {json.dumps([pin])}\n'
        f'redundancy = 3\nseeds = {json.dumps(seeds)}\n'
    )


def stop_all(procs):
    for p in procs:
        if p.poll() is None:
            try:
                p.send_signal(signal.SIGTERM)
            except OSError:
                pass
    for p in procs:
        if p.poll() is None:
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                try:
                    p.kill()
                    p.wait(timeout=10)
                except (OSError, subprocess.SubprocessError):
                    pass


def log_tail(d):
    p = d / "oy.log"
    return "\n".join(p.read_text(errors="replace").splitlines()[-15:]) if p.is_file() else ""


def main():
    ap = argparse.ArgumentParser(description="Restore a real Oy backup into a fresh local mesh and check it.")
    ap.add_argument("backup", help="Backup archive (BACKUP.tar.zst.age)")
    ap.add_argument("identity", help="Operator age private key file")
    ap.add_argument("oy_bin", help="Path to the oy binary")
    ap.add_argument("workdir", help="Empty or new work directory (0700; deleted at end unless --keep)")
    ap.add_argument("--nodes", type=int, default=2, help="Number of local nodes in the test mesh (default 2)")
    ap.add_argument("--synced-only", action="store_true",
                    help="Restore the synced state only, as the off-site copy has it (stray.db, local.db, photos removed)")
    ap.add_argument("--client", help="oy-client: the session and refill proof after a synced-only restore")
    ap.add_argument("--keep", action="store_true", help="Keep WORKDIR after the run (holds decrypted data and keys)")
    args = ap.parse_args()

    backup = Path(args.backup).resolve()
    identity = Path(args.identity).resolve()
    oy_bin = Path(args.oy_bin).resolve()
    workdir = Path(args.workdir).resolve()

    if args.nodes < 1:
        print("FAILED: --nodes must be at least 1", flush=True)
        sys.exit(1)
    for label, p in (("backup", backup), ("identity", identity), ("oy binary", oy_bin)):
        if not p.is_file():
            print(f"FAILED: {label} not found: {p}", flush=True)
            sys.exit(1)
    for tool in ("age", "zstd", "tar"):
        if not shutil.which(tool):
            print(f"FAILED: {tool}: not installed", flush=True)
            sys.exit(1)

    if workdir.exists():
        if not workdir.is_dir() or any(workdir.iterdir()):
            print(f"FAILED: workdir {workdir} exists and is not empty", flush=True)
            sys.exit(1)
        workdir.chmod(0o700)
    else:
        workdir.mkdir(parents=True, mode=0o700)
        workdir.chmod(0o700)

    os.umask(0o077)
    procs, logs = [], []
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    if args.client and not args.synced_only:
        print("FAILED: --client goes with --synced-only", flush=True)
        sys.exit(1)
    client_bin = Path(args.client).resolve() if args.client else None
    if client_bin and not client_bin.is_file():
        print(f"FAILED: oy-client not found: {client_bin}", flush=True)
        sys.exit(1)

    def app_config(d):
        """--client: the reference client's app alone (demo: a throwaway trust root, its certificate and zk params);
        a network has one trust root, which the backup's app's is not here. The restored accounts stay as they are."""
        if not client_bin:
            return
        demo = workdir / "demo"
        if not demo.is_dir():
            demo.mkdir()
            run([oy_bin, "trust-root", "new", "root.key"], env={"PATH": PATH}, cwd=demo)
            run([oy_bin, "trust-root", "server", "root.key", "1", "server.cert"], env={"PATH": PATH}, cwd=demo)
            run([oy_bin, "zk", "new", "zk.params"], env={"PATH": PATH}, cwd=demo)
        files = lambda at: f'server_certificate = "{at / "server.cert"}"\nzk_params = "{at / "zk.params"}"\n'
        (d / "oy.toml").write_text(f"[mail]\nenabled = true\n\n[apps.demo]\nlink = true\n{files(demo)}")

    def client(account, hub, *words):
        env = {"PATH": PATH, "XDG_DATA_HOME": str(workdir / "clients"), "OY_LOCAL": str(workdir / "no-local")}
        r = run([client_bin, "--hub", hub, account, *words], env=env, ok=False)
        try:
            out = json.loads(r.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            out = {}
        if not out.get("ok"):
            print(f"oy-client {account} {' '.join(words)}: {r.stdout.strip()} {r.stderr.strip()}"[-600:], flush=True)
        return out

    def texts(out):
        return [e.get("content", {}).get("text") for e in out.get("events", []) if e.get("event") == "message"]

    def device_prekeys(db, name):
        """The kinds of prekeys of the demo account `name`'s device: {kind: count}."""
        with closing(open_ro(db)) as con:
            return dict(con.execute(
                "SELECT p.kind, count(*) FROM account_prekey p JOIN account_device d ON d.id = p.device_id "
                "JOIN account_name n ON n.user_id = d.user_id WHERE n.app = 'demo' AND ?1 IN (n.value, n.spelling) "
                "GROUP BY p.kind", (name,)).fetchall())

    def start_node(d, etc, extra):
        http_port = port()
        env = {**node_env(etc), "MURMUR_CONFIG": str(d / "murmur.toml"),
               "YO_LISTEN": f"127.0.0.1:{http_port}", "YO_DB": str(d / "unused.sqlite"),
               "YO_BLOB_DIR": str(d / "blobs"), "YO_BLOB_MIN_FREE_MB": "0",
               "YO_MESH_STATS": "0", **extra}
        log = open(d / "oy.log", "w")
        logs.append(log)
        proc = subprocess.Popen([str(oy_bin)], env=env, cwd=d, stdout=subprocess.DEVNULL, stderr=log)
        procs.append(proc)
        return proc, f"http://127.0.0.1:{http_port}"

    def status(d):
        r = run([oy_bin, "status", "--json"], env={"MURMUR_CONFIG": str(d / "murmur.toml"), "PATH": PATH},
                cwd=d, ok=False)
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return {}

    try:
        step("1. decrypt and unpack backup")
        unpacked = workdir / "unpacked"
        unpacked.mkdir(mode=0o700)
        ok, err = decrypt_unpack(backup, identity, unpacked)
        check(ok, f"{backup.name}: decrypted and unpacked{': ' + err if err else ''}")
        snap, etc = unpacked / "snapshot", unpacked / "etc"
        check(snap.is_dir() and (snap / "app.db").is_file() and etc.is_dir(),
              "backup contains snapshot/app.db and etc/")
        if args.synced_only:  # as oy-backup sends it off site: `oy backup synced`, the etc beside it
            whole = snap
            snap = unpacked / "synced"
            made = json.loads(run([oy_bin, "backup", "synced", whole, snap], env={"PATH": PATH}).stdout)
            SUMMARY["synced"] = made
            with closing(open_ro(whole / "app.db")) as w, closing(open_ro(snap / "app.db")) as o:
                kinds = lambda con: dict(con.execute("SELECT kind, count(*) FROM account_prekey GROUP BY kind").fetchall())
                before, after = kinds(w), kinds(o)
                lacking = "SELECT count(*) FROM account_device d WHERE NOT EXISTS (SELECT 1 FROM account_prekey p " \
                          "WHERE p.device_id = d.id AND p.kind = ?1)"
                bare = [w.execute(lacking, (k,)).fetchone()[0] == o.execute(lacking, (k,)).fetchone()[0] for k in (0, 1)]
            check(set(after) <= {0, 1} and all(after.get(k) == before.get(k) for k in (0, 1)) and all(bare),
                  f"oy backup synced: {made['one_time_prekeys']} one-time prekeys out, signed and last resort kept "
                  f"({after}), {made['bytes']} bytes")
        synced_only = not (snap / "stray.db").exists() and not (snap / "local.db").exists()
        SUMMARY["synced_only"] = synced_only
        if synced_only:
            check(True, "the synced state only (no stray.db, local.db or photos): no envelope comes back")

        step("2. snapshot counts and manifest")
        with closing(open_ro(snap / "app.db")) as snap_con:
            snap_counts = table_counts(snap_con, skip=NOT_RESTORED)
        missing = [t for t in CORE_TABLES if t not in snap_counts]
        check(not missing, f"snapshot app.db has {len(snap_counts)} restored tables (missing core: {missing})")
        SUMMARY["snapshot"] = snap_counts
        manifest_path = snap / "manifest.json"
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text())
            SUMMARY["manifest"] = manifest
            if "accounts" in manifest:
                check(manifest["accounts"] == snap_counts["account"],
                      f"manifest.json accounts ({manifest['accounts']}) matches app.db ({snap_counts['account']})")
            else:
                check(True, f"manifest.json read ({manifest.get('node', '?')})")

        step("3. oy backup export")
        export_dir = workdir / "export"
        r = run([oy_bin, "backup", "export", snap, export_dir], env={"PATH": PATH})
        exported = json.loads(r.stdout)
        SUMMARY["exported"] = exported
        check((export_dir / "yo-hub.sqlite").is_file() and exported.get("accounts") == snap_counts["account"],
              f"exported: {json.dumps(exported)}")
        if synced_only:
            check(exported.get("synced_only") is True and exported.get("messages") == 0 and exported.get("blobs") == 0,
                  "exported as the synced state only (no envelopes, no photos)")

        step("4. throwaway operator key and oy migrate into hub-1")
        op_key = workdir / "operator.key"
        pin = run([oy_bin, "operator-key", "new", op_key], env={"PATH": PATH}).stdout.strip()
        check(len(pin) == 64, "throwaway operator key created")
        n1 = workdir / "nodes" / "hub-1"
        n1.mkdir(parents=True)
        peer1 = port()
        murmur_toml(n1 / "murmur.toml", "hub-1", peer1, pin, [])
        run([oy_bin, "migrate", "--from", export_dir / "yo-hub.sqlite"],
            env={**node_env(etc), "MURMUR_CONFIG": str(n1 / "murmur.toml")}, cwd=n1)
        check((n1 / "data" / "app.db").is_file() and (n1 / "data" / "node.key").is_file(),
              "migrated into hub-1 (new data dir and node key)")

        step("5. restore fidelity: hub-1 migrated app.db vs snapshot")
        with closing(open_ro(snap / "app.db")) as snap_con, closing(open_ro(n1 / "data" / "app.db")) as hub1_con:
            got = table_counts(hub1_con)
            for table, want in snap_counts.items():
                check(got.get(table) == want, f"hub-1 {table}: {got.get(table, 'missing')} == {want}")
            for table in snap_counts:
                skip = DEVICE_SKIP_COLS if table == "account_device" else ()
                ok, detail = compare_rows(snap_con, hub1_con, table, skip=skip)
                check(ok, f"hub-1 {table} rows equal: {detail}")
            builds = first_builds(snap_con)
            check(first_builds(hub1_con) == builds,
                  f"hub-1 knows the first builds that read messages to several accounts: {builds}")
            devices = {r[0].hex() for r in snap_con.execute("SELECT id FROM account_device")}
        if synced_only:
            with closing(open_ro(n1 / "data" / "stray.db")) as stray_con:
                waits = stray_con.execute("SELECT (SELECT count(*) FROM message) + (SELECT count(*) FROM message_blob)")
                check(waits.fetchone()[0] == 0, "hub-1 has no envelope and no photo")
        else:
            with closing(open_ro(snap / "stray.db")) as was, closing(open_ro(n1 / "data" / "stray.db")) as is_now:
                want, ordinary, no_body = waiting(was, devices)
                got, _, _ = waiting(is_now, devices)
                shared = is_now.execute("SELECT (SELECT count(*) FROM group_message) + (SELECT count(*) FROM group_body)")
                check(shared.fetchone()[0] == 0, "hub-1 has every envelope as an ordinary one")
            check(got == want, f"hub-1 has what waited, each once (id, device, bytes, time): {ordinary} ordinary, "
                               f"{len(want) - ordinary} of messages to several accounts ({no_body} without a body left out)")
            SUMMARY["waiting"] = {"ordinary": ordinary, "several_accounts": len(want) - ordinary, "no_body": no_body}

        step(f"6. start hub-1 and join {args.nodes - 1} more node(s)")
        p1, url1 = start_node(n1, etc, {})
        ok = wait_http(url1 + "/", p1, 120)
        if not ok:
            print(log_tail(n1), flush=True)
        check(ok, "hub-1 serves")
        member1 = {}
        end = time.monotonic() + 60
        while time.monotonic() < end:
            member1 = status(n1)
            if member1.get("key_id") and member1.get("role") == "leader":
                break
            time.sleep(0.3)
        check(bool(member1.get("key_id")) and member1.get("role") == "leader",
              f"hub-1 is leader (role={member1.get('role')})")
        key1 = member1["key_id"]

        nodes = [("hub-1", n1, url1)]
        for i in range(2, args.nodes + 1):
            ident = f"hub-{i}"
            d = workdir / "nodes" / ident
            d.mkdir(parents=True)
            murmur_toml(d / "murmur.toml", ident, port(), pin, [f"127.0.0.1:{peer1}"])
            key_id = run([oy_bin, "node-key", "new"],
                         env={"MURMUR_CONFIG": str(d / "murmur.toml"), "PATH": PATH}, cwd=d).stdout.strip()
            auth = run([oy_bin, "authorize", "--operator-key", op_key, "--node-pub", key_id,
                        "--name", ident, "--mesh", MESH, "--pin", pin,
                        "--via", f"127.0.0.1:{peer1}={key1}"], env={"PATH": PATH}).stdout.strip()
            p, url = start_node(d, etc, {"YO_MURMUR_JOIN": auth})
            ok = wait_http(url + "/", p, 120)
            if not ok:
                print(log_tail(d), flush=True)
            check(ok, f"{ident} joined and serves")
            nodes.append((ident, d, url))

        step("7. wait for all nodes to catch up and check /.well-known/yo-hub")
        st, done = [], False
        end = time.monotonic() + 300
        while time.monotonic() < end:
            st = [status(d) for _, d, _ in nodes]
            if caught_up(st, args.nodes):
                done = True
                break
            time.sleep(1)
        brief = [{k: x.get(k) for k in ("id", "role", "lag", "sync")} for x in st]
        check(done, f"all {args.nodes} nodes caught up: {json.dumps(brief)}")
        # No section here (hub.toml is not used): off, but never "there never were any" where the backup knew a first build.
        end = time.monotonic() + 150  # a joined node hears of it with its next minute
        while bool(builds) != all("group_send" in x for x in st) and time.monotonic() < end:
            time.sleep(2)
            st = [status(d) for _, d, _ in nodes]
        says = [(x.get("group_send") or {}).get("says") for x in st]
        check(all(bool(s) == bool(builds) for s in says), f"what each node says of group sending: {says}")
        for ident, _, url in nodes:
            code = http_status(url + "/.well-known/yo-hub")
            check(code == 200, f"{ident} GET /.well-known/yo-hub -> {code}")

        step("8. stop all nodes and check mesh copy against hub-1")
        stop_all(procs)
        with closing(open_ro(n1 / "data" / "app.db")) as hub1_con:
            got = table_counts(hub1_con)
            hub1_counts = {t: got.get(t) for t in snap_counts}
            SUMMARY["nodes"] = [{"id": "hub-1", "role": st[0].get("role"), "lag": st[0].get("lag"),
                                 "counts": hub1_counts}]
            for (ident, d, _), s_i in zip(nodes[1:], st[1:]):
                with closing(open_ro(d / "data" / "app.db")) as node_con:
                    for table in snap_counts:
                        ok, detail = compare_rows(hub1_con, node_con, table, same_schema=True)
                        check(ok, f"{ident} {table} == hub-1: {detail}")
                    SUMMARY["nodes"].append({"id": ident, "role": s_i.get("role"), "lag": s_i.get("lag"),
                                             "counts": hub1_counts})

        if client_bin:
            step("9. the same restore on a node of its own: two test accounts, then its synced state off site")

            def node_from(name, export):
                d = workdir / "nodes" / name
                d.mkdir(parents=True)
                app_config(d)
                murmur_toml(d / "murmur.toml", "hub-1", port(), pin, [])
                run([oy_bin, "migrate", "--from", export / "yo-hub.sqlite"],
                    env={**node_env(etc), "MURMUR_CONFIG": str(d / "murmur.toml")}, cwd=d)
                return d

            def serve(d):
                p, url = start_node(d, etc, {})
                ok = wait_http(url + "/", p, 120)
                if not ok:
                    print(log_tail(d), flush=True)
                check(ok, f"{d.name} serves")
                return url

            seed = node_from("seed", export_dir)
            url = serve(seed)
            reg = {who: client(who, url, "register") for who in ("alice", "bob")}
            check(all(r.get("ok") for r in reg.values()), f"alice and bob registered (app demo): {reg}")
            alice = client("alice", url, "whoami").get("user")
            check(bool(alice), f"alice's user id: {alice}")
            check(client("bob", url, "send", alice, "before")["ok"], "bob sent alice a text")
            check("before" in texts(client("alice", url, "sync", "5")), "alice read it")
            check(device_prekeys(seed / "data" / "app.db", "alice").get(2, 0) > 0, "alice's one-time prekeys are up")
            proof_snap = workdir / "proof-snapshot"
            run([oy_bin, "backup", "snapshot", proof_snap],
                env={"MURMUR_CONFIG": str(seed / "murmur.toml"), "PATH": PATH}, cwd=seed)
            stop_all(procs)
            run([oy_bin, "backup", "synced", proof_snap, workdir / "proof-synced"], env={"PATH": PATH})
            shutil.rmtree(proof_snap)
            check(True, "its snapshot through oy backup synced")

            step("10. one more new node from that copy: a new contact, the old session, the refill")
            proof_export = workdir / "proof-export"
            run([oy_bin, "backup", "export", workdir / "proof-synced", proof_export], env={"PATH": PATH})
            p9 = node_from("proof", proof_export)
            got = device_prekeys(p9 / "data" / "app.db", "alice")
            check(set(got) == {0, 1}, f"alice's device restored with its signed and last-resort prekeys only: {got}")
            url9 = serve(p9)
            check(client("carol", url9, "register")["ok"], "carol, a brand-new account, registered there")
            check(client("carol", url9, "send", alice, "after")["ok"],
                  "carol sent alice a text: a session from alice's signed and last-resort prekeys (PQXDH)")
            check(client("bob", url9, "send", alice, "again")["ok"], "bob sent alice a text on the old session")
            got = texts(client("alice", url9, "sync", "5"))
            check("after" in got and "again" in got, f"alice read both: {got}")
            # Her app's next start (oy-client maintain: what an app runs coming to the foreground): the hub's count of
            # her one-time prekeys was 0 in that sync's answer, so the client uploads new ones.
            check(client("alice", url9, "maintain")["ok"], "alice's client started again (maintenance)")
            stop_all(procs)
            got = device_prekeys(p9 / "data" / "app.db", "alice")
            check(got.get(2, 0) > 0 and got.get(3, 0) > 0, f"alice's client refilled her one-time prekeys: {got}")
            SUMMARY["proof"] = {"refilled": got}
    finally:
        stop_all(procs)
        for log in logs:
            try:
                log.close()
            except OSError:
                pass
        if not args.keep:
            try:
                shutil.rmtree(workdir)
            except OSError as e:
                print(f"FAILED: could not delete WORKDIR (decrypted data and keys): {workdir}: {e}", flush=True)
                sys.exit(1)

    print(json.dumps(SUMMARY), flush=True)


if __name__ == "__main__":
    main()
