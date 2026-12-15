#!/usr/bin/env python3
"""A made-up Oy node's data dir the size of a real service's, for measuring the admin page's collector (users.py):
one node started and stopped with the real `oy` (its schema as Oy makes it), then filled with made-up rows: accounts
and their devices, names, backups, attestation, the mesh's counters by the hour and the day for three nodes, the
levels of 90 days, problem groups, help messages, waiting envelopes. Nothing of anyone: random ids, made-up names.

  bench_data.py OUT_DIR [--oy target/debug/oy] [--accounts 5700]

Writes OUT_DIR/data (the data dir) and OUT_DIR/admin.toml (an admin configuration naming it, three members)."""

import argparse
import json
import os
import random
import shutil
import sqlite3
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
HOUR, DAY = 3_600_000, 86_400_000
NODES = ("hub-1", "hub-2", "hub-3")
COUNTERS = ("yo-in", "yo-out", "media-in", "media-out", "http", "http-4xx", "http-5xx", "push-ok", "push-fail",
            "latency-1s", "latency-5s", "latency-60s", "deliveries", "yo-in-bot", "bot-yo", "error", "crash",
            "rtt-eu-0", "rtt-eu-1", "rtt-eu-2", "rtt-am-0", "rtt-am-1", "rtt-as-1", "group-create", "account-gone")
BUILDS = [f"ios/2026{m:02d}{d:02d}1200" for m, d in ((10, 3), (10, 20), (11, 5), (11, 19), (12, 1), (12, 9))] + \
         [f"android/2026{m:02d}{d:02d}1300" for m, d in ((10, 4), (10, 21), (11, 6), (11, 20), (12, 2), (12, 10))]


def node_dir(out: Path, oy: str) -> Path:
    """A fresh node's data dir, made by Oy itself (started once, stopped)."""
    sys.path.insert(0, str(REPO / "ops" / "deploy"))
    from oy_deploy import local
    root = out / "node"
    shutil.rmtree(root, ignore_errors=True)
    mesh = local.Local(root, oy, out=lambda *a: None)
    mesh.up()
    data = mesh.dir(mesh.nodes()[0]) / "murmur-data"
    mesh.down(purge=False)
    target = out / "data"
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(data, target, ignore=shutil.ignore_patterns("*.sock", "blobs"))
    shutil.rmtree(root, ignore_errors=True)
    return target


def fill(data: Path, accounts: int, now: int, waiting: int = 135_000, days: int = 9) -> None:
    rnd = random.Random(7)
    app = sqlite3.connect(data / "app.db")
    loc = sqlite3.connect(data / "local.db")
    stray = sqlite3.connect(data / "stray.db")
    for db in (app, loc, stray):
        db.execute("PRAGMA foreign_keys = OFF")
    ids = [rnd.randbytes(16) for _ in range(accounts)]
    created = {u: now - rnd.randint(0, 120) * DAY - rnd.randint(0, DAY) for u in ids}
    app.executemany("INSERT INTO account(id, account_key, created_at, bot, app) VALUES (?, ?, ?, ?, 'yo')",
                    [(u, rnd.randbytes(32), created[u], 1 if i < 5 else 0) for i, u in enumerate(ids)])
    app.executemany("INSERT INTO account_name(app, kind, value, user_id, spelling) VALUES ('yo', 2, ?, ?, ?)",
                    [(f"user{i:05d}".encode(), u, f"User{i:05d}") for i, u in enumerate(ids)])
    devices = []
    for u in ids:
        for number in range(1, 2 if rnd.random() < 0.82 else 3):
            build = rnd.choice(BUILDS)
            seen = now - int(rnd.expovariate(1 / (6 * DAY)))
            devices.append((rnd.randbytes(16), u, rnd.choice(NODES), rnd.randbytes(32), rnd.randbytes(32),
                            3 if build.startswith("android") else 1, rnd.randbytes(64) if rnd.random() < 0.8 else b"",
                            created[u], max(created[u], seen), build, rnd.randint(1, 9999), number, 100,
                            "1.0." + str(rnd.randint(0, 3)), seen if rnd.random() < 0.3 else None))
    app.executemany("""INSERT INTO account_device(id, user_id, home_node, device_key, auth_key, push_platform, push_token,
        created_at, last_seen_at, app, registration_id, number, prekey_max, version, ohttp_at) VALUES
        (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", devices)
    app.executemany("INSERT INTO device_seen(id, app, version, seen_day, ohttp_day) VALUES (?, ?, ?, ?, ?)",
                    [(d[0], d[9], d[13], d[8] // DAY, (d[14] or 0) // DAY or None) for d in devices])
    app.executemany("""INSERT INTO account_backup(user_id, locator, record, updated_at) VALUES (?, ?, ?, ?)""",
                    [(u, rnd.randbytes(32), rnd.randbytes(600), created[u] + rnd.randint(0, 5 * DAY))
                     for u in ids if rnd.random() < 0.45])
    app.executemany("INSERT INTO account_attestation(user_id, state, platform, reason, level, at_ms) VALUES (?, ?, ?, ?, ?, ?)",
                    [(u, "attested" if rnd.random() < 0.9 else "failed", rnd.choice(("ios", "android")), None, 1,
                      created[u] + 1000) for u in ids if rnd.random() < 0.6])
    app.executemany("INSERT INTO account_storage(user_id, version, data, updated_at) VALUES (?, 1, ?, ?)",
                    [(u, rnd.randbytes(300), created[u] + DAY) for u in ids if rnd.random() < 0.3])
    hour = now // HOUR
    # The mesh's counters: each node's hours of 30 days, then days of 90 more; its minutes of two hours.
    rows = [(n, h, k, "", rnd.randint(1, 400)) for n in NODES for h in range(hour - 30 * 24, hour + 1) for k in COUNTERS]
    app.executemany("INSERT INTO stat_mesh(node, hour, metric, key, value) VALUES (?, ?, ?, ?, ?)", rows)
    app.executemany("INSERT INTO stat_mesh(node, hour, metric, key, value) VALUES (?, ?, 'request', ?, ?)",
                    [(rnd.choice(NODES), h, u.hex(), rnd.randint(1, 20)) for h in range(hour - 47, hour)
                     for u in rnd.sample(ids, 60)])
    day = now // DAY
    app.executemany("INSERT INTO stat_mesh_day(node, day, metric, key, value) VALUES (?, ?, ?, '', ?)",
                    [(n, d, k, rnd.randint(100, 9000)) for n in NODES for d in range(day - 120, day - 30) for k in COUNTERS])
    minute = now // 60_000
    app.executemany("INSERT INTO stat_mesh_minute(node, minute, kind, n) VALUES (?, ?, ?, ?)",
                    [(n, m, k, rnd.randint(0, 9)) for n in NODES for m in range(minute - 119, minute + 1)
                     for k in ("yo-in", "media-in", "yo-in-bot", "http")])
    # The answers' histograms as the hub writes them ("BUCKET:N,..."), the live kinds with their live lengths (buckets).
    kinds = {"send": 30, "other": 130, "lookup": 25, "fetch": 85, "blob-down": 50, "blob-up": 35, "ping-edge": 190,
             "ping-client": 175, "ping": 360, "register": 8, "ping-eu": 140, "ping-edge-eu": 70, "ping-edge-am": 85,
             "ping-am": 142, "colo-km10": 50, "ping-edge-as": 50, "ping-as": 107, "ping-other": 10, "ping-edge-other": 7}
    hist = lambda n: ",".join(f"{b}:{rnd.randint(1, 80)}" for b in sorted(rnd.sample(range(5, 900), n)))  # noqa: E731
    app.executemany("INSERT INTO stat_hist(node, hour, kind, hist) VALUES (?, ?, ?, ?)",
                    [(n, h, k, hist(size)) for n in NODES for h in range(hour - days * 24, hour) for k, size in kinds.items()])
    app.executemany("INSERT INTO account_prekey(device_id, kind, id, key, signature) VALUES (?, 1, ?, ?, ?)",
                    ((devices[i % len(devices)][0], i, b"k" * 33, b"s" * 64) for i in range(380_000)))
    payload = json.dumps({"domain": "Yo.Net", "code": 7, "place": "inbox", "message": "x" * 300,
                          "frames": "\n".join(f"#{i} Yo frame {i}" for i in range(40))})
    sigs = [f"sig{i:04d}" for i in range(180)]
    app.executemany("""INSERT INTO mesh_diag(signature, kind, count, first_seen, last_seen, app, os, model, payload, done,
        done_builds, done_at) VALUES (?, ?, ?, ?, ?, ?, 'iOS 26', 'iPhone', ?, ?, NULL, NULL)""",
                    [(s, rnd.choice(("crash", "error")), rnd.randint(1, 90), now - 40 * DAY, now - rnd.randint(0, 9) * DAY,
                      rnd.choice(BUILDS), payload, int(rnd.random() < 0.6)) for s in sigs])
    app.executemany("INSERT INTO mesh_diag_build(signature, app, count, last_seen) VALUES (?, ?, ?, ?)",
                    [(s, b, rnd.randint(1, 30), now - DAY) for s in sigs for b in rnd.sample(BUILDS, 2)])
    app.executemany("INSERT INTO mesh_diag_install(signature, install, day, at) VALUES (?, ?, ?, ?)",
                    [(rnd.choice(sigs), rnd.randbytes(16), day - rnd.randint(0, 30), now - rnd.randint(0, 30) * DAY)
                     for _ in range(2500)])
    installs = [rnd.randbytes(16) for _ in range(300)]
    app.executemany("INSERT INTO support(install, from_team, text, created_at, read_at, app_version, done_at, app) "
                    "VALUES (?, ?, ?, ?, NULL, '1.0.2', ?, 'yo')",
                    [(rnd.choice(installs), int(rnd.random() < 0.4), "a message of some length " * 3,
                      now - rnd.randint(0, 200) * DAY // 2, None if rnd.random() < 0.2 else now) for _ in range(900)])
    # This node's own: the hourly levels of 90 days, its counters and its devices' activity.
    levels = []
    for h in range(hour - 90 * 24, hour):
        levels += [(m, "", h, rnd.randint(100, 3000)) for m in ("active-24h", "active-48h", "active-30d", "attested",
                                                                "queue-envelopes", "queue-media-bytes", "open-errors",
                                                                "open-crashes", "phones-24h", "problem-installs-24h")]
        levels += [(f"build:{b}", "", h, rnd.randint(10, 900)) for b in BUILDS]
        levels += [(f"queue-age-{i}", "", h, rnd.randint(0, 50)) for i in range(5)]
        levels += [(f"source:{s}", "", h, rnd.randint(0, 900)) for s in ("play", "fdroid", "github")]
    loc.executemany("INSERT OR REPLACE INTO stat(metric, key, hour, value) VALUES (?, ?, ?, ?)", levels)
    loc.executemany("INSERT OR REPLACE INTO stat(metric, key, hour, value) VALUES (?, '', ?, ?)",
                    [(k, h, rnd.randint(1, 400)) for h in range(hour - 30 * 24, hour + 1) for k in COUNTERS])
    loc.executemany("INSERT OR REPLACE INTO stat_minute(kind, minute, n) VALUES (?, ?, ?)",
                    [(k, m, rnd.randint(0, 9)) for m in range(minute - 119, minute + 1) for k in ("yo-in", "media-in")])
    loc.executemany("INSERT OR REPLACE INTO device_activity(id, last_seen_at, app, version, ohttp_at) VALUES (?, ?, ?, ?, ?)",
                    [(d[0], d[8], d[9], d[13], d[14]) for d in devices if rnd.random() < 0.35])
    stray.executemany("INSERT INTO message(id, from_node, to_node, device, received_at, envelope) VALUES (?, ?, ?, ?, ?, ?)",
                      [(rnd.randbytes(16).hex(), rnd.choice(NODES), rnd.choice(NODES), rnd.choice(devices)[0].hex(),
                        now - rnd.randint(0, 9 * DAY), "e" * 3500) for _ in range(waiting)])
    stray.executemany("INSERT INTO message_blob(id, from_node, hash_node, user_id, recipients, size, created_at) "
                      "VALUES (?, ?, ?, ?, 1, ?, ?)",
                      [(rnd.randbytes(16).hex(), rnd.choice(NODES), rnd.choice(NODES), rnd.choice(ids).hex(),
                        rnd.randint(10_000, 900_000), now - rnd.randint(0, 5 * DAY)) for _ in range(140)])
    stray.executemany("INSERT INTO support_report(id, reporter, reported_id, reason, created_at) VALUES (?, ?, ?, ?, ?)",
                      [(rnd.randbytes(16).hex(), rnd.randbytes(16).hex(), rnd.choice(ids).hex(), rnd.randint(1, 3),
                        now - rnd.randint(0, 60) * DAY) for _ in range(40)])
    for db in (app, loc, stray):
        db.commit()
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out")
    ap.add_argument("--oy", default=str(Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target")) / "debug" / "oy"))
    ap.add_argument("--accounts", type=int, default=5700)
    ap.add_argument("--waiting", type=int, default=135_000, help="envelopes this node holds")
    ap.add_argument("--days", type=int, default=9, help="of hourly answer times (the mesh keeps 30)")
    a = ap.parse_args()
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    data = node_dir(out, a.oy)
    fill(data, a.accounts, int(time.time() * 1000), a.waiting, a.days)
    (out / "admin.toml").write_text(f"""tunnel_unit = "cloudflared.service"
[[environment]]
name = "live"
hub_url = "http://127.0.0.1:9"
data = {json.dumps(str(data))}
unit = "oy.service"
status_dir = {json.dumps(str(out / "status"))}
nodes = [{{ id = "hub-1", zone = "fra" }}, {{ id = "hub-2", zone = "nrt" }}, {{ id = "hub-3", zone = "ord" }}]
bot_apps = {{ chatbot = "Bot", cli = "CLI" }}
""")
    size = sum(p.stat().st_size for p in data.iterdir() if p.is_file())
    print(f"{data}: {size / 1e6:.1f} MB, {a.accounts} accounts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
