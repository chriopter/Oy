#!/usr/bin/env python3
"""A local demo of the admin page with a made-up world, for working on its design. Python's standard library only.

    python3 ops/admin/dev/demo.py --demo            # http://127.0.0.1:8099

Builds two fake hub databases (live ~120 users, dev a few) with the hub's schema in a temporary directory, writes
users.json from them with the real collector (users.hub), and serves the real admin.py on 127.0.0.1 only, with:
- no Cloudflare Access and no login (only with --demo or YO_ADMIN_DEMO=1, and only on a loopback address);
- the hub's admin API (support threads, replies, diagnostics, reserved names) answered from the fake
  databases, so every button works; nothing ever reaches a real hub (outgoing HTTP is blocked in this process);
- made-up server numbers (CPU, memory, disk, network, systemd units, updates) instead of this machine's;
- a "Demo" badge in the header.
Nothing here is used by the production admin; admin.py is not changed. The world is new on every start.
"""

import argparse
import atexit
import hashlib
import ipaddress
import json
import math
import os
import random
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.request

ADMIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ADMIN_DIR)
from testing import write_config  # noqa: E402
HOUR, DAY = 3600_000, 86400_000

SCHEMA = """
CREATE TABLE account (id BLOB PRIMARY KEY, account_key BLOB NOT NULL UNIQUE, created_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE account_key (key BLOB PRIMARY KEY, user_id BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE account_name (kind INTEGER NOT NULL, value BLOB NOT NULL, user_id BLOB NOT NULL, spelling TEXT,
    PRIMARY KEY (kind, value)) WITHOUT ROWID;
CREATE TABLE name_reserved (skeleton TEXT PRIMARY KEY, spelling TEXT NOT NULL, note TEXT, created_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE account_device (id BLOB PRIMARY KEY, user_id BLOB NOT NULL, device_key BLOB NOT NULL UNIQUE, auth_key BLOB NOT NULL,
    push_platform INTEGER NOT NULL, push_token BLOB NOT NULL, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
    app TEXT, registration_id INTEGER NOT NULL DEFAULT 0, number INTEGER NOT NULL DEFAULT 1,
    prekey_max INTEGER NOT NULL DEFAULT 0, ohttp_at INTEGER, version TEXT) WITHOUT ROWID;
CREATE TABLE account_device_gone (id BLOB PRIMARY KEY, gone_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE account_prekey (device_id BLOB NOT NULL, kind INTEGER NOT NULL, id INTEGER NOT NULL, key BLOB NOT NULL,
    signature BLOB NOT NULL, PRIMARY KEY (device_id, kind, id)) WITHOUT ROWID;
CREATE TABLE message (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id BLOB NOT NULL, envelope BLOB NOT NULL,
    received_at INTEGER NOT NULL);
CREATE TABLE account_backup (user_id BLOB PRIMARY KEY, locator BLOB UNIQUE, record BLOB NOT NULL, updated_at INTEGER NOT NULL,
    auth_passkey BLOB, auth_code BLOB) WITHOUT ROWID;
CREATE TABLE support_report (reporter BLOB NOT NULL, reported_id BLOB NOT NULL, reason INTEGER NOT NULL,
    created_at INTEGER NOT NULL, PRIMARY KEY (reporter, reported_id)) WITHOUT ROWID;
CREATE TABLE account_attestation (user_id BLOB PRIMARY KEY, state TEXT NOT NULL CHECK(state IN ('attested','failed')),
    platform TEXT NOT NULL CHECK(platform IN ('ios','android')), reason TEXT, level TEXT, at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE stat (metric TEXT, key TEXT DEFAULT '', hour INTEGER, value INTEGER, PRIMARY KEY(metric,key,hour)) WITHOUT ROWID;
CREATE TABLE account_contact_key (user_id BLOB PRIMARY KEY, current BLOB NOT NULL, requests_open INTEGER NOT NULL DEFAULT 1) WITHOUT ROWID;
CREATE TABLE account_storage (user_id BLOB PRIMARY KEY, version INTEGER NOT NULL, data BLOB NOT NULL, updated_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE message_blob (id BLOB PRIMARY KEY, user_id BLOB NOT NULL, size INTEGER NOT NULL, fetches_left INTEGER NOT NULL,
    created_at INTEGER NOT NULL, fetching INTEGER NOT NULL DEFAULT 0, gets_left INTEGER NOT NULL DEFAULT 192,
    ready INTEGER NOT NULL DEFAULT 1) WITHOUT ROWID;
CREATE TABLE account_profile (user_id BLOB PRIMARY KEY, commitment BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE grp (id BLOB PRIMARY KEY, params BLOB NOT NULL, revision INTEGER NOT NULL, state BLOB NOT NULL,
    updated_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE message_blob_quota (user_id BLOB NOT NULL, day INTEGER NOT NULL, count INTEGER NOT NULL, bytes INTEGER NOT NULL,
    PRIMARY KEY (user_id, day)) WITHOUT ROWID;
CREATE TABLE ops_report (name TEXT NOT NULL, node TEXT NOT NULL, ok INTEGER NOT NULL, reason TEXT NOT NULL,
    at INTEGER NOT NULL, last_ok INTEGER, PRIMARY KEY (name, node)) WITHOUT ROWID;
CREATE TABLE node_app (node TEXT PRIMARY KEY, names TEXT NOT NULL, digest TEXT NOT NULL, at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE diag (id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('crash','error')),
    signature TEXT NOT NULL UNIQUE, count INTEGER NOT NULL DEFAULT 1, first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL, app TEXT NOT NULL, os TEXT NOT NULL, model TEXT NOT NULL, payload TEXT NOT NULL,
    done INTEGER NOT NULL DEFAULT 0);
CREATE TABLE diag_seen (uuid TEXT PRIMARY KEY, diagnostic_id INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE diag_install (diagnostic_id INTEGER NOT NULL, install BLOB NOT NULL, day INTEGER NOT NULL,
    PRIMARY KEY (diagnostic_id, install, day)) WITHOUT ROWID;
CREATE TABLE support (id INTEGER PRIMARY KEY AUTOINCREMENT, install BLOB NOT NULL,
    from_team INTEGER NOT NULL CHECK(from_team IN (0,1)), text TEXT NOT NULL, created_at INTEGER NOT NULL,
    read_at INTEGER, app_version TEXT NOT NULL DEFAULT '', done_at INTEGER);
CREATE TABLE stat_minute (kind TEXT NOT NULL, minute INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (kind, minute)) WITHOUT ROWID;
"""

# ---- names --------------------------------------------------------------------------------------------------------

FIRST = ["lukas", "sofia", "mateo", "amara", "priya", "arjun", "chen_wei", "minjun", "jiwoo", "lena", "jonas", "emma",
         "noah", "zeynep", "elif", "omar", "fatima", "inès", "joão", "björn", "astrid", "léa", "chloé", "mia", "luca",
         "giulia", "pablo", "valentina", "kofi", "ade", "chidi", "nia", "anya", "dmitri", "olga", "kasia", "mateusz",
         "tomás", "ana_lu", "rafa", "camille", "hugo", "nour", "yusuf", "aylin", "freya", "oskar", "maja", "sven",
         "ingrid", "thanh", "linh", "bao", "tariq", "leila", "sami", "noa", "ari", "tal", "eitan", "kai", "nalu",
         "moana", "tane", "aroha", "diego", "lucía", "andrés", "zoë", "milan", "petra", "radek", "eszter", "bence"]
JAPANESE = ["yuki", "haruto", "sakura", "kenji", "aiko", "ren", "mei", "sora", "takumi", "hinata", "yui", "riku",
            "haruka", "daiki", "nanami", "kaito", "airi", "sota", "miyu", "yamato", "tanaka", "suzuki", "kobayashi"]
EXTRA = ["_dev", "_x", "_jp", "99", "_2k", "yo", "_real", "san", "chan", "kun", "_k", "7", "_m", "_art"]
EMOJI = ["🌸", "🦊", "😎", "🍕", "🐼", "🚀", "🌊", "🔥", "✨", "🍣", "🎧", "🐙", "🌵", "🍜", "⚡"]


def skeleton(name: str) -> str:
    """Close to the hub's (oyip::net::handle::skeleton): upper case, accents and variation selectors dropped."""
    s = "".join(c for c in unicodedata.normalize("NFKD", name.upper())
                if unicodedata.category(c) != "Mn" and c not in "︎️")
    return s.replace("0", "O").replace("1", "I").replace("VV", "W")


def names(rng: random.Random, n: int) -> list:
    out, seen = [], {"CHATBOT", "PING"}
    while len(out) < n:
        r = rng.random()
        base = rng.choice(JAPANESE if r < 0.3 else FIRST)
        if r < 0.15:
            name = base + "_" + rng.choice(JAPANESE)
        elif r < 0.27:
            name = rng.choice([base + rng.choice(EMOJI), rng.choice(EMOJI) + base])
        elif r < 0.45:
            name = base + rng.choice(EXTRA)
        elif r < 0.5:
            name = base.capitalize()
        else:
            name = base
        if len(name) >= 3 and skeleton(name) not in seen:
            seen.add(skeleton(name))
            out.append(name)
    return out


# ---- the world ----------------------------------------------------------------------------------------------------

def rid(rng, n=16) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def ios(ms: int) -> str:
    return "ios/" + time.strftime("%Y%m%d%H%M", time.gmtime(ms / 1000))


SUPPORT = [
    [("u", "Yo! Is there a way to see who sent me a Yo when the notification is gone?"), ("t", "Yo 👋 Open the chat list, the newest Yo is on top. A history view is planned."), ("u", "ah got it, thanks!")],
    [("u", "The app crashed right after I took a photo, twice now. iPhone 13 mini.")],
    [("u", "Can I use Yo on my iPad too?"), ("t", "Not yet, iPhone only for now. iPad is on the list."), ("u", "ok cool"), ("u", "and Android? my sister wants it")],
    [("u", "Love the app!!! 💜 Super simple. Please add dark purple app icon")],
    [("u", "I lost my phone. How do I get my name back? It was secured.")],
    [("u", "Notifications stopped working since the last update."), ("t", "Thanks! Could you open the app once and check Settings → Notifications? We fixed a bug in today's build."), ("u", "Works again ✅")],
    [("u", "Someone keeps sending me Yos at 3am lol. Can I block them?")],
    [("u", "日本語に対応していますか? (sorry, does it work in Japanese?)"), ("t", "Yo! Usernames work in romaji and with emoji. Japanese text is coming.")],
    [("u", "Group name doesn't update for others when I change it.")],
    [("u", "Bug: the Yo sound plays twice when the app is open."), ("t", "Got it, we see it too. Fix is in the next build.")],
    [("u", "Hi, how do I delete my account?")],
    [("u", "Videos longer than 10s don't send?")],
    [("u", "Yo"), ("t", "Yo 😄")],
    [("u", "Could you add a widget? Want to Yo my partner from the home screen.")],
]
CRASHES = [
    ("crash", {"exception": "EXC_BAD_ACCESS (SIGSEGV)", "details": "KERN_INVALID_ADDRESS at 0x0000000000000010",
               "frames": "0  Yo  ChatView.body.getter + 412\n1  SwiftUI  ViewGraph.updateOutputs + 220\n2  SwiftUI  GraphHost.flushTransactions + 96"}),
    ("crash", {"exception": "EXC_CRASH (SIGABRT)", "termination": "Namespace SPRINGBOARD, Code 0x8badf00d",
               "frames": "0  libsystem_kernel  __pthread_kill + 8\n1  Yo  CameraSession.start() + 188\n2  Yo  ComposeView.takePhoto() + 64"}),
    ("crash", {"exception": "EXC_BREAKPOINT (SIGTRAP)", "details": "Swift runtime failure: Index out of range",
               "frames": "0  Yo  GroupMembers.subscript.getter + 52\n1  Yo  GroupHeader.title + 140"}),
    ("crash", {"termination": "Jetsam: per-process limit", "details": "Memory 1.9 GB while uploading a video"}),
    ("error", {"domain": "NSURLErrorDomain", "code": -1001, "place": "Hub.fetchMessages", "message": "The request timed out."}),
    ("error", {"domain": "NSURLErrorDomain", "code": -1009, "place": "Hub.send", "message": "The Internet connection appears to be offline.", "severity": "expected"}),
    ("error", {"domain": "YoCore", "code": 17, "place": "Session.decrypt", "message": "untrusted identity: the contact reinstalled"}),
    ("error", {"domain": "APNs", "code": 410, "place": "Push.register", "message": "token no longer valid", "severity": "expected"}),
    ("error", {"domain": "NSCocoaErrorDomain", "code": 4, "place": "Keychain.read", "message": "Locked since restart: push arrived before first unlock", "severity": "expected"}),
    ("error", {"domain": "YoCore", "code": 3, "place": "Backup.upload", "message": "backup record too large (412 KB)"}),
    ("error", {"domain": "AVFoundation", "code": -11800, "place": "VideoExport.run", "message": "The operation could not be completed (-16364)"}),
    ("error", {"domain": "YoCore", "code": 29, "place": "Groups.apply", "message": "group revision behind: 14 < 15"}),
    # The hub's own: a push APNs refused (push-fail), grouped by reason and service.
    ("error", {"domain": "push", "code": "500 InternalServerError", "place": "APNs", "app": "hub",
               "details": "APNs 500 {\"reason\":\"InternalServerError\"}"}),
    ("crash", {"exception": "EXC_BAD_ACCESS (SIGBUS)", "frames": "0  libswiftCore  swift_retain + 12\n1  Yo  ImageCache.thumbnail(for:) + 210"}),
]
RESERVED = [("Yo", "the app"), ("Chatbot", "our bot"), ("STATUS", "ours"), ("admin", "staff"), ("support", "staff"),
            ("help", "staff"), ("team", "staff"), ("official", "impersonation"), ("example", "domain"), ("apple", "brand"),
            ("google", "brand"), ("root", "system"), ("security", "staff"), ("null", "system"), ("moderator", "staff"),
            ("press", "staff"), ("billing", "scam bait"), ("verified", "impersonation")]


def make_hub(path: str, rng: random.Random, now: int, n_users: int, live: bool) -> dict:
    """One fake hub database; returns facts the rest of the demo needs (ids by role)."""
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    midnight = now - now % DAY
    newest = ios(now - 4 * HOUR - 17 * 60_000)
    builds = [newest, ios(now - 2 * DAY - 3 * HOUR), ios(now - 5 * DAY - 7 * HOUR), ios(now - 9 * DAY)]
    users = []

    def signup_time(i):
        if i < 8:  # the first testers, weeks ago
            return now - rng.randint(15, 29) * DAY - rng.randint(0, DAY)
        if live and i >= n_users - 26:  # today's spike, mostly in the last hours
            return now - int(abs(rng.gauss(2.5, 2.2)) * HOUR) - rng.randint(0, HOUR)
        day = rng.choices(range(1, 15), weights=[3, 4, 5, 3, 2, 6, 3, 2, 2, 3, 1, 2, 1, 1])[0]
        return midnight - day * DAY + rng.randint(6 * HOUR, 23 * HOUR)

    spellings = names(rng, n_users)
    for i, name in enumerate(spellings):
        uid, created = rid(rng), min(now - 60_000, signup_time(i))
        db.execute("INSERT INTO account VALUES (?,?,?)", (uid, rid(rng, 32), created))
        db.execute("INSERT INTO account_key VALUES (?,?)", (rid(rng, 32), uid))
        db.execute("INSERT INTO account_name VALUES (2,?,?,?)", (skeleton(name).encode(), uid, name))
        db.execute("INSERT INTO account_contact_key VALUES (?,?,1)", (uid, rid(rng, 32)))
        db.execute("INSERT INTO account_profile VALUES (?,?)", (uid, rid(rng, 64)))
        db.execute("INSERT INTO account_storage VALUES (?,?,?,?)", (uid, rng.randint(1, 40), rid(rng, 96), created + rng.randint(0, now - created)))
        platform = rng.choices(["ios", "android", "dev"], weights=[86, 10, 4])[0]
        if platform == "ios":
            age = now - created
            app = rng.choices(builds, weights=[60 if age < 2 * DAY else 45, 25, 15, 8])[0]
        elif platform == "android":
            app = f"android/{rng.choice([3, 4, 5])}"
        else:
            app = "ios/1"
        for d in range(rng.choices([1, 2, 3], weights=[80, 16, 4])[0]):
            seen = max(created, now - int(rng.expovariate(1 / (2.5 * DAY))))
            push = 3 if platform == "android" else rng.choices([1, 2, 0], weights=[85, 5, 10])[0]
            db.execute("INSERT INTO account_device (id,user_id,device_key,auth_key,push_platform,push_token,created_at,"
                       "last_seen_at,app,registration_id,number,prekey_max) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (rid(rng), uid, rid(rng, 33), rid(rng, 32), push, rid(rng, 32) if push else b"",
                        created + d * rng.randint(0, DAY), seen, app if d == 0 else rng.choice(builds),
                        rng.randint(1, 16000), d + 1, rng.randint(20, 300)))
        if rng.random() < 0.35:
            db.execute("INSERT INTO account_backup VALUES (?,?,?,?,?,?)", (uid, rid(rng), rid(rng, 120),
                       created + rng.randint(60_000, max(120_000, now - created)), rid(rng, 32), None))
        users.append(uid)
    # Watches: some iPhone users have an Apple Watch on one of two builds, a few Android users a Wear OS watch on a dev
    # build (no release of either yet, so their builds have no state). A generator of their own keeps the rest as it was.
    w_rng, watch_builds = random.Random(712), ["watchos/" + ios(now - 3 * HOUR)[4:], "watchos/" + ios(now - 3 * DAY)[4:]]
    for uid, app, created in db.execute("SELECT d.user_id, min(d.app), a.created_at FROM account_device d"
                                        " JOIN account a ON a.id = d.user_id GROUP BY d.user_id").fetchall():
        kind = app.split("/")[0]
        if w_rng.random() < (0.18 if kind == "ios" else 0.3 if kind == "android" else 0):
            watch = w_rng.choice(watch_builds) if kind == "ios" else "wearos/3"
            number = db.execute("SELECT max(number) + 1 FROM account_device WHERE user_id = ?", (uid,)).fetchone()[0]
            db.execute("INSERT INTO account_device (id,user_id,device_key,auth_key,push_platform,push_token,created_at,"
                       "last_seen_at,app,registration_id,number,prekey_max) VALUES (?,?,?,?,0,X'',?,?,?,?,?,?)",
                       (rid(w_rng), uid, rid(w_rng, 33), rid(w_rng, 32), created, max(created, now - w_rng.randint(0, 2 * DAY)),
                        watch, w_rng.randint(1, 16000), number, 100))
    # OHTTP (#8): about a third of the devices came via /v1/ohttp lately (the hub's ohttp_at).
    db.execute("UPDATE account_device SET ohttp_at = last_seen_at WHERE abs(random()) % 3 = 0")
    # The new ways (#29): the versions the phones name, a few none.
    db.execute("UPDATE account_device SET version = CASE abs(random()) % 6 WHEN 0 THEN '1.1.0-RC2' WHEN 1 THEN '1.0.3'"
               " WHEN 2 THEN NULL ELSE '1.0.0-RC46' END WHERE app LIKE 'ios/%' OR app LIKE 'android/%'")
    # Attestation verdicts (spec 4.2), measured since three days ago, from a generator of their own so the rest of
    # the made-up world stays as it was.
    at_rng, since = random.Random(611), now - 3 * DAY
    for uid, app in db.execute("SELECT user_id, min(app) FROM account_device GROUP BY user_id").fetchall():
        platform = app.split("/")[0]
        if platform in ("ios", "android") and app != "ios/1" and at_rng.random() < 0.7:
            failed = at_rng.random() < 0.1
            reason = ("device_integrity" if platform == "android" else "invalid_assertion") if failed else None
            level = at_rng.choice(["strong", "device", "basic"]) if platform == "android" else None
            created = db.execute("SELECT created_at FROM account WHERE id = ?", (uid,)).fetchone()[0]
            start = max(since, created)
            db.execute("INSERT INTO account_attestation VALUES (?,?,?,?,?,?)", (uid, "failed" if failed else "attested", platform,
                       reason, level, start + at_rng.randint(0, max(1, now - start))))
    # The bots.
    for name, app in (("Chatbot", "chatbot/" + time.strftime("%Y%m%d%H%M", time.gmtime((now - 26 * HOUR) / 1000))), ("PING", "cli/7")):
        uid = rid(rng)
        db.execute("INSERT INTO account VALUES (?,?,?)", (uid, rid(rng, 32), now - 28 * DAY))
        db.execute("INSERT INTO account_name VALUES (2,?,?,?)", (skeleton(name).encode(), uid, name))
        db.execute("INSERT INTO account_device (id,user_id,device_key,auth_key,push_platform,push_token,created_at,last_seen_at,app)"
                   " VALUES (?,?,?,?,0,X'',?,?,?)", (rid(rng), uid, rid(rng, 33), rid(rng, 32), now - 28 * DAY, now - 600_000, app))
        db.execute("INSERT INTO account_backup VALUES (?,?,?,?,NULL,NULL)", (uid, rid(rng), rid(rng, 120), now - 20 * DAY))
    devices = [r[0] for r in db.execute("SELECT id FROM account_device")]
    # Yos waiting for their device; photos and videos until their last fetch.
    for _ in range(rng.randint(30, 55) if live else 4):
        db.execute("INSERT INTO message (device_id,envelope,received_at) VALUES (?,?,?)",
                   (rng.choice(devices), rid(rng, 180), now - int(rng.expovariate(1 / (6 * HOUR)))))
    # A few for a phone that has been off for days.
    for _ in range(3 if live else 0):
        db.execute("INSERT INTO message (device_id,envelope,received_at) VALUES (?,?,?)",
                   (devices[-1], rid(rng, 180), now - 2 * DAY - rng.randint(0, 8 * HOUR)))
    for _ in range(rng.randint(6, 14) if live else 1):
        db.execute("INSERT INTO message_blob VALUES (?,?,?,?,?,0,192,1)", (rid(rng), rng.choice(users), rng.randint(80_000, 9_000_000),
                   rng.randint(1, 4), now - rng.randint(0, 20 * HOUR)))
    db.execute("INSERT INTO account_device_gone VALUES (?,?)", (rid(rng), now - 3 * DAY))
    for dev in devices[:40]:
        for k in range(3):
            db.execute("INSERT INTO account_prekey VALUES (?,?,?,?,?)", (dev, k, rng.randint(1, 999), rid(rng, 33), rid(rng, 64)))
    # Groups: some made today and not changed since.
    for g in range(rng.randint(22, 30) if live else 2):
        fresh = g < 4 and live
        db.execute("INSERT INTO grp VALUES (?,?,?,?,?)", (rid(rng, 32), rid(rng, 97), 0 if fresh else rng.randint(1, 40),
                   rid(rng, 300), now - rng.randint(0, 6 * HOUR) if fresh else now - rng.randint(DAY, 12 * DAY)))
    # Deliveries per hour (8 days), a day curve with an evening peak, more today.
    hour0 = now // HOUR
    for h in range(hour0 - 8 * 24 + 1, hour0 + 1):
        local = (h + 1) % 24  # Berlin, roughly
        base = (8 if live else 1) + (34 if live else 3) * max(0, math.sin((local - 6) / 17 * math.pi))
        boost = 1.6 if h >= hour0 - 12 else 1.0
        n = int(rng.gauss(base * boost, base * 0.2))
        if h == hour0:
            n = n * (int(now % HOUR) // 60_000) // 60
        db.execute("INSERT INTO stat VALUES ('deliveries','',?,?)", (h, max(0, n)))
    # App round trips by proxy region, counted hourly (spec 4.1).
    for h in range(hour0 - 20 * 24, hour0 + 1):
        for region, weights in (("eu", [4, 6, 3, 1, 1]), ("am", [1, 4, 6, 3, 1]),
                                ("as", [1, 2, 3, 7, 2]), ("other", [1, 2, 5, 3, 2])):
            reports = rng.choices(range(5), weights, k=rng.randint(2, 20 if live else 4))
            db.executemany("INSERT INTO stat VALUES (?, '', ?, ?)",
                           [(f"rtt-{region}-{b}", h, reports.count(b)) for b in set(reports)])
    # Photos and videos today, per uploader.
    media_hours = {}
    for h in range(midnight // HOUR, hour0 + 1):
        local = (h + 1) % 24
        media_hours[h] = max(0, int(rng.gauss((2 if live else 0.2) + (7 if live else 0.5) * max(0, math.sin((local - 7) / 16 * math.pi)), 1.5)))
    total = sum(media_hours.values())
    uploaders = rng.sample(users, k=min(len(users), 18 if live else 2))
    for k, u in enumerate(uploaders):
        c = total // len(uploaders) + (1 if k < total % len(uploaders) else 0)
        if c:
            db.execute("INSERT INTO message_blob_quota VALUES (?,?,?,?)", (u, now // DAY, c, c * rng.randint(400_000, 3_000_000)))
        db.execute("INSERT INTO message_blob_quota VALUES (?,?,?,?)", (u, now // DAY - 1, rng.randint(1, 6), rng.randint(1, 9) * 1_000_000))
    # Support threads: (u)ser and (t)eam lines, the newest open ones unread; each by a random install id (16 bytes, hub
    # schema 9), never an account.
    threads = [rng.randbytes(16) for _ in range(len(SUPPORT) if live else 2)]
    # Reports: by an install (some of them the support threads'), about a user.
    for reason, age in [(1, 2 * HOUR), (2, 9 * HOUR), (1, DAY + 3 * HOUR), (3, 3 * DAY), (2, 6 * DAY), (1, 10 * DAY)][: 6 if live else 1]:
        a, b = rng.choice(threads) if rng.random() < 0.5 else rng.randbytes(16), rng.choice(users)
        db.execute("INSERT OR IGNORE INTO support_report VALUES (?,?,?,?)", (a, b, reason, now - age))
    photo_user = None
    for k, (uid, lines) in enumerate(zip(threads, SUPPORT)):
        t = now - int((k + rng.random()) * (11 * HOUR if k < 5 else DAY))
        if "photo" in lines[0][1]:
            photo_user = uid
        for j, (who, text) in enumerate(lines):
            t += rng.randint(3, 90) * 60_000
            t = min(t, now - 60_000)
            team = who == "t"
            answered = any(w == "t" for w, _ in lines[j + 1:])
            done = None if (not team and not answered and k % 3 != 2) else (t + 600_000 if not team else None)
            read = t + rng.randint(5, 120) * 60_000 if team and j < len(lines) - 1 or (team and rng.random() < 0.5) else None
            db.execute("INSERT INTO support (install,from_team,text,created_at,read_at,app_version,done_at) VALUES (?,?,?,?,?,?,?)",
                       (uid, int(team), text, t, read if read and read < now else None, newest if not team else "", done))
    # The hub's event counts (per kind and minute, nothing of who): 20 days, busier in the afternoon, few at night.
    for m in range((now // 60_000) - 20 * 1440, now // 60_000 + 1, 7):
        busy = 0.15 + 0.85 * max(0.0, 1 - abs((m // 60) % 24 - 15) / 9)
        # Since two days ago the hub keeps a bot's inbox apart (yo-in-bot); before, every Yo is a yo-in.
        apart = m >= now // 60_000 - 2 * 1440
        kinds = [("yo-in", 6 if live else 1), ("media-in", 1.2 if live else 0.2), ("group-create", 0.05 if live else 0.01)]
        if apart:
            kinds.append(("yo-in-bot", 1.5 if live else 0.3))
            kinds += [("bot-yo", 0.8 if live else 0.1), ("bot-media", 0.4), ("bot-media:Chatbot", 0.3), ("bot-media:PING", 0.1)]
        for kind, rate in kinds:
            n = sum(rng.random() < rate * busy / 3 for _ in range(3))
            if n:
                db.execute("INSERT INTO stat_minute VALUES (?,?,?)", (kind, m, n))
                out = kind.replace("-in", "-out", 1)
                if out != kind and not kind.endswith("-bot"):
                    db.execute("INSERT INTO stat_minute VALUES (?,?,?)", (out, m, n + rng.randint(0, 2)))
                if kind == "yo-in":  # the hub's own counts that follow the Yos: delivery latency, pushes
                    acked = n + rng.randint(0, 2)
                    lat = [0, 0, 0, 0]
                    # Most land within a second; "later" is a friend's phone that was offline (more of them at night).
                    off = 0.04 + 0.08 * (1 - busy)
                    for _ in range(acked):
                        r = rng.random()
                        lat[3 if r < off else 0 if r < off + 0.8 else 1 if r < off + 0.92 else 2] += 1
                    for k, c in zip(("latency-1s", "latency-5s", "latency-60s", "latency-slow"), lat):
                        if c:
                            db.execute("INSERT INTO stat_minute VALUES (?,?,?)", (k, m, c))
                    fail = sum(rng.random() < 0.015 for _ in range(n))
                    db.execute("INSERT INTO stat_minute VALUES (?,?,?)", ("push-ok", m, n - fail + rng.randint(0, 1)))
                    if fail:
                        db.execute("INSERT INTO stat_minute VALUES (?,?,?)", ("push-fail", m, fail))
                if kind == "media-in":  # each upload's bytes: photos of a few hundred KB, now and then a video
                    size = sum(int(rng.lognormvariate(12.6, 0.6)) if rng.random() < 0.9 else rng.randint(5, 40) * 1_000_000
                               for _ in range(n))
                    db.execute("INSERT INTO stat_minute VALUES (?,?,?)", ("media-in-bytes", m, size))
    # Every answer of the hub (a few dozen a minute in the day), its 4xx, 429 and 5xx; accounts deleted now and then.
    for m in range((now // 60_000) - 20 * 1440, now // 60_000 + 1, 7):
        busy = 0.15 + 0.85 * max(0.0, 1 - abs((m // 60) % 24 - 15) / 9)
        answers = int((60 if live else 6) * busy * 7 * rng.uniform(0.7, 1.3))
        for kind, n in (("http", answers), ("http-4xx", int(answers * rng.uniform(0.01, 0.04))),
                        ("http-429", int(rng.random() < 0.05)), ("http-5xx", (failed := int(rng.random() < (0.04 if live else 0.01)))),
                        ("http-5xx:" + ("mesh", "busy", "database-busy")[m % 3], failed),
                        ("account-gone", int(rng.random() < (0.004 if live else 0.001)))):
            if n:
                db.execute("INSERT INTO stat_minute VALUES (?,?,?)", (kind, m, n))
    # Crashes and errors, from a pool of installs (some of them the support threads').
    n_open = 0
    installs = threads + [rng.randbytes(16) for _ in range(30 if live else 4)]
    for k, (kind, payload) in enumerate(CRASHES if live else CRASHES[:3]):
        first = now - rng.randint(1, 13) * DAY - rng.randint(0, DAY)
        last = min(now - 120_000, first + rng.randint(0, now - first))
        done = int(k in (3, 9))
        n_open += not done
        cur = db.execute("INSERT INTO diag (kind,signature,count,first_seen,last_seen,app,os,model,payload,done) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (kind, hashlib.sha256(json.dumps(payload).encode()).hexdigest()[:24],
                    rng.choice([1, 1, 2, 3, 5, 8, 14, 41, 230]) if payload.get("severity") != "expected" else rng.randint(80, 900),
                    first, last, payload.get("app") or rng.choice(builds[:3]),
                    "" if payload.get("app") else rng.choice(["iOS 26.0.1", "iOS 26.1", "iOS 26.2"]),
                    "" if payload.get("app") else rng.choice(["iPhone15,2", "iPhone14,4", "iPhone16,1", "iPhone17,3", "iPhone13,2"]),
                    json.dumps(payload), done))
        # Which installs sent it on which day (a few, over its days; at most 90 days back).
        for _ in range(rng.randint(1, 6 if live else 2)):
            db.execute("INSERT OR IGNORE INTO diag_install VALUES (?,?,?)",
                       (cur.lastrowid, rng.choice(installs), rng.randint(first // DAY, last // DAY)))
    for d in range(now // DAY - 13, now // DAY + 1):
        crashes = rng.randint(0, 4 if live else 1)
        db.execute("INSERT INTO stat VALUES ('diagnostics:crash','',?,?)", (d * 24, crashes))
        # The same crashes as the hub's "crash" events, at a minute of their day (not after now): per hour on the page.
        for _ in range(crashes):
            m = rng.randint(d * 1440, min((d + 1) * 1440, now // 60_000 + 1) - 1)
            db.execute("INSERT INTO stat_minute VALUES (?,?,1) ON CONFLICT(kind, minute) DO UPDATE SET n=n+1", ("crash", m))
        db.execute("INSERT INTO stat VALUES ('diagnostics:error','',?,?)", (d * 24, rng.randint(2, 30 if live else 3)))
    db.execute("INSERT INTO diag_seen VALUES (?,1)", ("550e8400-e29b-41d4-a716-446655440000",))
    db.execute("INSERT INTO stat SELECT kind, '', minute / 60, sum(n) FROM stat_minute GROUP BY kind, minute / 60")
    db.execute("DELETE FROM stat_minute WHERE minute <= ?", (now // 60_000 - 120,))
    # The nodes' checks (`oy report`): live's off-site copy failed and its node never reported a backup; dev is
    # healthy. (The operator's rows of before, a pull and a restore test, count no more.)
    nodes = ["hub-12", "hub-14", "hub-15"] if live else ["hub-1"]
    db.executemany("INSERT INTO node_app VALUES (?, 'yo', '', ?)", [(n, now) for n in nodes])
    checks = [("backup", "hub-12", 1, "", now - 20 * 60_000, now - 20 * 60_000),
              ("offsite", "hub-12", 1, "", now - 20 * 60_000, now - 20 * 60_000),
              ("backup", "hub-14", 1, "", now - 5 * HOUR, now - 5 * HOUR),
              ("offsite", "hub-1", 0, "the upload failed", now - 30 * 60_000, now - 26 * HOUR),
              ("restore-test", "operator", 0, "the export failed", now - 26 * HOUR, now - 8 * DAY)] if live else [
             ("backup", "hub-1", 1, "", now - 10 * 60_000, now - 10 * 60_000),
             ("pull", "operator", 1, "", now - 30 * 60_000, now - 30 * 60_000)]
    db.executemany("INSERT INTO ops_report VALUES (?,?,?,?,?,?)", checks)
    # The svc-host services (Oy's synced tables): live's ping fine, its bot with one node's instance down and a Yo
    # unanswered; dev's ping fine. Seen "in the future": the instances stay up while the demo runs.
    db.executescript("""CREATE TABLE service (name TEXT PRIMARY KEY, app TEXT NOT NULL, args TEXT NOT NULL,
        enabled INTEGER NOT NULL, changed_at INTEGER NOT NULL) WITHOUT ROWID;
        CREATE TABLE service_instance (service TEXT NOT NULL, node TEXT NOT NULL, device INTEGER, link TEXT,
        link_until INTEGER, seen_at INTEGER NOT NULL, PRIMARY KEY (service, node)) WITHOUT ROWID;
        CREATE TABLE service_claim (service TEXT NOT NULL, id TEXT NOT NULL, node TEXT NOT NULL, round INTEGER NOT NULL,
        lease INTEGER NOT NULL, until INTEGER NOT NULL, done INTEGER NOT NULL, PRIMARY KEY (service, id)) WITHOUT ROWID;""")
    svcs, svc_nodes = (["ping", "chatbot"], ["hub-1", "hub-14", "hub-15"]) if live else (["ping"], ["hub-1"])  # the node stats' ids
    db.executemany("INSERT INTO service VALUES (?, 'yo', '[]', 1, ?)", [(s, now - DAY) for s in svcs])
    for s in svcs:
        for k, node in enumerate(svc_nodes):
            down = live and s == "chatbot" and k == 1
            db.execute("INSERT INTO service_instance VALUES (?, ?, ?, NULL, NULL, ?)", (s, node, k + 1, now - 10 * DAY if down else now + 365 * DAY))
        for i in range(rng.randrange(40, 120)):
            at = now - rng.randrange(24 * HOUR)
            db.execute("INSERT INTO service_claim VALUES (?, ?, ?, 1, 0, ?, ?)", (s, f"c{i}", svc_nodes[i % len(svc_nodes)], at + 30_000,
                                                                               0 if live and s == "chatbot" and i % 17 == 0 else 1))
    # Reserved names.
    for name, note in RESERVED if live else RESERVED[:4]:
        db.execute("INSERT INTO name_reserved VALUES (?,?,?,?)", (skeleton(name), name, note, now - 25 * DAY))
    db.commit()
    db.close()
    return {"threads": threads, "photo_user": photo_user, "media_hours": media_hours,
            "newest": newest, "internal": users[0]}


# ---- the fake hub admin API (what admin.py asks the hubs), on the fake databases -----------------------------------

class FakeHubs:
    def __init__(self, paths, on_change):
        self.paths, self.on_change, self.lock = paths, on_change, threading.Lock()

    def db(self, hub):
        return sqlite3.connect(self.paths[hub])

    def support(self, hub, suffix="", body=None, method=None):
        now = int(time.time() * 1000)
        if suffix == "stats":
            rng = random.Random(now // 60000)
            hubs = {}
            for name in ("paris", "seoul", "ohio"):
                kinds = {"accepted": 35, "delivered": 32, "push-ok-apns": 24, "push-ok-fcm": 9,
                         "push-fail-apns": 1, "push-fail-fcm": 1, "peer-hit": 3, "peer-miss": 1,
                         "sync-lt250": 12, "sync-lt500": 21, "sync-lt1000": 4, "sync-lt5000": 2, "sync-ge5000": 1}
                series = {k: [rng.randint(0, limit) for _ in range(144)] for k, limit in kinds.items()}
                series["peer-items"] = [hits * rng.randint(1, 3) for hits in series["peer-hit"]]
                series["sync-in"] = list(map(sum, zip(*(v for k, v in series.items() if k.startswith("sync-")))))
                for service, reason in (("apns", "unregistered"), ("fcm", "throttled")):
                    series[f"push-fail-{service}-{reason}"] = series[f"push-fail-{service}"]
                if name == "ohio":
                    series["mesh-stuck"] = [0] * 143 + [2]
                    series["mesh-check-skip"] = [0] * 143 + [1]
                hubs[name] = series
            return {"hubs": hubs}
        with self.lock, self.db(hub) as db:
            parts = suffix.split("/")
            if body is None and method is None and suffix == "messages":
                rows = [{"install": i, "at": a, "unread": n} for i, a, n in db.execute(
                    "SELECT lower(hex(s.install)),max(s.created_at),sum(s.from_team=0 AND s.done_at IS NULL) "
                    "FROM support s GROUP BY s.install "
                    "ORDER BY (sum(s.from_team=0 AND s.done_at IS NULL)>0) DESC,max(s.created_at) DESC")]
                return rows
            if body is None and method is None and parts[0] == "messages" and len(parts) == 2:
                user = bytes.fromhex(parts[1])
                return {"messages": [{"id": i, "from_team": bool(t), "text": x, "created_at": c, "read_at": r, "done_at": d}
                                     for i, t, x, c, r, d in db.execute("SELECT id,from_team,text,created_at,read_at,done_at FROM "
                                     "support WHERE install=? ORDER BY created_at,id", (user,))]}
            if parts[0] == "messages" and len(parts) == 2:  # a reply
                user = bytes.fromhex(parts[1])
                if not db.execute("SELECT 1 FROM support WHERE install=?", (user,)).fetchone():
                    raise OSError("409: no conversation")
                db.execute("INSERT INTO support (install,from_team,text,created_at) VALUES (?,1,?,?)", (user, body, now))
            elif parts[0] == "messages" and parts[-1] == "handled":
                db.execute("UPDATE support SET done_at=? WHERE install=? AND from_team=0 AND id<=? AND done_at IS NULL",
                           (now, bytes.fromhex(parts[1]), int(body)))
            elif parts[0] == "messages":  # messages/done/<id>
                db.execute("UPDATE support SET done_at=? WHERE id=?", (now if body == "1" else None, int(parts[-1])))
            else:
                raise ValueError(suffix)
        self.on_change()
        return {}

    def reserved(self, hub, method="GET", data=None, name=None):
        with self.lock, self.db(hub) as db:
            if method == "POST":
                for n in data:
                    spelling = (n if isinstance(n, str) else n["name"]).strip()
                    note = None if isinstance(n, str) else n.get("note")
                    db.execute("INSERT INTO name_reserved VALUES (?,?,?,?) ON CONFLICT(skeleton) DO UPDATE SET note=excluded.note",
                               (skeleton(spelling), spelling, note, int(time.time() * 1000)))
            elif method == "DELETE":
                db.execute("DELETE FROM name_reserved WHERE skeleton=?", (skeleton(name),))
            out = {"names": [r[0] for r in db.execute("SELECT spelling FROM name_reserved ORDER BY skeleton")],
                   "name_min": 3, "name_max": 32, "name_comparison": "skeleton",
                   "name_form": "NFC Latin letters, digits, underscore or emoji; no _ first, at least one letter or emoji"}
        if method != "GET":
            self.on_change()
        return out if method != "DELETE" else {}

    def diagnostics(self, hub, data):
        with self.lock, self.db(hub) as db:
            db.execute("UPDATE diag SET done=? WHERE id=?", (int(data["done"]), data["id"]))
        self.on_change()
        return []


# ---- the made-up server --------------------------------------------------------------------------------------------

# The demo's tables by their Murmur type (a live node says so in `oy status`; the admin reads it from oy_status.py).
DEMO_TABLE_TYPES = {**{t: {"type": "stray", "file": "stray.db", "copies": 2, "zones": 2}
                       for t in ("message", "message_blob", "support_report", "blob_done")},
                    **{t: {"type": "local", "file": "local.db"} for t in ("stat", "stat_minute", "stat_request", "diag", "diag_build",
                                                                         "diag_install", "diag_seen", "message_blob_quota")},
                    **{t: {"type": "synced", "file": "app.db"} for t in ("account", "account_device", "account_name", "account_backup",
                                                                         "account_attestation", "account_key", "account_prekey", "support",
                                                                         "grp", "name_reserved", "account_profile", "account_storage")}}


class FakeServer:
    def __init__(self, rng):
        self.rng, self.cpu, self.rx, self.tx, self.boot = rng, 9.0, 41_822_331_904, 12_904_118_272, time.time() - 6 * 86400 - 5 * 3600

    def stats(self, hub="live", with_nodes=True):
        r = self.rng
        self.cpu = min(95, max(2, self.cpu + r.gauss(0, 4)))
        rx_s, tx_s = abs(r.gauss(180_000, 90_000)), abs(r.gauss(95_000, 50_000))
        self.rx += int(rx_s * 3)
        self.tx += int(tx_s * 3)
        unit = lambda since, mem, restarts=0: {"state": "active", "sub": "running", "since": int(since), "restarts": restarts,  # noqa: E731
                                                "memory": mem, "cpu_ns": 9_812_000_000, "tasks": 14}
        return {
            "host": "oy-demo", "kernel": "6.8.0-88-generic", "uptime": time.time() - self.boot,
            "cpu": {"percent": round(self.cpu, 1), "cores": 4, "load": [round(self.cpu / 25, 2), 0.41, 0.37]},
            "memory": {"total": 8 << 30, "available": int((5.1 + r.random() * 0.2) * (1 << 30)), "swap_total": 2 << 30, "swap_free": int(1.9 * (1 << 30))},
            "disk": {"total": 160 << 30, "used": int(38.4 * (1 << 30)), "free": int(121.6 * (1 << 30))},
            "network": {"rx_per_s": rx_s, "tx_per_s": tx_s, "rx": self.rx, "tx": self.tx},
            "reboot": {"needed": False, "packages": []},
            "env": hub,
            "hub": {**unit(time.time() - 4 * 3600 - 1200, 61 << 20), "version": "3cf0c99 2026-11-19T13:02:00Z"},
            "hubs": {other: unit(time.time() - 26 * 3600, 23 << 20) for other in ("live", "dev") if other != hub},
            "tunnel": unit(self.boot, 38 << 20, 1),
            "failed_units": 0,
            "node_id": "hub-1" if hub == "live" else None,
            # The demo's dev environment is one node beside live's mesh of three, without node stats.
            **(self.mesh() if hub == "live" else {"mesh": {"node": "cdg", "version": "0.1.0", "at_ms": int(time.time() * 1000), "peers": {}}}),
            **({"nodes": self.nodes() if hub == "live" else [], "table_types": DEMO_TABLE_TYPES} if with_nodes else {}),
            "services": [{"label": "Chatbot", **unit(time.time() - 26 * 3600, 112 << 20)}] if hub == "live" else [],
            # The last hour, a point a minute, as admin.remember keeps it.
            "history": self.history(),
            # The last 24 hours, a point a quarter of an hour, as admin.remember_day keeps it.
            "history_day": self.history_day(),
            "history_days": [[int(time.time() // 86400) - 29 + i, 20 + (i * 7) % 25, 33 + (i * 3) % 9, 23.0 + i * 0.05, 90_000 + (i * 37_000) % 200_000, 40_000 + (i * 11_000) % 90_000] for i in range(30)],
        }

    def mesh(self):
        """The mesh as oy_status.py writes it (members by zone), each line its round trips as the nodes measure them."""
        now = int(time.time() * 1000)
        nodes = ("cdg", "icn", "ewr")
        base = {(0, 1): 252, (0, 2): 108, (1, 2): 139}
        views = {a: {b: {"online": True, "rtt_ms": round(base[tuple(sorted((i, j)))] + self.rng.uniform(-3, 3), 1),
                         "last_ok_ms": now - 1000} for j, b in enumerate(nodes) if j != i} for i, a in enumerate(nodes)}
        peers = {n: {**p, "view": views[n]} for n, p in views[nodes[0]].items()}
        return {"mesh": {"node": nodes[0], "version": "0.1.0", "at_ms": now, "peers": peers}}

    def nodes(self):
        """Three nodes as oy_node_stats.py writes them (stats.json "nodes"): CDG leader, ICN and EWR learners."""
        now = int(time.time() * 1000)
        hour, minute = now // HOUR, now // 60000
        start = minute - minute % 10 - 143 * 10
        r = random.Random(hour)

        def counts(reports):
            out = {k: [0] * 24 for k in ("http", "http-4xx", "http-5xx", "error")}
            for h in range(24):
                out["http"][h] = 4000 + r.randrange(4000)
                out["http-4xx"][h] = r.randrange(40)
                out["http-5xx"][h] = int(r.random() < .05)
                out["error"][h] = r.randrange(2)
            for region, weights in reports.items():
                for b, w in enumerate(weights):
                    out[f"rtt-{region}-{b}"] = [r.randrange(w + 1) for _ in range(24)]
            return out

        def series(base, spread, fail=0.0):
            return [[round(base + spread * math.sin(i / 9) + r.random() * spread / 3, 1), 0] if r.random() > fail else [None, 1]
                    for i in range(144)]

        def one(id, zone, role, reports, edge, mesh, colo, share=0.66, updates=None):
            return {"updates": updates or {"checked": now // 1000 - 600, "packages": 0, "security": 0, "oldest_s": None, "reboot_s": None},
                    "id": id, "zone": zone, "role": role, "lag": 0, "leader_heard_ms": None if role == "leader" else r.randrange(900),
                    "at_ms": now - 20_000, "hour": hour, "errors": {}, "counts": counts(reports),
                    "serving": True,
                    "holding": {"rows": {"message": int(9000 * share), "message_blob": int(4200 * share), "support_report": int(14 * share) + 2,
                                         "blob_done": int(800 * share)}, "blob_bytes": int(1.1e9 * share), "synced_bytes": 160_000_000,
                                "stray_bytes": int(1.4e8 * share), "local_bytes": 30_000_000},
                    "units": {u: {"state": "active", "sub": "running", "since": now // 1000 - 9 * 3600, "restarts": 0}
                              for u in ["oy.service"] + ([] if role == "leader" else ["cloudflared-oy.service"])},
                    "probe": {"step": 10, "start_min": start, "edge": series(edge, edge / 4), "cold": series(edge * 3, edge),
                              "mesh": {k: series(v, 4, 0.01) for k, v in mesh.items()},
                              "last": {"warm": edge, "cold": edge * 3, "colo": colo, "mesh": mesh}}}
        return [one("hub-1", "cdg", "leader", {"eu": [5, 3, 1, 0, 0], "am": [0, 0, 1, 1, 1]}, 9, {"hub-14": 248, "hub-15": 104}, "LHR", 0.92,
                    {"checked": now // 1000 - 600, "packages": 5, "security": 1, "oldest_s": 9 * 3600, "reboot_s": None}),
                one("hub-14", "icn", "learner", {"as": [1, 2, 2, 1, 0]}, 17, {"hub-1": 249, "hub-15": 150}, "ICN", 0.61,
                    # pending past the day unattended-upgrades takes: the Status' yellow
                    {"checked": now // 1000 - 600, "packages": 3, "security": 3, "oldest_s": 30 * 3600, "reboot_s": None}),
                one("hub-15", "ewr", "learner", {"am": [2, 3, 1, 0, 0]}, 12, {"hub-1": 105, "hub-14": 151}, "EWR", 0.47)]

    def history(self):
        if not hasattr(self, "past"):
            r, t0 = random.Random(7), int(time.time() // 60) * 60_000
            cpu = 20.0
            self.past = []
            for i in range(60):
                cpu = min(96, max(3, cpu + r.gauss(0, 8) + (30 if i in (41, 42) else 0)))
                self.past.append([t0 - (59 - i) * 60_000, round(cpu, 1), round(33 + r.random() * 4, 1), 24.0,
                                  abs(r.gauss(180_000, 90_000)), abs(r.gauss(95_000, 50_000))])
        return self.past

    def history_day(self):
        if not hasattr(self, "day"):
            r, q0 = random.Random(11), int(time.time() // 900) * 900_000
            self.day = []
            for i in range(96):
                at = q0 - (95 - i) * 900_000
                hour = time.gmtime(at / 1000).tm_hour + time.gmtime(at / 1000).tm_min / 60
                busy = 0.5 + 0.5 * math.sin((hour - 9) / 24 * 2 * math.pi)  # quiet at night, busiest in the evening
                self.day.append([at, round(max(2, 6 + 22 * busy + r.gauss(0, 4) + (35 if i in (62, 63) else 0)), 1),
                                 round(31 + 5 * busy + r.random(), 1), round(23.6 + i * 0.008, 1),
                                 abs(r.gauss(60_000 + 240_000 * busy, 40_000)), abs(r.gauss(30_000 + 120_000 * busy, 20_000))])
        return self.day

    def updates(self):
        now = time.time()
        return {"at": now, "errors": [], "status": "warn",
                "apt": {"packages": 5, "security": 1, "security_since": now - 9 * 3600, "checked": now - 420},
                "reboot": False, "reboot_packages": [], "running_kernel": "6.8.0-88-generic", "installed_kernel": "6.8.0-88-generic",
                "unattended": "2026-11-19 06:14:02,118 INFO Starting unattended upgrades script\n2026-11-19 06:14:40,903 INFO All upgrades installed",
                "last_upgrade_trigger": "Thu 2026-11-19 06:14:01 UTC", "next_reboot": "Sun 2026-11-22 04:00:00 UTC",
                "current_release": "Ubuntu 24.04.3 LTS", "release": {"checked": now - 3600, "result": "No new release found"}}


# ---- wiring ---------------------------------------------------------------------------------------------------------

BADGE_CSS = """.demo-badge { margin-left: 8px; padding: 3px 8px; border-radius: 6px; background: #f5c542; color: #000;
  font-size: 11px; font-weight: 800; letter-spacing: .12em; text-transform: uppercase; align-self: center; }
"""


def loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


class FakeLive:
    """The hub's live stream (/v1/admin/live) as the admin reads it: a Yo every `every` seconds or so (now and then a
    photo), the hub's keep-alive comment after 15 s without one."""

    def __init__(self, rng: random.Random, every: float):
        self.rng, self.every, self.lines = rng, every, []

    def readline(self) -> bytes:
        if not self.lines:
            wait = self.rng.expovariate(1 / self.every)
            time.sleep(min(wait, 15))
            kind = "media" if self.rng.random() < 0.15 else "yo"
            self.lines = [b":\n", b"\n"] if wait >= 15 else [f'data: {{"k":"{kind}"}}\n'.encode(), b"\n"]
        return self.lines.pop(0)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def level_rows(hub, state, now):
    """(metric, hour, value) for the hubs' levels from the demo's JSON files in `state` for `hub`; none past this hour."""
    H, D = 3600 * 1000, 86400 * 1000

    def load(name):
        try:
            with open(os.path.join(state, name)) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    out = []
    for day, n in (load("active-days.json").get(hub) or {}).items():
        if day.isdigit() and isinstance(n, int):
            out.append(("active-24h", (int(day) + 1) * D, n))
    queue = load("queue.json").get(hub) or {}
    for slots, at in ((queue.get("hours") or {}, lambda k: k + 1), (queue.get("days") or {}, lambda k: (k + 1) * D)):
        for key, value in slots.items():
            if key.isdigit() and isinstance(value, list) and len(value) == 2:
                out += [("queue-envelopes", at(int(key)), value[0]), ("queue-media-bytes", at(int(key)), value[1])]
    for point in load("problems-open.json").get(hub) or []:
        if isinstance(point, dict) and isinstance(point.get("t"), int):
            hour = point["t"] // H + 1
            out += [("open-errors", hour, point.get("errors_open", 0)), ("open-crashes", hour, point.get("crashes_open", 0))]
    return [(k, h, int(v or 0)) for k, h, v in out if h <= now // H]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--demo", action="store_true", help="required: serve without Access or login, fake data only")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--lan", action="store_true", help="allow a non-loopback --host (fake data only, no login)")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--users", type=int, default=120)
    ap.add_argument("--seed", type=int, default=None, help="same world on every start")
    args = ap.parse_args()
    if not (args.demo or os.environ.get("YO_ADMIN_DEMO") == "1"):
        sys.exit("demo.py serves the admin without authentication: pass --demo (or YO_ADMIN_DEMO=1) to start it")
    if not loopback(args.host) and not args.lan:
        sys.exit(f"refusing {args.host}: the demo listens on a loopback address only")

    rng = random.Random(args.seed)
    now = int(time.time() * 1000)
    state = tempfile.mkdtemp(prefix="yo-admin-demo-")
    atexit.register(shutil.rmtree, state, True)
    paths = {"live": os.path.join(state, "hub.sqlite"), "dev": os.path.join(state, "hub-dev.sqlite")}
    live = make_hub(paths["live"], rng, now, args.users, True)
    make_hub(paths["dev"], rng, now, 9, False)

    def write(name, data):
        with open(os.path.join(state, name), "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))

    write("hub.env", "YO_MIN_APP=" + ios(now - 7 * DAY) + "\n")
    write("hub-dev.env", "")
    write("version-chatbot", "a1b2c3d " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime((now - 26 * HOUR + 120_000) / 1000)) + "\n")
    write("chatbot.json", {"contacts": 87})
    hub_hex = lambda b: b.hex().upper()  # noqa: E731
    write("feedback-done.json", [])
    today = now // DAY
    write("active-days.json", {"live": {str(d): max(3, int(args.users * (0.18 + 0.32 * (1 - (today - d) / 30)) * rng.uniform(0.8, 1.15)) - (today - d))
                                        for d in range(today - 29, today)},
                               "dev": {str(d): rng.randint(1, 4) for d in range(today - 20, today)}})
    # Versions per day (current, update out, must update, unknown): three weeks of history, a release every few days
    # (current falls, then climbs back as people update), the minimum raised once.
    def version_history(n_days, size):
        out, release = {}, today - n_days
        for d in range(today - n_days, today):
            if (d - release) >= rng.choice([4, 5, 6]):
                release = d
            k = d - release
            seen = max(4, int(size * rng.uniform(0.25, 0.45)))
            cur = min(0.92, 0.18 + 0.2 * k + rng.uniform(-0.04, 0.04)) if k else rng.uniform(0.08, 0.2)
            must = rng.uniform(0.02, 0.08) if d > today - 9 else 0
            unk = rng.uniform(0.03, 0.07)
            c, m, u = round(seen * cur), round(seen * must), round(seen * unk)
            out[str(d)] = [c, max(0, seen - c - m - u), m, u]
        return out
    # Devices per build: the hub's builds and three older ones, each release taken up over a day or two (the share on
    # a build or newer rises as 1 - e^(-age/1.2 days)), a few Android and dev builds beside them.
    releases = [now - 21 * DAY, now - 17 * DAY - 5 * HOUR, now - 13 * DAY, now - 9 * DAY, now - 5 * DAY - 7 * HOUR,
                now - 2 * DAY - 3 * HOUR, now - 4 * HOUR - 17 * 60_000]

    def builds_at(ms, size):
        up = [1.0] + [1 - math.exp(-max(0, ms - r) / (1.2 * DAY)) if ms > r else 0.0 for r in releases[1:]] + [0.0]
        seen = max(4, int(size * rng.uniform(0.3, 0.4)))
        row = {ios(r): round(seen * 0.92 * (up[i] - up[i + 1])) for i, r in enumerate(releases) if ms >= r}
        row.update({"android/4": max(1, round(seen * 0.05)), "ios/1": 1, "wearos/3": max(1, round(seen * 0.02))})
        if ms >= now - 3 * DAY:
            row["watchos/" + ios(now - 3 * DAY)[4:]] = max(1, round(seen * 0.06))
        return {a: n for a, n in row.items() if n > 0}

    def build_history(size, n_days):
        days = {str(d): builds_at(d * DAY + DAY - 1, size) for d in range(today - n_days, today)}
        hours = {str(h): builds_at(h * HOUR + HOUR - 1, size) for h in range(now // HOUR - 47, now // HOUR)}
        return days, hours

    vh = {"live": version_history(21, args.users), "dev": version_history(10, 9)}
    for hub_name, size, n_days in (("live", args.users, 21), ("dev", 9, 10)):
        vh[hub_name + "_build_days"], vh[hub_name + "_build_hours"] = build_history(size, n_days)
    write("version-days.json", vh)
    # The queue over 48 hours and 30 days: Yos waiting for offline phones, the bytes of media waiting.
    def queue_at(k):
        yos = max(0, int(40 + 25 * math.sin(k / 5) + rng.gauss(0, 6)))
        return [yos, yos * rng.randint(60_000, 140_000)]
    write("queue.json", {"live": {"hours": {str(h): queue_at(h) for h in range(now // HOUR - 47, now // HOUR)},
                                  "days": {str(d): queue_at(d) for d in range(today - 30, today)}}})
    # The active users and the queue into the hubs' levels (`level_rows`).
    for hub_name, path in paths.items():
        with sqlite3.connect(path) as db:
            db.executemany("INSERT OR IGNORE INTO stat(metric,hour,value) VALUES (?, ?, ?)", level_rows(hub_name, state, now))
            # Active accounts (seen within 48 hours), sampled hourly for the last five days: the line starts when data does.
            db.executemany("INSERT OR IGNORE INTO stat(metric,hour,value) VALUES ('active-48h', ?, ?)",
                           [(h, int(args.users * (0.5 + 0.1 * math.sin(h / 9)) + (h - now // HOUR))) for h in range(now // HOUR - 119, now // HOUR + 1)])
            # Installs by source (48-hour window), sampled hourly for the last 48 hours.
            scale = args.users if hub_name == "live" else 9
            sources = [("ios", 0.56), ("play", 0.19), ("fdroid", 0.14), ("github", 0.05), ("android", 0.04), ("cli", 0.02)]
            db.executemany("INSERT OR IGNORE INTO stat(metric,hour,value) VALUES (?, ?, ?)",
                           [(f"source:{k}", h, max(1, round(scale * 0.65 * w))) for h in range(now // HOUR - 47, now // HOUR + 1)
                            for k, w in sources])
    hours = {str(h): n for h, n in live["media_hours"].items()}
    for h in range(now // HOUR - 47, min(live["media_hours"])):
        hours[str(h)] = max(0, int(rng.gauss(5, 3)))
    write("media-hours.json", {"live": {"day": today, "count": sum(live["media_hours"].values()), "at": now, "hours": hours}})

    env = {
        # admin.py's required settings: unusable values, never a real secret; authentication is replaced below.
        "ADMIN_USER": "demo", "ADMIN_PASSWORD_HASH": "disabled$0$0$0$AA==$AA==", "ADMIN_SESSION_KEY": os.urandom(32).hex(),
        "ACCESS_TEAM": "demo.invalid", "ACCESS_AUD": "demo", "ADMIN_ORIGIN": f"http://{args.host}:{args.port}",
        "ADMIN_LISTEN": args.host, "ADMIN_PORT": str(args.port),
        "STATE_DIRECTORY": state, "ADMIN_USERS_FILE": os.path.join(state, "users.json"),
        "ADMIN_REQUEST_FILE": os.path.join(state, "want"),
        # The example's two environments (admin.example.toml) on the fake databases; no hub is ever reached.
        "ADMIN_CONFIG": write_config(state, live={
            "hub_url": "http://demo.invalid", "data": paths["live"], "env_file": os.path.join(state, "hub.env"),
            "status_dir": state, "services": {
                "db": os.path.join(state, "services.sqlite"), "units": [{"label": "Chatbot", "unit": "chatbot.service"}],
                "version_file": os.path.join(state, "version-chatbot"), "version_app": "chatbot"}},
            dev={"hub_url": "http://demo.invalid", "data": paths["dev"], "env_file": os.path.join(state, "hub-dev.env"),
                 "status_dir": state}),
    }
    os.environ.update(env)

    # Nothing in this process may reach the network: every hub call is answered by FakeHubs.
    def no_network(*a, **k):
        raise OSError("demo: no network")
    urllib.request.urlopen = no_network

    import users as collector_module  # noqa: E402
    # The demo's hubs have no synced statistics: each node's last 24 hours made up (Yos, the apps' round trips).
    # Each node's own answer times, made up: [answers, p50, p90, p99] ms per kind; "" the mesh's.
    ping = lambda n, p50, p90, p99, c, e: {"ping": [n, p50, p90, p99], "ping-client": [n, c, c * 2, c * 3], "ping-edge": [n, e, e * 2, e * 3]}
    times = {"hub-1": {"send": [4200, 2, 3, 22], "fetch": [9100, 3, 110, 250], "lookup": [2100, 1, 216, 360], **ping(15400, 58, 96, 210, 30, 24)},
             "hub-14": {"send": [6100, 2, 6, 25], "fetch": [12000, 1, 255, 400], "lookup": [3300, 0, 250, 360], **ping(21400, 71, 132, 280, 45, 22)},
             "hub-15": {"send": [2300, 3, 6, 10], "fetch": [5000, 110, 140, 170], "lookup": [1200, 0, 110, 220], **ping(8500, 64, 118, 240, 38, 20)},
             "": {"send": [12600, 2, 5, 24], "fetch": [26100, 4, 250, 400], "lookup": [6600, 1, 216, 360], **ping(45300, 66, 121, 260, 40, 22),
                   # How far requests travel to the node (tens of km), and the ping by the data centre's continent.
                   "colo-km10": [45300, 650, 991, 1590], "ping-eu": [21000, 60, 98, 200], "ping-am": [12000, 90, 160, 300],
                   "ping-as": [9000, 150, 385, 600], "ping-other": [3300, 120, 240, 420]}}
    collector_module.answer_ranges = lambda db, hour: {r: times for r in ("1", "7", "30", "0", "-1")}

    def ping_series(db, hour):
        """The mesh's ping p90 per hour (48) and day (60), made up: slow (around 520 ms) until a relay ten days ago,
        then around 260 ms; a little worse in the evening; per region apart (Asia the slowest)."""
        r = random.Random(7)
        level = lambda day: 520 if day < hour // 24 - 10 else 260  # noqa: E731
        add = {"eu": -60, "am": 20, "as": 140, "other": 60}
        hours = {str(h): round(level(h // 24) + 40 * math.sin(h / 24 * math.tau) + r.random() * 30) for h in range(hour - 48, hour)}
        days = {str(d): round(level(d) + r.random() * 40) for d in range(hour // 24 - 59, hour // 24 + 1)}
        return {"hours": {"ping": hours, **{f"ping-{k}": {h: v + a for h, v in hours.items()} for k, a in add.items()}},
                "days": {"ping": days, **{f"ping-{k}": {d: v + a for d, v in days.items()} for k, a in add.items()}}}
    collector_module.ping_series = ping_series
    collector_module.node_hour = lambda db, now_ms: {"hub-1": {"yo_in": 77, "yo_out": 75}, "hub-14": {"yo_in": 110, "yo_out": 104},
                                                     "hub-15": {"yo_in": 40, "yo_out": 41}}
    collector_module.node_24h = lambda db, hour, hours=24: {
        "hub-1": {"yo_in": 1840, "yo_out": 1795, "rtt": [120, 260, 90, 30, 12]},
        "hub-14": {"yo_in": 2630, "yo_out": 2580, "rtt": [40, 180, 210, 120, 40]},
        "hub-15": {"yo_in": 960 * max(1, (hours or 999) // 24), "yo_out": 990, "rtt": [10, 60, 140, 90, 30]}}
    import admin  # noqa: E402

    server, lock = FakeServer(rng), threading.Lock()

    def collect(tick=False):
        """users.json from the fake databases with the real collector; on a tick the live hub moves a little."""
        with lock:
            t = int(time.time() * 1000)
            if tick:
                with sqlite3.connect(paths["live"]) as db:
                    db.execute("INSERT INTO stat VALUES ('deliveries','',?,?) ON CONFLICT(metric,key,hour) DO UPDATE SET value=value+excluded.value",
                               (t // HOUR, rng.randint(0, 6)))
                    db.execute("UPDATE account_device SET last_seen_at=? WHERE id IN (SELECT id FROM account_device ORDER BY random() LIMIT ?)",
                               (t, rng.randint(0, 2)))
                    # Yos arriving now, for the header's live strip.
                    for kind, n in (("yo-in", rng.randint(0, 9)), ("media-in", rng.randint(0, 2)), ("yo-in-bot", rng.randint(0, 3))):
                        if n:
                            db.execute("INSERT INTO stat VALUES (?, '', ?, ?) ON CONFLICT(metric,key,hour) DO UPDATE SET value=value+excluded.value",
                                       (kind, t // HOUR, n))
                            db.execute("INSERT INTO stat_minute VALUES (?,?,?) ON CONFLICT(kind, minute) DO UPDATE SET n=n+?",
                                       (kind, t // 60_000, n, n))
                    db.execute("DELETE FROM stat_minute WHERE minute <= ?", (t // 60_000 - 120,))
            out = collector_module.collect(lambda previous: server.updates())
            live_out = out["live"]
            write("status-last.json", {"at": int(time.time()) - 17 * 60, "users": live_out["total"], "since": live_out["total"] - (args.users - 14),
                                       "up": 4, "total": 4, "load": 0.42, "crashes": live_out["diagnostics_open"], "sent": True})

    def ticker():
        while True:
            time.sleep(30)
            try:
                collect(tick=True)
            except Exception as e:  # noqa: BLE001
                print(f"demo: collect: {e}", flush=True)

    collect()
    threading.Thread(target=ticker, daemon=True).start()

    # The outages of the last days (incidents.py), made up: one not seen yet, one seen, one of a backup, two rollouts.
    t = int(time.time() * 1000)
    inc = lambda ago_h, s, kind, nodes, cause, planned=False: {  # noqa: E731
        "kind": kind, "start": t - int(ago_h * HOUR), "end": t - int(ago_h * HOUR) + s * 1000, "nodes": nodes, "cause": cause, "planned": planned}
    admin.INCIDENTS.found("live", [
        inc(3, 9, "mesh", ["hub-15"], "hub-15, the leader, lost the mesh; hub-14 took over. Reads failed on hub-1 and hub-14"),
        inc(5.5, 840, "maintenance", ["hub-14", "hub-15", "hub-1"], "The hub restarted on hub-14, hub-15 and hub-1", True),
        inc(52, 501, "service", ["hub-1", "hub-14", "hub-15"], "ping and chatbot ran on no node"),
        inc(120, 2400, "unit", ["hub-14"], "logrotate.service failed on hub-14"),
        inc(170, 1100, "maintenance", ["hub-1"], "hub-1 rebooted", True)], None, t)

    hubs = FakeHubs(paths, collect)
    admin.support_request = hubs.support
    admin.reserved_request = hubs.reserved
    admin.diagnostics_request = hubs.diagnostics
    admin.stats = server.stats
    admin.live_stream = lambda hub: FakeLive(rng, 3 if hub == "live" else 40)
    # No Access and no login: everyone who reaches 127.0.0.1 is "demo". POSTs only from this page's own origin.
    origins = {f"http://{args.host}:{args.port}", f"http://localhost:{args.port}", f"http://127.0.0.1:{args.port}"}
    if args.lan:  # every address of this machine on the port
        import socket
        origins |= {f"http://{a}:{args.port}" for a in {i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None)} | {socket.gethostname()}}
    admin.access_user = lambda token: "demo@localhost"
    admin.session_valid = lambda cookie, who: True
    origins |= set(filter(None, os.environ.get("YO_DEMO_ORIGINS", "").split()))  # e.g. a tailscale serve URL
    admin.Admin.same_origin = lambda self: self.headers.get("Origin") in origins | {None}

    read_snapshot = admin.collector.snapshot

    def snapshot(timeout=3, after=None, hub=None):
        if after is not None:
            collect()
        return read_snapshot(hub=hub)
    admin.collector.snapshot = snapshot
    page = admin.page

    def demo_page(name):
        if name == "demo.css":
            return BADGE_CSS.encode()
        body = page(name)
        if name == "dashboard.html":
            body = body.replace(b'<link rel="stylesheet" href="/app.css">', b'<link rel="stylesheet" href="/app.css">\n<link rel="stylesheet" href="/demo.css">')
            body = body.replace(b'<span class="logo">Yo</span>', b'<span class="logo">Yo</span><span class="demo-badge" title="made-up data, not the live hub">Demo</span>')
            body = body.replace(b"<title>Yo admin</title>", b"<title>Yo admin (demo)</title>")
        return body
    admin.page = demo_page
    admin.FILES["/demo.css"] = "text/css; charset=utf-8"
    admin.HEADERS.pop("Strict-Transport-Security", None)  # plain HTTP on loopback: no HSTS

    print(f"yo-admin demo: http://{args.host}:{args.port}  (state {state}, fake data only)", flush=True)
    admin.ThreadingHTTPServer.daemon_threads = True
    httpd = admin.ThreadingHTTPServer((args.host, args.port), admin.Admin)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
