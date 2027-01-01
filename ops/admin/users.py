#!/usr/bin/env python3
"""What the hubs know about their users, for the admin page: read-only from each environment's data (envs.py: the
admin's configuration), every 30 s (a systemd timer, as a hub's user, see murmur_db). The default environment is
collected every time, another one while the page shows it (a want-NAME marker). A hub's data is an Oy node's Murmur
data dir (or a single SQLite file, for the tests). Writes ADMIN_USERS_FILE, which the admin page serves after its
login. Python's standard library only.

Per user: the name (as the hub keeps it, its skeleton), the user id, when it signed up, when one of its devices was
last seen (to the day: the hub writes it once a day, spec 4.2), its devices, whether they get pushes, whether the
account is secured (a backup record), how many messages wait for it and how many signed requests (to strangers,
spec 3.3) it sent in the last 24 hours. No IP addresses: the hub never stores them.
"""

import hashlib
import contextlib
import json
import os
import sqlite3
import tomllib
import time
import subprocess
import shlex
import re
import glob
import datetime
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves this file's folder out
import envs  # noqa: E402
import rows  # noqa: E402

OUT = os.environ.get("ADMIN_USERS_FILE", "./users.json")
# ADMIN_PROFILE=1: each part's CPU time, the slowest on stderr (dev/bench_collector.py).
PROFILE = {"": 0} if os.environ.get("ADMIN_PROFILE") == "1" else None
DAY_MS = 86400 * 1000
WEEK_MS = 7 * DAY_MS
LIMIT = 1000  # rows per hub; the totals count everyone
# The users table's rows: every account up to USERS_LIMIT (the most recently seen first beyond it; the page sorts
# them and draws the first rows of its order). 1,000 was too few: on a hub with more people seen in a day, every row
# was today's, and the shares the page derives from the list (Secured, Attested over time) counted only them. A big
# dev hub's thousands of never-seen test accounts stay out of users.json (about 0.5 KB a user).
USERS_LIMIT = 1_000_000

USERS = """
SELECT u.id, u.created_at,
       (SELECT coalesce(spelling, value) FROM account_name WHERE user_id = u.id AND kind = 2 LIMIT 1),
       count(d.id), max(d.last_seen_at), max(d.push_platform), max(length(d.push_token) > 0),
       b.updated_at,
       coalesce(q.n, 0),
       max(d.app)
FROM account u
LEFT JOIN account_device d ON d.user_id = u.id
LEFT JOIN account_backup b ON b.user_id = u.id
LEFT JOIN (SELECT d.user_id, count(*) AS n FROM message m JOIN account_device d ON d.id = m.device_id GROUP BY d.user_id) q
       ON q.user_id = u.id
GROUP BY u.id
ORDER BY max(d.last_seen_at) DESC, u.created_at DESC
LIMIT ?
"""

# Reports (spec 4): which install reported whom, why, when; newest first. No content: the hub has none. The
# reporter is a random install id (hub schema 9), never an account: no name to look up. Reports against bots
# (account.bot, spec 2.1) are left out: people report a bot that answered them, which is the bot working.
REPORTS = """
SELECT r.reporter, r.reported_id, (SELECT coalesce(spelling, value) FROM account_name WHERE user_id = r.reported_id AND kind = 2),
       r.reason, r.created_at
FROM support_report r {bot_filter}
ORDER BY r.created_at DESC LIMIT ?
"""
REASONS = {1: "spam", 2: "abuse", 3: "other"}
PUSH = {0: None, 1: "APNs", 2: "APNs (sandbox)", 3: "FCM", 4: "UnifiedPush"}
# Push, three ways per account: "token" (a device has one: APNs, FCM or UnifiedPush), "connection" (none, but an
# Android build without Google's services, F-Droid's or the GitHub APK: it is woken by its own connection, by design
# without a token), "off" (none at all: notifications refused, or no token yet).
FLOSS_SOURCES = ("fdroid", "github")
PUSH_SHARE_MS = 30 * DAY_MS  # the share counts accounts seen in this window


def floss_device(app, version, play_seen: bool) -> bool:
    """An Android build without FCM: its version names F-Droid or GitHub as its source (Yo-App's `+source`), or, with
    no source named, an account Play Integrity never saw (the Play build asks it at sign-up; the others never do)."""
    if not str(app or "").startswith("android/"):
        return False
    version = str(version or "")
    if "+" in version:
        return version.rpartition("+")[2] in FLOSS_SOURCES
    return not play_seen


def push_state(devices, play_seen: bool) -> str:
    """An account's push (PUSH_STATES) from its devices: (app, version, has a token)."""
    if any(token for _, _, token in devices):
        return "token"
    if any(floss_device(app, version, play_seen) for app, version, _ in devices):
        return "connection"
    return "off"


def not_a_person(u, bot_ids, bots) -> bool:
    """A bot, a service or the CLI: marked a bot (PUT /v1/bot, as the services' accounts are), or every device one of
    the environment's bot_apps or the CLI."""
    platforms = {str(d.get("app") or "").split("/")[0] for d in u.get("device_list") or []}
    return bytes.fromhex(u["id"]) in bot_ids or bool(platforms and platforms <= set(bots) | {"cli"})


# Stale: an account older than STALE_AGE_MS that was never active after the UTC day it signed up on. Active is the
# latest of: any device's last seen (every signed request, by the app in front or woken by a push; the hub writes it
# to the hour, at most once in 24 hours, so a request within a day of the last write is not recorded), a device added
# later, its backup and its storage written. Only shown: nothing is deleted. Bots, services and the CLI never are.
STALE_AGE_MS = 8 * 7 * DAY_MS


def is_stale(created, active, now) -> bool:
    """Older than STALE_AGE_MS, and nothing after its sign-up's UTC day (`active`: the latest activity, or None)."""
    if not created or created > now - STALE_AGE_MS:
        return False
    return active is None or active // DAY_MS <= created // DAY_MS


def push_share(users, bot_ids, bots, now) -> dict:
    """The accounts seen within PUSH_SHARE_MS by push state, per platform (of the account's build): "on" is token of
    token and off. F-Droid's and GitHub's builds (connection) and bots and the CLI (every device one of bot_apps or
    the CLI, or marked) are counted apart, never in the share."""
    out, left_out = {}, 0
    for u in users:
        if not u.get("last_seen") or u["last_seen"] < now - PUSH_SHARE_MS:
            continue
        if not_a_person(u, bot_ids, bots):
            left_out += 1
            continue
        # The platform of a device of the person's own (a person also on YoGPT or the CLI: their phone's), else the
        # account's build's.
        own = [p for d in u.get("device_list") or [] if (p := str(d.get("app") or "").split("/")[0]) and p not in set(bots) | {"cli"}]
        platform = (own[0] if own else str(u.get("app") or "").split("/")[0]) or "unknown"
        row = out.setdefault(platform, {"token": 0, "connection": 0, "off": 0})
        row[u["push"]] += 1
    return {"platforms": out, "bots": left_out, "days": PUSH_SHARE_MS // DAY_MS}


def text(v):
    return v.decode(errors="replace") if isinstance(v, bytes) else v


TABLE_ROWS = 2500  # per table in the Database widget: shown whole, the page scrolls (no box of its own)


def cell_value(v, column=None):
    """A value for the table view: short blobs as hex, long ones (ciphertexts, keys) by their length only; an Oy
    node's envelopes (base64 text in Murmur's stray table) by their length too."""
    if isinstance(v, bytes):
        return v.hex() if len(v) <= 32 else f"<{len(v)} bytes>"
    if column == "envelope" and isinstance(v, str):
        return f"<{len(v)} chars>"
    return v


# Murmur's own tables in an Oy node's files (its bookkeeping, never Oy's data): left out of the Database widget.
MURMUR_INTERNAL = ("records", "spread", "marks", "blob_disk", "blob_usage", "blob_day", "blob_limits", "blob_exempt")


def table_names(db) -> list:
    """[(schema, name)] of every table of the hub: a legacy hub's main database, an Oy node's three files."""
    rows = db.execute("SELECT schema, name FROM pragma_table_list WHERE type = 'table' AND schema != 'temp'"
                      " AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '\\_\\_%' ESCAPE '\\'"
                      " AND name NOT IN ('todos', 'settings', 'feedback') ORDER BY name, schema").fetchall()
    if any(schema != "main" for schema, _ in rows):
        rows = [(s, n) for s, n in rows if n not in MURMUR_INTERNAL]
    # Web calls handed between nodes carry their requests (paths, headers, bodies): never in the viewer.
    return [(s, n) for s, n in rows if n not in NOT_SHOWN]


NOT_SHOWN = ("service_hook",)
# A service's secrets: their names in the viewer, never their values.
HIDDEN_COLUMNS = {"service_secret": ("value",)}


def tables(db) -> list:
    out = []
    names = table_names(db)
    bare = {n for _, n in names}
    for schema, name in names:
        q = '"' + schema.replace('"', '""') + '"."' + name.replace('"', '""') + '"'
        # The Errors tab: each crash or error group with its distinct installs (kept 90 days by the hub).
        extra = (f", (SELECT count(DISTINCT install) FROM diag_install i WHERE i.diagnostic_id = {q}.id) AS installs"
                 if name == "diag" and "diag_install" in bare else "")
        cur = db.execute(f"SELECT *{extra} FROM {q} LIMIT ?", (TABLE_ROWS,))
        columns = [c[0] for c in cur.description]
        hidden = HIDDEN_COLUMNS.get(name, ())
        out.append({"name": name, "columns": columns,
                    "rows": [["<hidden>" if c in hidden and v is not None else cell_value(v, c) for v, c in zip(row, columns)]
                             for row in cur],
                    "count": db.execute(f"SELECT count(*) FROM {q}").fetchone()[0]})
    return out


def services(name: str, now: int):
    """The environment's bot services, if it has any ([environment.services] db: their book, a database of its own,
    no part of the hub's): per bot its traffic and reminders, and the reminders themselves (who, when: the page shows
    who after a click). None without a book."""
    book = envs.get(name).get("services", {}).get("db")
    if not book or not os.path.exists(book):
        return None
    at = now // 1000
    with contextlib.closing(sqlite3.connect(f"file:{book}?mode=ro", uri=True, timeout=5)) as db:
        bots = db.execute("""
            SELECT bot, sum(way = 'received' AND at > :now - 86400), sum(way = 'sent' AND at > :now - 86400),
                   sum(way = 'received'), sum(way = 'sent'), max(at),
                   sum(coalesce(cron_done IS NULL AND cron_due > :now - 86400, 0)),
                   min(CASE WHEN cron_done IS NULL AND cron_due > :now - 86400 THEN cron_due END),
                   sum(cron_done IS NOT NULL), sum(coalesce(cron_done IS NULL AND cron_due <= :now - 86400, 0))
            FROM services_yos GROUP BY bot ORDER BY bot""", {"now": at}).fetchall()
        reminders = db.execute("""
            SELECT bot, user, at, cron_due, cron_done FROM services_yos WHERE cron_due IS NOT NULL
            ORDER BY cron_done IS NOT NULL, coalesce(-cron_done, cron_due) LIMIT ?""", (LIMIT,)).fetchall()
        rows = db.execute("SELECT id, bot, way, at, cron_due, cron_done FROM services_yos ORDER BY id DESC LIMIT ?",
                          (TABLE_ROWS,)).fetchall()
        count = db.execute("SELECT count(*) FROM services_yos").fetchone()[0]
    keys = ("bot", "received_day", "sent_day", "received", "sent", "last", "waiting", "next", "done", "missed")
    return {"bots": [dict(zip(keys, row)) for row in bots],
            "reminders": [dict(zip(("bot", "user", "at", "due", "done"), row)) for row in reminders],
            "table": {"name": "services_yos", "columns": ["id", "bot", "way", "at", "cron_due", "cron_done"],
                      "rows": rows, "count": count}}


# The services' health (Oy's svc-host, the synced tables service, service_instance, service_claim): per service and
# node its instance and, over the last 24 hours, its triggers handled and not: a claim each (a Yo to it, a timer, a web
# call; the table tells them not apart). Counts only: no Yo, no user.
# An instance is up while the node noted it this recently (it does every 10 s, the hub takes 30 s; the collector
# runs every 30 s); a claim is handled when done, not when its lease ran out without.
SERVICE_UP_MS = 90_000
SERVICE_LEASE_MS = 30_000  # services.rs LEASE_MS: a claim's `until` is its last lease's end
SERVICE_RECENT_MS = 3_600_000  # a trigger left unhandled within this long makes the service degraded


def service_health(db, now: int, nodes=None):
    """{"services": [{name, app, state, nodes: [{node, state, seen_at}], answered, unanswered, open, last_answer,
    last_unanswered, hours: [[answered, unanswered] x 24, the running hour last]}], "fine", "total", "state"}; None
    without services ("answered": handled triggers). A service is "ok" when every node of the mesh has its instance up
    and none of its triggers went unhandled in the last hour, "warn" when one is not up or one went unhandled, "bad"
    when no instance is up anywhere (nothing answers)."""
    if not has_table(db, "service") or not has_table(db, "service_instance"):
        return None
    rows = db.execute("SELECT name, app FROM service WHERE enabled = 1 ORDER BY name").fetchall()
    if not rows:
        return None
    seen = {}
    for service, node, device, linking, at in db.execute(
            "SELECT service, node, device IS NOT NULL, link IS NOT NULL, seen_at FROM service_instance"):
        seen.setdefault(service, {})[node] = (device, linking, at)
    claims = {}
    if has_table(db, "service_claim"):
        for service, done, until in db.execute("SELECT service, done, until FROM service_claim"):
            claims.setdefault(service, []).append((done, until))
    hour_now = now // 3_600_000
    members = list(nodes or []) or sorted({n for s in seen.values() for n in s})
    out = []
    for name, app in rows:
        inst = seen.get(name, {})
        per_node = []
        for node in members:
            device, linking, at = inst.get(node, (False, False, None))
            up = at is not None and now - at <= SERVICE_UP_MS
            per_node.append({"node": node, "seen_at": at,
                             "state": "linking" if up and linking and not device else "up" if up else "down"})
        answered = unanswered = pending = 0
        last_answer = last_miss = None
        hours = [[0, 0] for _ in range(24)]
        for done, until in claims.get(name, []):
            at = (until or 0) - SERVICE_LEASE_MS
            if now - at > 24 * 3_600_000:
                continue
            if done:
                answered += 1
                last_answer = max(last_answer or 0, at)
            elif (until or 0) < now:
                unanswered += 1
                last_miss = max(last_miss or 0, at)
            else:
                pending += 1
                continue
            slot = 23 - (hour_now - at // 3_600_000)
            if 0 <= slot < 24:
                hours[slot][0 if done else 1] += 1
        up = sum(n["state"] == "up" for n in per_node)
        recent_miss = last_miss is not None and now - last_miss <= SERVICE_RECENT_MS
        state = "bad" if not up else "warn" if up < len(per_node) or recent_miss else "ok"
        out.append({"name": name, "app": app, "state": state, "nodes": per_node, "answered": answered,
                    "unanswered": unanswered, "open": pending, "last_answer": last_answer,
                    "last_unanswered": last_miss, "hours": hours})
    fine = sum(s["state"] == "ok" for s in out)
    worst = "bad" if any(s["state"] == "bad" for s in out) else "warn" if fine < len(out) else "ok"
    return {"services": out, "fine": fine, "total": len(out), "state": worst}


def min_app(name: str):
    """The hub's pinned minimum app (platform/build), None when not set."""
    return env_value(name, "YO_MIN_APP")


def env_value(name: str, key: str):
    """A value of the hub's env file (the hub's own settings: YO_MIN_APP, ...), None when not set."""
    try:
        with open(envs.get(name).get("env_file") or "") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k == key and v:
                    return v.strip().strip('"')
    except OSError:
        pass
    return None


def multi_device(db, now, threshold):
    """Issue #4's gate: per platform, the phones seen within 30 days and of them those on a build at or above
    `threshold` (YO_MULTI_DEVICE_APP, YO_MIN_APP's form "ios/202612010000,android/120"); counts only."""
    mins = {}
    for part in (threshold or "").split(","):
        platform, _, build = part.strip().partition("/")
        if platform and build.isdigit():
            mins[platform] = int(build)
    out = {}
    for platform in ("ios", "android"):
        seen = ready = 0
        for (app,) in db.execute("SELECT app FROM account_device WHERE last_seen_at > ? AND app LIKE ?",
                                 (now - 30 * DAY_MS, platform + "/%")):
            seen += 1
            build = app.partition("/")[2]
            if platform in mins and build.isdigit() and int(build) >= mins[platform]:
                ready += 1
        out[platform] = {"seen": seen, "ready": ready, "min": mins.get(platform)}
    return out


# Issue #29: what each release's phones first know, so an old way can go once enough phones know the new one. By the
# version the app names itself (Yo-App, spec 4.1), which the hub keeps anyway: nothing more is collected.
NEW_WAYS = (("1.0.3", "OHTTP with the ML-KEM key"),
            ("1.1.0", "Vault, link codes v2, sealed profile names, support and reports inside OHTTP, no yo-hub-key"))


def version_parts(version) -> tuple | None:
    """"1.1.0-RC2+fdroid" as (1, 1, 0): a release candidate knows what its release does. None for none."""
    found = re.match(r"(\d+)\.(\d+)\.(\d+)", str(version or ""))
    return tuple(int(n) for n in found.groups()) if found else None


def new_ways(db, now):
    """Issue #29: per platform, the phones seen within 30 days and of them those on a version that knows each of NEW_WAYS;
    one that named no version knows none. Counts only; None before the hub keeps versions."""
    if not db.execute("SELECT count(*) FROM pragma_table_info('account_device') WHERE name = 'version'").fetchone()[0]:
        return None
    out = {}
    for platform in ("ios", "android"):
        versions = [(version_parts(v), n) for v, n in db.execute(
            "SELECT version, count(*) FROM account_device WHERE last_seen_at > ? AND app LIKE ? GROUP BY 1",
            (now - 30 * DAY_MS, platform + "/%"))]
        out[platform] = {"seen": sum(n for _, n in versions), "unnamed": sum(n for v, n in versions if v is None),
                         "ways": [[since, what, sum(n for v, n in versions if v and v >= version_parts(since))]
                                  for since, what in NEW_WAYS]}
    return out


def group_ways(db, now):
    """Issue #29: messages within 30 days by account reached: "once", in one request for several (those given back left
    out: each gets its own), and "alone", to one on a group's token; None on hubs that never counted one. Totals of the
    whole mesh, of no group, account or device. The two make no share: a group's message to someone whose key the sender
    has looks like any other to the hub, and one to a fellow member alone goes on the token too."""
    since = (now - 30 * DAY_MS) // 3_600_000
    total = lambda what: db.execute(f"SELECT sum(value) FROM stat WHERE key = '' AND {what} AND hour > ?", (since,)).fetchone()[0]
    once, back = total("metric = 'group-send-accounts'") or 0, total("metric GLOB 'group-back-*'") or 0
    alone = total("metric = 'group-alone'")
    if alone is None and db.execute("SELECT 1 FROM stat WHERE metric = 'group-alone' LIMIT 1").fetchone():
        alone = 0
    return {"once": max(0, once - back), "alone": alone}


def ohttp_share(db, now):
    """Issue #8: per platform, the phones seen within 30 days and of them those that came inside OHTTP in that time
    (account_device.ohttp_at, written by the hub at most once a day); counts only, None before the hub has the column."""
    if not db.execute("SELECT count(*) FROM pragma_table_info('account_device') WHERE name = 'ohttp_at'").fetchone()[0]:
        return None
    since = now - 30 * DAY_MS
    return {platform: dict(zip(("seen", "ohttp"), db.execute(
        "SELECT count(*), count(CASE WHEN ohttp_at > ? THEN 1 END) FROM account_device"
        " WHERE last_seen_at > ? AND app LIKE ?", (since, since, platform + "/%")).fetchone()))
        for platform in ("ios", "android")}


def bot_min(name: str):
    """The environment's bot build as deployed ([environment.services] version_file "<rev> <UTC time>", version_app):
    "APP/<deploy minute less 2 minutes of slack>", None without one."""
    svc = envs.get(name).get("services", {})
    try:
        with open(svc["version_file"]) as f:
            at = datetime.datetime.strptime(f.read().split()[1], "%Y-%m-%dT%H:%M:%SZ")
        return svc["version_app"] + "/" + (at - datetime.timedelta(minutes=2)).strftime("%Y%m%d%H%M")
    except (OSError, IndexError, ValueError, KeyError, TypeError):
        return None


def attestation(db, now):
    """Current account verdicts and active phones without any account verdict (spec 4.2)."""
    if not has_table(db, "account_attestation"):
        return None
    counts = {p: {"attested": 0, "failed": 0, "unknown": 0, "reasons": {}, "levels": {}, "last": None}
              for p in ("ios", "android")}
    for platform, state, reason, level, n, last in db.execute("""
        SELECT platform,state,reason,level,count(*),max(at_ms) FROM account_attestation
        GROUP BY platform,state,reason,level ORDER BY platform,state,reason,level"""):
        row = counts[platform]
        row[state] += n
        row["last"] = max(row["last"] or 0, last)
        if reason:
            row["reasons"][reason] = row["reasons"].get(reason, 0) + n
        if level:
            row["levels"][level] = row["levels"].get(level, 0) + n
    for platform, n in db.execute("""
        SELECT substr(app,1,instr(app,'/')-1),count(DISTINCT user_id) FROM account_device d
        WHERE (app LIKE 'ios/%' OR app LIKE 'android/%') AND last_seen_at > ?
        AND NOT EXISTS (SELECT 1 FROM account_attestation a WHERE a.user_id=d.user_id) GROUP BY 1""", (now - 2 * DAY_MS,)):
        counts[platform]["unknown"] = n
    return counts


def attested_days(db, midnight):
    """Per sign-up UTC day, the last 14 (today last): [accounts made that day, those of them attested now] (spec 4.2),
    as secured_days for backups; None on a hub without the table."""
    if not has_table(db, "account_attestation"):
        return None
    return [list(db.execute(
        "SELECT count(*), count(a.user_id) FROM account u LEFT JOIN account_attestation a ON a.user_id = u.id AND a.state = 'attested'"
        " WHERE u.created_at >= ? AND u.created_at < ?", (midnight - i * DAY_MS, midnight - (i - 1) * DAY_MS)).fetchone())
        for i in range(13, -1, -1)]


# The operator's checks (`oy report`, the synced ops_report): how old a check's last success may be before it is a
# problem, in hours. A node's backup and the mesh's off-site copy run hourly. The operator's own (a local pull, a
# restore test, as node "operator") are retired: backups go off site only, the rows they left count no more.
OPS_STALE_H = {"backup": 2, "offsite": 2}
# The off-site copy is optional (its rows come with the first report) and the mesh's, not a node's: only the node that
# leads uploads, the others report a skip (ok = 2, the time of their last upload kept). Problems are one row for the
# mesh (MESH): no upload of any node for OPS_STALE_H, or a node's failure newer than the mesh's last upload. A node's
# backup that skips (ok = 2: a node that does not lead, when backups go off site only) is fine while it reports.
MESH = "mesh"


BACKUP_CHECKS = ("backup", "offsite")


def ops_problems(db, now: int, members=None, backups: bool = True) -> list:
    """The checks that are problems now, red on the page: one that failed (its reason, its time), one whose last success
    (a skip's report, for a node's backup) is older than OPS_STALE_H allows, and a node of the mesh with no backup
    reported at all. A node's checks count only for `members` (the environment's nodes; else the nodes the mesh knows,
    node_app): a node removed from the mesh, and the operator's retired checks, leave their rows behind, no problem.
    `backups` False (envs.backups): the environment has none, so its backup checks (BACKUP_CHECKS) are none either.
    Each {"check", "node", "kind": "failed"|"stale"|"missing", "reason", "at", "last_ok"}."""
    rows = db.execute("SELECT name, node, ok, reason, at, last_ok FROM ops_report ORDER BY name, node").fetchall() \
        if has_table(db, "ops_report") else []
    rows = [r for r in rows if backups or r[0] not in BACKUP_CHECKS]
    if members is None:
        members = [n for (n,) in db.execute("SELECT node FROM node_app ORDER BY node")] if has_table(db, "node_app") else []
    counts = lambda node: node in members
    out = []
    offsite = [r for r in rows if r[0] == "offsite" and counts(r[1])]
    if offsite:
        newest = max((last_ok or 0 for *_, last_ok in offsite), default=0)
        failed = sorted((r for r in offsite if r[2] == 0 and r[4] > newest), key=lambda r: r[4])
        if failed:  # one row for the mesh: the newest failure, and which node had it
            _, node, _, reason, at, _ = failed[-1]
            out.append({"check": "offsite", "node": MESH, "kind": "failed", "reason": f"{node}: {reason}"[:120],
                        "at": at, "last_ok": newest or None})
        elif now - newest > OPS_STALE_H["offsite"] * 3600 * 1000:
            out.append({"check": "offsite", "node": MESH, "kind": "stale", "reason": "",
                        "at": max(at for *_, at, _ in offsite), "last_ok": newest or None})
    for name, node, ok, reason, at, last_ok in rows:
        hours = OPS_STALE_H.get(name)
        if not counts(node) or name == "offsite":
            continue
        fresh = at if ok == 2 else last_ok  # a skip is fine as long as it reports
        if not ok:
            out.append({"check": name, "node": node, "kind": "failed", "reason": reason, "at": at, "last_ok": last_ok})
        elif hours and now - (fresh or 0) > hours * 3600 * 1000:
            out.append({"check": name, "node": node, "kind": "stale", "reason": "", "at": at, "last_ok": last_ok})
    reported = {(name, node) for name, node, *_ in rows}
    missing = [("backup", node) for node in members] if backups else []
    for name, node in missing:
        if (name, node) not in reported:
            out.append({"check": name, "node": node, "kind": "missing", "reason": "", "at": None, "last_ok": None})
    return out


def has_table(db, table: str) -> bool:
    """A table (or the view standing in for it) by that name in any of the hub's databases."""
    return db.execute("SELECT count(*) FROM pragma_table_list WHERE type IN ('table', 'view') AND name = ?",
                      (table,)).fetchone()[0] > 0


# --- An Oy node (a Murmur data dir) -----------------------------------------------------------------------------------
# Oy keeps its tables in Murmur's data dir, in three SQLite files (Murmur's `attached`, under the same names): the
# mesh's synced tables (app.db: accounts, devices, names, backups, groups, attestation, help threads), the stray
# ones this node holds a copy of (stray.db: waiting envelopes, photos, reports; ids as hex text) and its own local ones
# (local.db: counts, diagnostics, this node's device activity). Read only, as the hub's own user (yo-admin-users's
# drop-in from oy-deploy): a -shm the reader may create stays the hub's. Temporary views give the legacy names the
# queries above use, the same way Oy itself reads (server/src/db.rs, Db::configured).
MURMUR_FILES = (("synchronized", "app.db"), ("stray", "stray.db"), ("local", "local.db"))
# Each view: the table it needs (schema, name) and its SQL. A view whose table the node does not have yet is left out
# (the part reading it then says so in "errors", as for a legacy hub without a table).
MURMUR_VIEWS = {
    # This node's last seen, app and version over the synced row's (Oy's own view of the table).
    "account_device": (("local", "device_activity"), """SELECT d.id, d.user_id, d.home_node, d.device_key, d.auth_key,
        d.push_platform, d.push_token, d.created_at, coalesce(a.last_seen_at, d.last_seen_at) AS last_seen_at,
        coalesce(a.app, d.app) AS app, d.registration_id, d.number, d.prekey_max,
        CASE WHEN a.app IS NULL THEN d.version ELSE a.version END AS version, coalesce(a.ohttp_at, d.ohttp_at) AS ohttp_at
        FROM synchronized.account_device d LEFT JOIN local.device_activity a ON a.id = d.id"""),
    # The envelopes this node holds (each is held by two nodes of a mesh; all of them on a mesh of one).
    "message": (("stray", "message"), "SELECT id, unhex(device) AS device_id, received_at FROM stray.message"),
    "message_blob": (("stray", "message_blob"), "SELECT id, user_id, size, created_at FROM stray.message_blob"),
    # A report is kept per (pair, time, reason): the pair's latest, as the legacy table kept it.
    "support_report": (("stray", "support_report"), """SELECT unhex(reporter) AS reporter, unhex(reported_id) AS reported_id,
        reason, max(created_at) AS created_at FROM stray.support_report GROUP BY reporter, reported_id"""),
}


def is_murmur(path: str) -> bool:
    return os.path.isdir(path)


# The devices as the whole mesh saw them, where the mesh has device_seen (Oy's db/mesh_stat.rs MESH_DEVICES: each
# device's last build, day and OHTTP day, from every node): last seen, build and OHTTP from whichever is newer, this
# node's own activity or the mesh's row (its day's start), else the synced row's.
MESH_ACCOUNT_DEVICE = """SELECT d.id, d.user_id, d.home_node, d.device_key, d.auth_key, d.push_platform, d.push_token,
    d.created_at,
    max(coalesce(a.last_seen_at, 0), coalesce(m.seen_day * 86400000, 0), coalesce(d.last_seen_at, 0)) AS last_seen_at,
    CASE WHEN {mesh_newer} THEN m.app ELSE coalesce(a.app, d.app) END AS app, d.registration_id, d.number, d.prekey_max,
    CASE WHEN {mesh_newer} THEN m.version WHEN a.app IS NOT NULL THEN a.version ELSE d.version END AS version,
    nullif(max(coalesce(a.ohttp_at, 0), coalesce(m.ohttp_day * 86400000, 0), coalesce(d.ohttp_at, 0)), 0) AS ohttp_at
    FROM synchronized.account_device d LEFT JOIN local.device_activity a ON a.id = d.id
    LEFT JOIN synchronized.device_seen m ON m.id = d.id""".format(mesh_newer="""m.app IS NOT NULL AND (a.app IS NULL
    OR a.last_seen_at IS NULL OR m.seen_day > a.last_seen_at / 86400000
    OR (m.seen_day = a.last_seen_at / 86400000 AND m.app >= a.app))""")

# The same with the rows of messages to several accounts, on a node that has them: a small row per device each.
WAITING_MESSAGE = """SELECT id, unhex(device) AS device_id, received_at FROM stray.message
    UNION ALL SELECT id, unhex(device), received_at FROM stray.group_message WHERE NOT EXISTS (SELECT 1 FROM
    stray.records r WHERE r.id = 'group_message' || char(0) || group_message.id AND r.deleted IS NOT NULL)"""


def murmur_db(path: str):
    """A read-only connection to an Oy node's data dir, its three files attached by Murmur's names."""
    from urllib.parse import quote
    for _, file in MURMUR_FILES:
        if not os.path.isfile(os.path.join(path, file)):
            raise OSError(f"{os.path.join(path, file)}: no such file (not an Oy node's Murmur data dir?)")
    db = sqlite3.connect("file::memory:", uri=True, timeout=5)
    for name, file in MURMUR_FILES:
        db.execute(f"ATTACH DATABASE ? AS {name}", ("file:" + quote(os.path.join(path, file)) + "?mode=ro",))
    has = lambda schema, table: db.execute(  # noqa: E731
        f"SELECT count(*) FROM {schema}.sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone()[0]
    for view, ((schema, table), sql) in MURMUR_VIEWS.items():
        if view == "account_device" and has("synchronized", "device_seen") and has(schema, table):
            sql = MESH_ACCOUNT_DEVICE
        if view == "message" and has("stray", "group_message"):
            sql = WAITING_MESSAGE
        if view == "message" and (apart := rows.yo_attach(db, path)):
            sql += f" UNION ALL SELECT id, unhex(device), received_at FROM ({rows.yo_living(apart)})"
        if has(schema, table):
            db.execute(f"CREATE TEMP VIEW {view} AS {sql}")
    return db


def db_size(path: str) -> int:
    """The hub's database on disk: the file, or an Oy node's three files with their write-ahead logs."""
    if not is_murmur(path):
        return os.path.getsize(path)
    total = 0
    for _, file in MURMUR_FILES:
        for suffix in ("", "-wal"):
            try:
                total += os.path.getsize(os.path.join(path, file + suffix))
            except FileNotFoundError:
                pass
    return total


def push_backlog(name: str) -> int:
    """The hub's YO_PUSH_BACKLOG (its env file), default 50."""
    try:
        return int(env_value(name, "YO_PUSH_BACKLOG") or 50)
    except ValueError:
        return 50


EVENT_KINDS = ("yo-in", "yo-out", "media-in", "media-out", "group-create", "yo-in-bot", "media-in-bytes",
               "latency-1s", "latency-5s", "latency-60s", "latency-slow", "push-ok", "push-fail",
               "http", "http-4xx", "http-429", "http-5xx", "account-gone", "push-folded", "push-paced", "crash", "error",
               "latency-10m", "latency-1h", "latency-6h", "latency-24h", "vault-not-offered", "vault-migrated", "vault-failed",
               "push-token-rejected")
EVENT_KINDS += tuple(f"rtt-{c}-{b}" for c in ("eu", "am", "as", "other") for b in range(5))  # spec 4.1
# Kinds whose names only the hub knows: its bots' (bot-yo, bot-media:LABEL) and the 5xx answers by why
# (http-5xx:REASON, server/src/error.rs REASONS).
NAMED_KINDS = ("bot-", "http-5xx:")
# The same event metrics in each history, without reading the other hourly summaries.
EVENT_FILTER = ("(metric IN (" + ",".join("?" for _ in EVENT_KINDS) + ")"
                + "".join(f" OR metric GLOB '{k}*'" for k in NAMED_KINDS) + ") AND key = ''")


def bot_user(bots) -> str:
    """SQL: a bot's account (alias u), as the hub's is_bot: it carries the bot marker (PUT /v1/bot), or it has devices
    and every one names one of the environment's bot apps (bot_apps) but the CLI: a person on the CLI is a person."""
    marked = "coalesce(u.bot, 0) = 1"
    names = [b for b in bots if re.fullmatch(r"[a-z0-9-]+", b) and b != "cli"]
    if not names:
        return marked
    any_bot = " OR ".join(f"coalesce(d.app, '') LIKE '{b}/%'" for b in names)
    return (f"({marked} OR (EXISTS (SELECT 1 FROM account_device d WHERE d.user_id = u.id) AND NOT EXISTS "
            f"(SELECT 1 FROM account_device d WHERE d.user_id = u.id AND NOT ({any_bot}))))")


# Each node counts what it takes in its own local tables (a Yo where it was taken, its ack where the device fetched
# it, an app's report where it was sent) and adds them to the mesh's synced tables once a minute (Oy's
# server/src/db/mesh_stat.rs: stat_mesh, stat_mesh_day, stat_mesh_minute; mesh_diag and its builds, installs, uuids).
# Where the mesh has them, the counts and the problems are read from there, summed over the nodes, under the names
# the queries below use (temporary views stat, stat_minute, diag, diag_build, diag_install); this node's levels
# (active users, the queue, builds: the same or a share on every node) stay its own. A mesh of a release from before
# has none of it, and a mesh whose nodes all stopped writing (back on a release from before: nothing newer than
# MESH_FRESH_MINUTES in the live strip's minutes) is left too: this node's own tables, as before.
MESH_FRESH_MINUTES = 5
COUNTER_KINDS = (
    "yo-in", "yo-out", "media-in", "media-out", "group-create", "yo-in-bot", "media-in-bytes", "latency-1s",
    "latency-5s", "latency-60s", "latency-slow", "push-ok", "push-fail", "http", "http-4xx", "http-429", "http-5xx",
    "account-gone", "bot-yo", "bot-media", "push-folded", "push-paced", "crash", "error", "yo-out-bot", "latency-10m",
    "latency-1h", "latency-6h", "latency-24h", "deliveries", "vault-not-offered", "vault-migrated", "vault-failed", "push-token-rejected",
    "group-send", "group-send-accounts", "group-back-devices", "group-back-old", "group-back-full", "group-back-unknown",
    "group-back-later", "group-alone", "http-429-ip")
COUNTER_SQL = ("(key = '' AND (metric IN (" + ",".join(f"'{k}'" for k in COUNTER_KINDS) + ") OR metric GLOB 'bot-media:*'"
               " OR metric GLOB 'rtt-*' OR metric GLOB 'http-5xx:*' OR metric GLOB 'diagnostics:*') OR metric = 'diag')")


# The levels' history (active users, builds, the queue, ...) is the admin node's own local stat: each node samples
# them every hour. When the admin moves to another node, `oy-deploy admin --levels-from NODE` keeps the node it ran on
# before's history here (LEVELS_DIR/levels-ENV.db, counts only): per hour, the levels from whichever of the two counted
# more devices then (their `build:` levels), so an hour this node saw only part of the mesh in (before the mesh's
# device_seen) takes the fuller one.
LEVELS_DIR = os.environ.get("ADMIN_LEVELS_DIR", "/var/lib/yo-admin")


def levels_archive(db, name: str) -> bool:
    """The environment's kept level history attached as `archive`, if there is one."""
    path = os.path.join(LEVELS_DIR, f"levels-{name}.db")
    if not os.path.isfile(path):
        return False
    from urllib.parse import quote
    db.execute("ATTACH DATABASE ? AS archive", ("file:" + quote(path) + "?mode=ro",))
    if not db.execute("SELECT count(*) FROM archive.sqlite_master WHERE name = 'stat'").fetchone()[0]:
        db.execute("DETACH DATABASE archive")
        return False
    weight = "sum(CASE WHEN metric GLOB 'build:*' THEN value ELSE 0 END)"
    db.execute(f"""CREATE TEMP TABLE level_from_archive AS SELECT ar.hour FROM
        (SELECT hour, {weight} AS w FROM archive.stat GROUP BY hour) ar LEFT JOIN
        (SELECT hour, {weight} AS w FROM local.stat WHERE NOT {COUNTER_SQL} GROUP BY hour) lo ON lo.hour = ar.hour
        WHERE lo.hour IS NULL OR ar.w > lo.w""")
    return True


LEVELS_SYNC_EVERY_MS = 10 * 60_000
LEVELS_PER_RUN = 48  # hours into the mesh at most per look (a node's history goes in over a few hours)
LEVELS_KEPT_DAYS = 400
LEVEL_WEIGHT = "sum(CASE WHEN metric GLOB 'build:*' THEN value ELSE 0 END)"


def mesh_levels(db) -> bool:
    """The mesh's hourly levels (`level` rows: an hour each, [[metric, key, value], ...]) as temp.level_mesh."""
    if "synchronized" not in {r[1] for r in db.execute("PRAGMA database_list")} or not db.execute(
            "SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'ops_row'").fetchone()[0]:
        return False
    found = db.execute("SELECT key, body FROM synchronized.ops_row WHERE kind = 'level'").fetchall()
    if not found:
        return False
    db.execute("CREATE TEMP TABLE level_mesh (metric TEXT, key TEXT, hour INTEGER, value INTEGER)")
    for hour, body in found:
        values = rows.unpack(json.loads(body)) if hour.isdigit() else None
        if isinstance(values, list):
            db.executemany("INSERT INTO temp.level_mesh VALUES (?, ?, ?, ?)",
                           [(m, k, int(hour), v) for m, k, v in values if isinstance(v, int)])
    db.execute("CREATE INDEX temp.level_mesh_hour ON level_mesh(hour)")
    return True


def sync_levels(name: str, now: int) -> None:
    """This node's finished hours of levels (and those kept from before, levels_archive) into the mesh where the mesh
    has none or a lighter one (fewer devices in its builds: rows mode "max"), LEVELS_PER_RUN at most, the newest
    first, every LEVELS_SYNC_EVERY_MS: every node's page then shows the same history, whichever node took it."""
    env = envs.get(name)
    stamp = os.path.join(run_dir(), f"levels-sync-{name}")
    if not is_murmur(env["data"]) or now - mtime_ms(stamp) < LEVELS_SYNC_EVERY_MS:
        return
    hub_ = rows.Hub(env.get("admin_socket") or "")
    if not hub_.usable():
        return
    db = murmur_db(env["data"])
    try:
        if not db.execute("SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'ops_row'").fetchone()[0]:
            return
        hour = now // 3_600_000
        oldest = hour - LEVELS_KEPT_DAYS * 24
        mesh = dict(db.execute("SELECT key, weight FROM synchronized.ops_row WHERE kind = 'level'").fetchall())
        source = f"SELECT metric, key, hour, value FROM local.stat WHERE NOT {COUNTER_SQL}"
        if levels_archive(db, name):
            source = f"""{source} AND hour NOT IN (SELECT hour FROM temp.level_from_archive) UNION ALL SELECT metric,
                key, hour, value FROM archive.stat WHERE hour IN (SELECT hour FROM temp.level_from_archive)"""
        weights = db.execute(f"SELECT hour, {LEVEL_WEIGHT} FROM ({source}) WHERE hour < ? AND hour >= ? GROUP BY hour",
                             (hour, oldest)).fetchall()
        due = sorted((h for h, w in weights if w > mesh.get(str(h), -1)), reverse=True)[:LEVELS_PER_RUN]
        weight = dict(weights)
        put = []
        for h in due:
            values = [list(r) for r in db.execute(f"SELECT metric, key, value FROM ({source}) WHERE hour = ?", (h,))]
            put.append({"kind": "level", "key": str(h), "body": rows.pack(values), "mode": "max", "weight": weight[h]})
        with open(stamp, "w"):  # also when the write fails: again in a while, not every minute
            pass
        if put:
            hub_.change(put=put)
    except rows.Unavailable:
        pass
    finally:
        db.close()


def mesh_views(db, name: str, now: int, fast: bool = False) -> list[dict]:
    """The mesh's counts and problems in place of this node's (see above), the levels with their kept history
    (levels_archive); what was counted: per member of the environment its id, the hour of its newest counts in the
    mesh and an error ("no counts in the mesh", "stale")."""
    has = lambda t: db.execute("SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = ?",  # noqa: E731
                               (t,)).fetchone()[0] if "synchronized" in {r[1] for r in db.execute("PRAGMA database_list")} else 0
    own = [{"id": "this node", "at": now, "error": None}]
    if "local" not in {r[1] for r in db.execute("PRAGMA database_list")}:
        return own
    archive = levels_archive(db, name)
    # The mesh's levels (sync_levels), for the hours it has; the levels are the slow figures' only.
    shared = not fast and mesh_levels(db)
    mesh = has("stat_mesh") and has("stat_mesh_day") and has("stat_mesh_minute") and has("mesh_diag")
    if mesh:
        newest_minute = db.execute("SELECT max(minute) FROM synchronized.stat_mesh_minute").fetchone()[0]
        mesh = newest_minute is not None and newest_minute >= now // 60_000 - MESH_FRESH_MINUTES
    if not (mesh or archive or shared):
        return own
    levels = f"SELECT metric, key, hour, value FROM local.stat WHERE NOT {COUNTER_SQL}"
    if archive:
        levels += """ AND hour NOT IN (SELECT hour FROM temp.level_from_archive)
        UNION ALL SELECT metric, key, hour, value FROM archive.stat WHERE hour IN (SELECT hour FROM temp.level_from_archive)"""
    if shared:
        levels = f"""SELECT metric, key, hour, value FROM ({levels}) WHERE hour NOT IN (SELECT hour FROM temp.level_mesh)
        UNION ALL SELECT metric, key, hour, value FROM temp.level_mesh"""
    counters = ("""SELECT metric, key, hour, sum(value) FROM synchronized.stat_mesh GROUP BY metric, key, hour
        UNION ALL SELECT metric, key, day * 24, sum(value) FROM synchronized.stat_mesh_day GROUP BY metric, key, day"""
                if mesh else f"SELECT metric, key, hour, value FROM local.stat WHERE {COUNTER_SQL}")
    if mesh and fast:  # the minute's figures look two days back at most: not the whole history added up each minute
        counters = f"""SELECT metric, key, hour, sum(value) FROM synchronized.stat_mesh
            WHERE hour >= {now // 3_600_000 - 48} AND metric != 'request' GROUP BY metric, key, hour"""
    db.execute(f"CREATE TEMP VIEW stat (metric, key, hour, value) AS {levels} UNION ALL {counters}")
    if not mesh:
        return own
    db.execute("""CREATE TEMP VIEW stat_minute (kind, minute, n) AS
        SELECT kind, minute, sum(n) FROM synchronized.stat_mesh_minute GROUP BY kind, minute""")
    # A group's id is its signature: the same at every node (a local group's id is this node's alone).
    db.execute("""CREATE TEMP VIEW diag AS SELECT signature AS id, kind, signature, count, first_seen, last_seen, app, os,
        model, payload, done, done_builds, done_at FROM synchronized.mesh_diag""")
    db.execute("""CREATE TEMP VIEW diag_build AS SELECT signature AS diagnostic_id, app, count, last_seen
        FROM synchronized.mesh_diag_build""")
    db.execute("""CREATE TEMP VIEW diag_install AS SELECT signature AS diagnostic_id, install, day, at
        FROM synchronized.mesh_diag_install""")
    newest = dict(db.execute("SELECT node, max(hour) FROM synchronized.stat_mesh GROUP BY node").fetchall())
    hour = now // 3_600_000
    members = [n["id"] for n in envs.members(name)] or sorted(newest)
    return [{"id": n, "at": newest[n] * 3_600_000 if n in newest else None,
             "error": None if newest.get(n, -9) >= hour - 1 else "stale" if n in newest else "no counts in the mesh"}
            for n in members]


def prepare_stats(db):
    # A hub from before schema 10 (its counts in tables of their own): a read-only view as `stat`.
    if has_table(db, "stat"):
        return
    sources = {
        "levels": "SELECT kind, '', hour, value FROM levels",
        "deliveries_hourly": "SELECT 'deliveries', '', hour, n FROM deliveries_hourly",
        "diagnostic_hours": "SELECT 'diag', cast(diagnostic_id AS TEXT), hour, count FROM diagnostic_hours",
        "diagnostic_days": "SELECT 'diagnostics:' || kind, '', day * 24, count FROM diagnostic_days",
        "stat_minute": "SELECT kind, '', minute / 60, sum(n) FROM stat_minute GROUP BY kind, minute / 60",
    }
    selects = [sql for table, sql in sources.items() if has_table(db, table)]
    db.execute("CREATE TEMP VIEW stat(metric, key, hour, value) AS " +
               (" UNION ALL ".join(selects) or "SELECT '', '', 0, 0 WHERE 0"))


def events(db, now: int, fast: bool = False) -> dict:
    """Per event kind: "hours" (the last 24, the current one last), "days" (the last 14 UTC days, today last),
    "today" (since UTC midnight), "total" (since the hub began counting) and "year" (the last 365 UTC days, today last), summed from hourly stats.
    `fast`: "hours", "minutes" and "today" only (the collector's minute; merge_events puts them over the rest)."""
    hour, day = now // 3600000, now // DAY_MS
    by_hour = {}
    for kind, h, n in db.execute(f"SELECT metric, hour, value FROM stat WHERE {EVENT_FILTER} AND hour BETWEEN ? AND ?",
                                 (*EVENT_KINDS, min(day * 24, hour - 23) if fast else (day - 13) * 24, hour)):
        by_hour.setdefault(kind, {})[h] = n
    # The last 60 minutes per kind (the current minute last): the page's 1H view.
    minute = now // 60000
    by_minute = {}
    for kind, m, n in db.execute("SELECT kind, minute, sum(n) FROM stat_minute WHERE minute > ? AND minute <= ? GROUP BY 1, 2",
                                 (minute - 60, minute)):
        by_minute.setdefault(kind, {})[m] = n
    if fast:
        out = {}
        for kind in set(EVENT_KINDS) | {k for k in by_hour if k.startswith(NAMED_KINDS)}:
            hours = by_hour.get(kind, {})
            out[kind] = {"hours": [hours.get(h, 0) for h in range(hour - 23, hour + 1)],
                         "today": sum(n for h, n in hours.items() if h // 24 == day),
                         "minutes": [by_minute.get(kind, {}).get(m, 0) for m in range(minute - 59, minute + 1)]}
        return out
    totals = dict(db.execute(f"SELECT metric, sum(value) FROM stat WHERE {EVENT_FILTER} GROUP BY 1", EVENT_KINDS))
    by_day = {}
    for kind, d, n in db.execute(f"SELECT metric, hour / 24, sum(value) FROM stat WHERE {EVENT_FILTER} AND hour >= ? GROUP BY 1, 2",
                                 (*EVENT_KINDS, (day - 364) * 24)):
        by_day.setdefault(kind, {})[d] = n
    out = {}
    # The operator's bots, counted apart (bot-yo, bot-media, bot-media:LABEL): out of the kinds above; and the 5xx by why.
    named = sorted(k for k in totals if k.startswith(NAMED_KINDS))
    for kind in EVENT_KINDS + tuple(named):
        hours = by_hour.get(kind, {})
        days = [sum(n for h, n in hours.items() if h // 24 == d) for d in range(day - 13, day + 1)]
        out[kind] = {"hours": [hours.get(h, 0) for h in range(hour - 23, hour + 1)], "days": days, "today": days[-1], "minutes": [by_minute.get(kind, {}).get(m, 0) for m in range(minute - 59, minute + 1)],
                     "total": totals.get(kind, 0), "year": [by_day.get(kind, {}).get(d, 0) for d in range(day - 364, day + 1)]}
    return out


def week_series(db, hour, has_app, bots=()):
    """28 six-hour windows ending with the current hour, aligned across metrics."""
    start = hour - 167

    def counts(table, condition):
        slots = [0] * 28
        for i, n in db.execute(
                f"SELECT (created_at / 3600000 - ?) / 6, count(*) FROM {table} "
                f"WHERE created_at >= ? AND created_at < ? AND {condition} GROUP BY 1",
                (start, start * 3600000, (hour + 1) * 3600000)):
            slots[i] = n
        return slots

    events = {}
    for kind, i, n in db.execute(
            "SELECT metric, (hour - ?) / 6, sum(value) FROM stat "
            f"WHERE {EVENT_FILTER} AND hour BETWEEN ? AND ? GROUP BY 1, 2", (start, *EVENT_KINDS, start, hour)):
        events.setdefault(kind, [0] * 28)[i] = n
    return {"start": start, "events": events,
            "signups": counts("account u", f"NOT ({bot_user(bots)})" if has_app else "1"),
            "feedback": counts("support", "from_team = 0")
            if has_table(db, "support") else None}


LIVE_KINDS = ("yo-in", "media-in")  # people's Yos and media
LIVE_BOT_KINDS = ("yo-in-bot", "bot-yo", "bot-media")  # a bot's: into its inbox, or sent by it (blue on the page)
LIVE_MINUTES = 60


def live(db, now: int) -> dict:
    """The header's live strip: all Yos (people's yo-in and media-in, and bots' in "bots") per minute for the last 60,
    the running minute last, and its UTC minute ("minute"), so the page can tell new Yos from ones it already showed.
    Counts only."""
    minute = now // 60000

    def per_minute(kinds):
        rows = dict(db.execute(f"SELECT minute, sum(n) FROM stat_minute WHERE kind IN ({','.join('?' * len(kinds))})"
                               " AND minute > ? AND minute <= ? GROUP BY 1",
                               (*kinds, minute - LIVE_MINUTES, minute)).fetchall())
        return [rows.get(m, 0) for m in range(minute - LIVE_MINUTES + 1, minute + 1)]

    people, bots = per_minute(LIVE_KINDS), per_minute(LIVE_BOT_KINDS)
    return {"minute": minute, "minutes": [p + b for p, b in zip(people, bots)], "bots": bots}


def retention(db, now: int, bots=()) -> dict:
    """D1, D7, D30 as [came back, of]: of the accounts made 1, 7 or 30 to 90 days ago (bots left out), those seen
    (a device's last_seen_at) at least that many days after they signed up. Counts only."""
    out = {}
    for n in (1, 7, 30):
        out[f"d{n}"] = list(db.execute(
            "SELECT coalesce(sum(seen >= created_at + ?), 0), count(*) FROM (SELECT u.created_at,"
            " (SELECT max(d.last_seen_at) FROM account_device d WHERE d.user_id = u.id) AS seen FROM account u"
            f" WHERE u.created_at >= ? AND u.created_at < ? AND NOT ({bot_user(bots)}))",
            (n * DAY_MS, now - 90 * DAY_MS, now - n * DAY_MS)).fetchone())
    return out


# Crash-free installs (estimated) per range of the page ("1" the last 24 hours, "7", "30", "0" Total): UTC days back
# from today, the 24 hours as today and yesterday (the hub keeps an install's crash by the day only).
CRASH_FREE_DAYS = {"1": 2, "7": 7, "30": 30, "0": 90}
# The device apps, phones and watches (DEVICE_PLATFORMS): macOS and the bot apps left out, as on the rest of the
# page. The hub counts the same devices in its hourly levels (`device_app` in server/src/db.rs): change both together.
PHONE_APP = "(" + " OR ".join(f"coalesce({{0}}, '') LIKE '{p}/%'" for p in ("ios", "android", "watchos", "wearos")) + ")"


# The network's own errors (domain, code), not the app's: a lost, timed-out or refused connection, a busy or failing
# server, a slow request. With EXPECTED_REPORTS they never count against a phone in the Error-free stat (not_the_apps).
NETWORK_ERRORS = [("NSURLErrorDomain", code) for code in ("-1001", "-1004", "-1005", "-1009", "-1020")] \
    + [("HTTP", code) for code in ("429", "502", "503", "504")] \
    + [("NotificationFallback", "network"), ("SharedAccess", "a slow request")]


def not_the_apps() -> list:
    """What an app reports that is no fault of its own, as (domain, code, a text its place must contain or ""): the
    network's errors and the expected ones, but for the rules that hold for builds before a date only (no such build
    reaches a hub any more). The hub keeps the same list for its hourly levels (`NOT_THE_APPS` in server/src/db.rs):
    change both together (test_problems.py compares them)."""
    expected = [(domain, code, place or "") for domain, codes, place, *before in EXPECTED_REPORTS if not before for code in codes]
    return sorted({*expected, *((domain, code, "") for domain, code in NETWORK_ERRORS)})


def problem_groups() -> str:
    """SQL that begins a query on the installs: `problem`, each diagnostics row's narrow columns and whether it is a
    problem of the app (`own`): none of not_the_apps and not marked expected by the app. Made once a query. Joined
    itself, a row's report (tens of KB, a crash's) would be read again for every install of it."""
    field = lambda name: f"coalesce(CAST(json_extract(payload, '$.{name}') AS TEXT), '')"
    rules = {}
    for domain, code, place in not_the_apps():
        rules.setdefault((domain, place), []).append(f"'{code}'")
    each = " OR ".join(f"({field('domain')} = '{domain}' AND {field('code')} IN ({','.join(codes)})"
                       + (f" AND instr({field('place')}, '{place}') > 0" if place else "") + ")"
                       for (domain, place), codes in rules.items())
    own = f"({field('severity')} <> 'expected' AND NOT ({each}))"
    return f"WITH problem AS MATERIALIZED (SELECT id, kind, app, os, {own} AS own FROM diag) "


def crash_free(db, now: int):
    """Per range: [installs that sent a crash, phone devices seen] since the range's first UTC day, both from the
    phone apps (iOS, Android; not macOS). The hub has no app start per install id, so the devices seen stand for the
    installs in use (one install, one device): an estimate. None on an older hub without diagnostic_installs."""
    if not has_table(db, "diag_install"):
        return None
    out = {}
    for key, days in CRASH_FREE_DAYS.items():
        first = now // DAY_MS - days + 1
        crashed = db.execute(problem_groups() + "SELECT count(DISTINCT i.install) FROM diag_install i JOIN problem d ON d.id = i.diagnostic_id"
                             f" WHERE d.kind = 'crash' AND i.day >= ? AND {PHONE_APP.format('d.app')} AND d.os NOT LIKE 'mac%'",
                             (first,)).fetchone()[0]
        seen = db.execute(f"SELECT count(*) FROM account_device WHERE last_seen_at >= ? AND {PHONE_APP.format('app')}",
                          (first * DAY_MS,)).fetchone()[0]
        out[key] = [crashed, seen]
    return out


def problem_installs(db, now: int):
    """Per range (as crash_free): the distinct phone installs that sent an error, and any error or crash, since the
    range's first UTC day: counts only. None on an older hub without diagnostic_installs."""
    if not has_table(db, "diag_install"):
        return None
    out = {}
    for key, days in CRASH_FREE_DAYS.items():
        first = now // DAY_MS - days + 1
        row = db.execute(problem_groups() + "SELECT count(DISTINCT CASE WHEN d.kind = 'error' THEN i.install END), count(DISTINCT i.install)"
                         " FROM diag_install i JOIN problem d ON d.id = i.diagnostic_id"
                         f" WHERE i.day >= ? AND {PHONE_APP.format('d.app')} AND d.os NOT LIKE 'mac%' AND d.own", (first,)).fetchone()
        out[key] = [row[0], row[1]]
        # Per platform: installs with an error or crash, phones seen (the same days, apps as in crash_free).
        for prefix in ("ios", "android"):
            hit = db.execute(problem_groups() + "SELECT count(DISTINCT i.install) FROM diag_install i JOIN problem d ON d.id = i.diagnostic_id"
                             " WHERE i.day >= ? AND d.app LIKE ? AND d.os NOT LIKE 'mac%' AND d.own", (first, prefix + "/%")).fetchone()[0]
            seen = db.execute("SELECT count(*) FROM account_device WHERE last_seen_at >= ? AND app LIKE ?", (first * DAY_MS, prefix + "/%")).fetchone()[0]
            crash = db.execute(problem_groups() + "SELECT count(DISTINCT i.install) FROM diag_install i JOIN problem d ON d.id = i.diagnostic_id"
                               " WHERE d.kind = 'crash' AND i.day >= ? AND d.app LIKE ? AND d.os NOT LIKE 'mac%'", (first, prefix + "/%")).fetchone()[0]
            out[key] += [hit, seen, crash]
    return out


def current_build_installs(db, now: int):
    """[phones on current builds, of them with an error or crash report in the last 24 hours; then the same for iOS and Android]. Current: builds under 24 hours
    old by their id (`ios/YYYYMMDDHHMM`, UTC); the phones are the latest `build:<app>` levels of them, the problem phones the
    distinct installs with a report from such a build in the last 24 hours. Counts only; None on an older hub."""
    if not has_table(db, "diag_install"):
        return None
    current = {}
    for kind, value, _ in db.execute("SELECT metric, value, max(hour) FROM stat WHERE key = '' AND metric LIKE 'build:%' GROUP BY metric"):
        app = kind[6:]
        try:
            stamp = datetime.datetime.strptime(app.split("/", 1)[1], "%Y%m%d%H%M").replace(tzinfo=datetime.timezone.utc)
        except (IndexError, ValueError):
            continue
        if app.split("/", 1)[0] in DEVICE_PLATFORMS and 0 <= now - stamp.timestamp() * 1000 < DAY_MS:
            current[app] = value
    stamp = ("coalesce(i.at, i.day * 86400000)" if "at" in {r[1] for r in db.execute("PRAGMA table_info(diag_install)")}
             else "i.day * 86400000")
    out = []
    for prefix in ("", "ios/", "android/"):
        apps = [a for a in current if a.startswith(prefix)]
        hit = 0
        if apps:
            marks = ",".join("?" * len(apps))
            hit = db.execute(problem_groups() + "SELECT count(DISTINCT i.install) FROM diag_install i JOIN problem d ON d.id = i.diagnostic_id"
                             f" WHERE {stamp} > ? AND d.app IN ({marks}) AND d.os NOT LIKE 'mac%' AND d.own",
                             (now - DAY_MS, *apps)).fetchone()[0]
        out += [sum(current[a] for a in apps), hit]
    return out


def daily_problem_installs(db, now: int):
    if not has_table(db, "diag_install"):
        return None
    today = now // DAY_MS
    return dict(db.execute(
        problem_groups() + "SELECT i.day, count(DISTINCT i.install) FROM diag_install i"
        " JOIN problem d ON d.id = i.diagnostic_id"
        f" WHERE i.day BETWEEN ? AND ? AND {PHONE_APP.format('d.app')}"
        f" AND d.os NOT LIKE 'mac%' AND d.kind IN ('error', 'crash') AND d.own GROUP BY i.day",
        (today - CRASH_FREE_DAYS["0"] + 1, today)))


def diagnostics(db):
    installs = ("(SELECT count(DISTINCT install) FROM diag_install WHERE diagnostic_id = d.id)"
                if has_table(db, "diag_install") else "NULL")
    cursor = db.execute(f"SELECT d.*, {installs} AS installs FROM diag d ORDER BY last_seen DESC")
    columns = [c[0] for c in cursor.description]
    rows = [dict(zip(columns, row)) for row in cursor]
    # Its builds ([app, reports, last seen]) and its reports in the last 24 hours, per hour (newer hubs, spec 4).
    builds, hours = {}, {}
    if has_table(db, "diag_build"):
        for i, app, n, seen in db.execute("SELECT diagnostic_id, app, count, last_seen FROM diag_build ORDER BY app"):
            builds.setdefault(i, []).append([app, n, seen])
    now_h = int(time.time()) // 3600
    # A group's id: this hub's integer, or its signature where the mesh's groups are read (mesh_views); the hours'
    # key is the same one as text.
    for key, hour, n in db.execute("SELECT key, hour, value FROM stat WHERE metric = 'diag' AND hour > ? AND hour <= ?", (now_h - 24, now_h)):
        hours.setdefault(str(key), [0] * 24)[23 - (now_h - hour)] += n
    for r in rows:
        r["builds"], r["hours_24h"] = builds.get(r["id"], []), hours.get(str(r["id"]), [0] * 24)
        r["expected"] = expected_report(r.get("kind") or "", payload_dict(r.get("payload")), [b[0] for b in r["builds"]])
    return with_causes(db, rows)


def payload_dict(payload) -> dict:
    """A report's payload as a dict ({} when it is none)."""
    try:
        p = json.loads(payload or "{}") if isinstance(payload, str) else payload
    except ValueError:
        return {}
    return p if isinstance(p, dict) else {}


def with_causes(db, rows):
    """Each diagnostics row with its cause's totals over every group of it (builds, lines): reports (sum of counts) and
    the distinct installs. Counts only."""
    if not rows or not has_table(db, "diag_install"):
        return rows
    ids = {}
    for diagnostic_id, install in db.execute("SELECT diagnostic_id, install FROM diag_install"):
        ids.setdefault(diagnostic_id, set()).add(install)
    total = {}
    for r in rows:
        try:
            p = json.loads(r["payload"] or "{}") or {}
            p = p if isinstance(p, dict) else {}
        except ValueError:
            p = {}
        r["_cause"] = problem_cause(r["kind"], p)
        t = total.setdefault(r["_cause"], [0, set()])
        t[0] += r["count"] or 0
        t[1] |= ids.get(r["id"], set())
    for r in rows:
        t = total[r.pop("_cause")]
        r["cause_reports"], r["cause_installs"] = t[0], len(t[1])
    return rows


# Reports the Problems view keeps under "Expected", whichever build sent them: what today's apps count as expected
# themselves (iOS `Noise` and `Diagnostics.recordUnreported`, Android `CrashReports.noise`) and what is no fault of the
# app (the network, the proxy in front of a hub, a locked phone, iOS taking the time back). An older build reports them
# as problems; they say nothing an app change would fix. Only what is that whatever its place: a hub's 503, a 410 or
# 426, a socket's or a file's failure stay problems here (today's apps tell those apart themselves). Each rule: domain,
# codes, a text its place must contain (None: any place), and optionally the first iOS build that reports the code
# only when it is a problem (a group counts as expected then only if every build it came from is older).
EXPECTED_REPORTS = [
    # Offline, timed out, cancelled, an answer broken on the way (a captive portal, a bad network).
    ("NSURLErrorDomain", ("-999", "-1000", "-1001", "-1003", "-1004", "-1005", "-1006", "-1009", "-1017", "-1018",
                          "-1020"), None),
    # A broken TLS handshake: builds before 26 Nov reported every one; since, only a refused certificate (a problem).
    ("NSURLErrorDomain", ("-1200",), None, 202611261400),
    # The proxy in front of a hub while it restarts: builds before 26 Nov reported it; since, the app counts it itself,
    # so one from a newer build is something else.
    ("HTTP", ("502", "504"), None, 202611261400),
    # A limit; no room now.
    ("HTTP", ("429", "507"), None),
    # A delivery the recipient's hub refuses for its key or because they take no requests: the core sends it again
    # identified, or drops a request (spec 3.3).
    ("HTTP", ("403",), "POST v1/inbox"),
    ("NotificationFallback", ("network", "busy", "timeout", "lockedBeforeFirstUnlock"), None),
    ("Keychain", ("-25308",), None),  # not unlocked since a restart
    ("SharedAccess", ("a slow request",), None),  # the network under a turn, not the turn
    # No time from iOS for the database, the turn taken back, the state file replaced while opened: nothing written.
    ("YoCore.YoError", ("Save/Busy", "Save/TurnEnded", "Save/Io/6922", "Replaced", "NotOnYo", "Blocked", "GroupEmpty",
                        "Clock"), None),
    ("StateMigration", ("StateMigration V1 Io/6922",), None),
    ("com.apple.AuthenticationServices.AuthorizationError", ("1004",), None),  # the sheet given up
    ("LiveActivity", ("request visibility", "disabled"), None),
    ("attest", ("unrecognized_app",), None),  # a sideloaded or self-built Android app
]


def ios_build(app) -> int | None:
    """The build number of an iOS app name ("ios/202611251500"), else None."""
    found = re.fullmatch(r"ios/(\d+)", str(app or ""))
    return int(found.group(1)) if found else None


def expected_report(kind: str, payload: dict, apps=()) -> bool:
    """Whether a report group is expected (`severity`, or one of EXPECTED_REPORTS); never a crash. `apps`: every build
    the group came from (its payload names only the last one's)."""
    if payload.get("severity") == "expected":
        return True
    if kind == "crash":
        return False
    domain, code, place = payload.get("domain", ""), str(payload.get("code", "")), str(payload.get("place", ""))
    for d, codes, where, *before in EXPECTED_REPORTS:
        if domain == d and code in codes and (where is None or where in place):
            if not before:
                return True
            builds = [ios_build(a) for a in (list(apps) or [payload.get("app")])]
            return all(b is not None and b < before[0] for b in builds)
    return False


def problem_cause(kind: str, payload: dict):
    """What a crash or error group is about, without the build it came from or the line it was raised on: the hub keeps
    a group per build ("app") and per line, so every new build would open the same problem again."""
    if kind == "crash":
        return (kind, payload.get("exception", ""), payload.get("termination", ""))
    place = re.sub(r":\d+", "", re.sub(r"^\w+/", "", str(payload.get("place", ""))))  # YoNotify/Hub.swift:240 -> Hub.swift
    return (kind, payload.get("domain", ""), payload.get("code", ""), place)


def open_problems(db, now: int) -> dict:
    """Problems open at each point: each support message not handled, and each cause (problem_cause) with a crash or
    error group not done, "expected" ones left out."""
    spans = []
    if has_table(db, "support"):
        spans += [(a, b, None) for a, b in
                  db.execute("SELECT created_at, done_at FROM support WHERE from_team = 0").fetchall()]
    if has_table(db, "diag"):
        apps = {}
        if has_table(db, "diag_build"):
            for i, app in db.execute("SELECT diagnostic_id, app FROM diag_build"):
                apps.setdefault(i, []).append(app)
        ident = "id" if "id" in {r[1] for r in db.execute("PRAGMA table_info(diag)")} else "NULL"  # an older hub's
        for i, kind, first, last, done, payload in db.execute(
                f"SELECT {ident}, kind, first_seen, last_seen, done, payload FROM diag"):
            try:
                p = json.loads(payload or "{}") or {}
                p = p if isinstance(p, dict) else {}
            except ValueError:
                p = {}
            if not expected_report(kind, p, apps.get(i, ())):
                spans.append((first, last if done else None, problem_cause(kind, p)))

    def at(t):
        open_ = [(a, b, c) for a, b, c in spans if a <= t and (b is None or b > t)]
        return sum(1 for *_, c in open_ if c is None) + len({c for *_, c in open_ if c is not None})
    hour, midnight = now // 3600000, now - now % DAY_MS
    return {"hours": [at(min(now, (h + 1) * 3600000)) for h in range(hour - 23, hour + 1)],
            "days": [at(min(now, midnight + (1 - i) * DAY_MS)) for i in range(364, -1, -1)]}


# How long a Yo took from the hub taking it to its device's ack, finest first (the hub's Event::latency); before the
# finer four, latency-slow held all later than 60 s, since then later than 24 hours.
ACK_BANDS = ("latency-1s", "latency-5s", "latency-60s", "latency-10m", "latency-1h", "latency-6h", "latency-24h",
             "latency-slow")
# The envelopes waiting by age, sampled hourly by the hub: under 1 h, 1-6 h, 6-24 h, 1-7 days, older.
QUEUE_AGES = ("queue-age-1h", "queue-age-6h", "queue-age-24h", "queue-age-7d", "queue-age-older")


def ack_times(db, now: int) -> dict:
    """The acks per band of ACK_BANDS (in its order) in the last 24 hours and the last 7 days (the current hour in both)."""
    hour = now // 3600000
    out = {}
    for name, hours in (("24h", 24), ("7d", 168)):
        sums = dict(db.execute(
            "SELECT metric, sum(value) FROM stat WHERE key = '' AND metric IN (" + ",".join("?" for _ in ACK_BANDS) +
            ") AND hour > ? AND hour <= ? GROUP BY 1", (*ACK_BANDS, hour - hours, hour)))
        out[name] = [sums.get(k, 0) for k in ACK_BANDS]
    return out


def queue_ages(db, now: int) -> dict:
    """The waiting envelopes per band of QUEUE_AGES (in its order): "now" the latest hourly sample ("hour" its hour),
    "24h" and "7d" the mean of the samples in those hours; None before the hub samples them."""
    hour = now // 3600000
    rows = {}
    for kind, h, value in db.execute(
            "SELECT metric, hour, value FROM stat WHERE key = '' AND metric IN (" + ",".join("?" for _ in QUEUE_AGES) +
            ") AND hour > ? AND hour <= ?", (*QUEUE_AGES, hour - 168, hour)):
        rows.setdefault(h, {})[kind] = value
    if not rows:
        return None
    latest = max(rows)

    def mean(hours):
        kept = [rows[h] for h in rows if h > hour - hours]
        return [round(sum(r.get(k, 0) for r in kept) / len(kept), 1) if kept else None for k in QUEUE_AGES]
    return {"hour": latest, "now": [rows[latest].get(k, 0) for k in QUEUE_AGES], "24h": mean(24), "7d": mean(168)}


def deliveries(db, hour):
    today = hour // 24
    counts = dict(db.execute("SELECT hour, value FROM stat WHERE metric = 'deliveries' AND key = '' AND hour BETWEEN ? AND ?",
                             ((today - 13) * 24, hour)))
    return {"day": sum(n for h, n in counts.items() if h >= hour - 24),
            "hours": [counts.get(h, 0) for h in range(hour - 23, hour + 1)],
            "days": [sum(counts.get(d * 24 + h, 0) for h in range(24)) for d in range(today - 13, today + 1)]}


def levels(db, now: int, messages=None, blobs=None) -> dict:
    """The hub's hourly samples from stats as the page's histories. A sample at an hour's start is the level at the end of
    the hour before, so its day is (hour - 1) // 24. "active48" [[hour, accounts seen within 48 hours], ...] (from when the hub samples it), "active_days" {day: users seen in its 24 hours} (today left out:
    the page has active_day), "queue_hours" {hour: [envelopes, bytes]} (48 hours) and "queue_days" {day: [...]} with
    the current values for this hour and today, "open_report_history" [{t, errors_open, crashes_open}]."""
    rows = {}
    for kind, hour, value in db.execute("""SELECT metric, hour, value FROM stat WHERE key = '' AND
        (metric IN ('active-48h','active-24h','queue-envelopes','queue-media-bytes','open-errors','open-crashes','attested')
         OR metric GLOB 'build:*' OR metric GLOB 'source:*' OR metric GLOB 'phones-24h*' OR metric GLOB 'problem-installs-24h*') ORDER BY hour"""):
        rows.setdefault(kind, {})[hour] = value
    hour_now, today = now // 3600000, now // DAY_MS
    by_day = lambda kind: {(h - 1) // 24: v for h, v in rows.get(kind, {}).items()}  # noqa: E731 (in order: the day's last)
    env, media = rows.get("queue-envelopes", {}), rows.get("queue-media-bytes", {})
    hours = {str(h): [v, media.get(h, 0)] for h, v in env.items() if hour_now - h < 48}
    day_media = by_day("queue-media-bytes")
    days = {str(d): [v, day_media.get(d, 0)] for d, v in by_day("queue-envelopes").items()}
    if isinstance(messages, int) and isinstance(blobs, (list, tuple)) and len(blobs) == 2:
        hours[str(hour_now)] = days[str(today)] = [messages, blobs[1] or 0]
    errors, crashes = rows.get("open-errors", {}), rows.get("open-crashes", {})
    builds, sources, error_free = {}, {}, {}
    for kind, values in rows.items():
        if kind.startswith("build:"):
            for h, v in values.items():
                # Older than a week every 4th hour alone (the 30-day view's step): the page's size kept small.
                if v > 0 and (hour_now - h < 168 or h % 4 == 0 or hour_now - h > 30 * 24):
                    builds.setdefault(str(h), {})[kind[6:]] = v
        elif kind.startswith("source:"):
            for h, v in values.items():
                if v > 0 and (hour_now - h < 168 or h % 4 == 0 or hour_now - h > 30 * 24):
                    sources.setdefault(str(h), {})[kind[7:]] = v
    # [phones, with a report, iOS phones, iOS with a report, Android phones, Android with a report]; None where the hub
    # had no per-platform level yet.
    for h, phones in rows.get("phones-24h", {}).items():
        if phones > 0 and (hour_now - h < 168 or h % 4 == 0 or hour_now - h > 30 * 24):
            row = [phones, rows.get("problem-installs-24h", {}).get(h, 0)]
            for p in ("ios", "android"):
                n = rows.get(f"phones-24h:{p}", {}).get(h)
                row += [n, rows.get(f"problem-installs-24h:{p}", {}).get(h, 0)] if n is not None else [None, None]
            error_free[str(h)] = row
    return {
        "active48": sorted(rows.get("active-48h", {}).items()),
        "active_days": {str(d): v for d, v in by_day("active-24h").items() if d < today},
        "queue_hours": hours,
        "queue_week": {str(h): [v, media.get(h, 0)] for h, v in env.items() if hour_now - 168 < h <= hour_now} | hours,
        "queue_days": days,
        "open_report_history": [{"t": h * 3600000 - 1, "errors_open": errors.get(h, 0), "crashes_open": crashes.get(h, 0)}
                                for h in sorted(set(errors) | set(crashes))],
        # {hour: {build: devices seen within 24 hours}} (`build:…`, hourly for a week, every 4th hour to 30 days, then
        # the day's last, at midnight): the releases over time.
        "build_levels": builds,
        # {hour: {source: devices seen within 48 hours}} (`source:…`: play, fdroid, github, android, ios, cli).
        "source_levels": sources,
        # {hour: [phones seen within 24 hours, of them with an error or crash report in those 24 hours, then the same for iOS and Android]}: the error-free share.
        "error_free_levels": error_free,
        # {hour: accounts attested} (`attested`, once the hub samples it); empty until then.
        "attested_levels": {str(h): v for h, v in rows.get("attested", {}).items()},
    }


# The mesh's stray rows (waiting envelopes, photos, reports): each lives on two nodes or more, so this node's own
# copies are a share of them. The admin adds up what every member counts of them, each row once (admin.py
# merge_stray, from each node's oy-node-stats), into LEVELS_DIR/mesh-stray-NAME.json once a minute; fresher than
# MESH_STRAY_FRESH_MS it stands in for this node's copies: the queue, its ages and oldest, the devices over the push
# backlog, the photos, the reports, and the queue's history by the hour.
MESH_STRAY_FRESH_MS = 5 * 60_000


# The vault (spec 2.6): what the hub keeps of it anyway, never anything sealed: that an account has one (its serial
# and when it changed), and its mailboxes by kind: a signed-in device's (0), and the doors, the ways back in: recovery
# key (1), passkey (2), keychain / Block Store (3). Synced tables: the mesh's.
MAILBOX_KINDS = {0: "device", 1: "recovery key", 2: "passkey", 3: "keychain"}


def vault_doors(db) -> dict:
    """{user id: {"serial", "updated_at", "doors": mailboxes, "kinds": {kind name: n}}} of the accounts with a vault;
    {} on a hub without the tables."""
    if not (has_table(db, "account_vault") and has_table(db, "account_mailbox")):
        return {}
    out = {uid: {"serial": serial, "updated_at": at, "doors": 0, "kinds": {}}
           for uid, serial, at in db.execute("SELECT user_id, serial, updated_at FROM account_vault")}
    for uid, kind, n in db.execute("SELECT user_id, kind, count(*) FROM account_mailbox GROUP BY 1, 2"):
        if uid in out:
            out[uid]["doors"] += n
            name = MAILBOX_KINDS.get(kind, f"kind {kind}")
            out[uid]["kinds"][name] = out[uid]["kinds"].get(name, 0) + n
    return out


def vault_setting(name: str) -> dict:
    """The hub's vault setting (spec 2.6): "enabled" ([apps.NAME] vault in its YO_CONFIG, or YO_VAULT=1 of a hub
    configured from the environment, which also has the old path off), "enforce" (vault_enforce: the old path off,
    else the dry run), "offer" (vault_offer, default on) and "min_build" (vault_min_build), of any app that has it."""
    out = {"enabled": False, "enforce": False, "offer": True, "min_build": []}
    if env_value(name, "YO_VAULT") == "1":
        return {**out, "enabled": True, "enforce": True}
    # oy-deploy's unit passes --config ETC/hub.toml, beside its env file; YO_CONFIG where the hub is started by it.
    path = env_value(name, "YO_CONFIG")
    if not path:
        env_file = (envs.get(name) or {}).get("env_file") or ""
        path = os.path.join(os.path.dirname(env_file), "hub.toml") if env_file else None
    if path and os.path.isdir(path):
        path = next((os.path.join(path, f) for f in ("oy.toml", "hub.toml") if os.path.isfile(os.path.join(path, f))), None)
    try:
        with open(path or "", "rb") as f:
            apps = (tomllib.load(f).get("apps") or {})
    except (OSError, tomllib.TOMLDecodeError):
        return out
    for section in apps.values():
        if isinstance(section, dict) and section.get("vault") is True:
            return {"enabled": True, "enforce": section.get("vault_enforce") is True,
                    "offer": section.get("vault_offer") is not False,
                    "min_build": [str(b) for b in section.get("vault_min_build") or []]}
    return out


def vault_summary(db, name: str, now: int, doors: dict) -> dict | None:
    """The accounts by where their way back is: a vault, the old backup only, neither; of the vaults, those with
    exactly one door (no second way back) and with none, and those changed in 24 hours. "enabled": the hub's YO_VAULT
    (the page greys the row while it is off). None on a hub without the vault's tables."""
    if not has_table(db, "account_vault"):
        return None
    total = db.execute("SELECT count(*) FROM account").fetchone()[0]
    backup_only = db.execute("SELECT count(*) FROM account_backup b WHERE NOT EXISTS "
                             "(SELECT 1 FROM account_vault v WHERE v.user_id = b.user_id)").fetchone()[0] \
        if has_table(db, "account_backup") else 0
    ways = [sum(n for k, n in d["kinds"].items() if k != "device") for d in doors.values()]
    setting = vault_setting(name)
    return {**setting, "total": total, "vault": len(doors),
            "backup_only": backup_only, "neither": max(0, total - len(doors) - backup_only),
            "one_door": ways.count(1), "no_door": ways.count(0),
            "updated_24h": sum(1 for d in doors.values() if d["updated_at"] and d["updated_at"] > now - DAY_MS)}


# --- What the dashboard does not need on every refresh ------------------------------------------------------------
# users.json carries the dashboard: counts, series, small lists. The users table (every account) and the Database
# widget's rows go into DETAIL_DIR/detail-NAME.db, which the admin page's backend reads only when those views are open:
# the users a page of 100 at a time, sorted and searched there (admin.py people), a table's rows when it is opened.
DETAIL_DIR = None  # beside users.json (OUT), unless set
DETAIL_USER_COLUMNS = ("id", "name", "created", "last_seen", "devices", "push", "platform", "secured", "backup_at",
                       "queued", "app", "requests_24h", "attest", "attest_reason", "attest_at", "doors", "stale")
DETAIL_USER_JSON = ("door_kinds", "device_list")


def write_detail(name: str, h: dict) -> None:
    """The environment's users and table rows into its detail database (replaced in one rename)."""
    path = os.path.join(DETAIL_DIR or os.path.dirname(os.path.abspath(OUT)), f"detail-{name}.db")
    tmp = path + ".new"
    if os.path.exists(tmp):
        os.remove(tmp)
    db = sqlite3.connect(tmp)
    try:
        cols = DETAIL_USER_COLUMNS + DETAIL_USER_JSON
        db.execute(f"CREATE TABLE users ({', '.join(cols)}, name_key TEXT)")
        db.executemany(f"INSERT INTO users VALUES ({', '.join('?' * (len(cols) + 1))})", [
            tuple(int(u[c]) if isinstance(u.get(c), bool) else u.get(c) for c in DETAIL_USER_COLUMNS)
            + tuple(json.dumps(u.get(c), separators=(",", ":")) if u.get(c) is not None else None for c in DETAIL_USER_JSON)
            + ((u.get("name") or "").lower(),) for u in h.get("users") or []])
        db.execute("CREATE TABLE db_rows (name TEXT PRIMARY KEY, columns TEXT, rows TEXT, count INTEGER)")
        book = (h.get("services") or {}).get("table") if isinstance(h.get("services"), dict) else None
        db.executemany("INSERT OR REPLACE INTO db_rows VALUES (?, ?, ?, ?)", [
            (t["name"], json.dumps(t.get("columns") or []), json.dumps(t.get("rows") or [], separators=(",", ":"), default=str),
             t.get("count")) for t in [*(h.get("tables") or []), *([book] if book else [])]])
        # Each problem group's whole report (its details, frames): the Problems view asks for it when a group opens.
        db.execute("CREATE TABLE diag_payload (id TEXT PRIMARY KEY, payload TEXT)")
        db.executemany("INSERT OR REPLACE INTO diag_payload VALUES (?, ?)",
                       [(str(d.get("id")), d.get("payload")) for d in h.get("diagnostics") or [] if d.get("payload") is not None])
        db.commit()
    finally:
        db.close()
    os.chmod(tmp, 0o640)  # names of users: the admin page's group only
    os.replace(tmp, path)


# What the dashboard reads of a problem report (app.js diagInfo, diagCause, the Problems view's places and builds);
# the rest (its details, its frames) stays in the detail database until a group is opened.
LIGHT_PAYLOAD = ("domain", "code", "place", "function", "file", "line", "endpoint", "message", "exception", "termination",
                 "severity", "app", "release", "version")


def light_payload(payload):
    try:
        p = json.loads(payload) if isinstance(payload, str) else payload
    except ValueError:
        return payload
    if not isinstance(p, dict):
        return payload
    out = {k: p[k] for k in LIGHT_PAYLOAD if k in p}
    frame = next((line for line in str(p.get("frames") or "").split("\n") if re.search(r"\bYo\b", line)), None)
    if frame:
        out["frames"] = frame
    return json.dumps(out, separators=(",", ":"))


def slim(h: dict) -> dict:
    """The dashboard's part of an environment: the users, the tables' rows and the problem reports' details left to
    the detail database."""
    if not isinstance(h, dict) or "users" not in h:
        return h
    out = {k: v for k, v in h.items() if k != "users"}
    out["users_total"] = len(h.get("users") or [])
    out["tables"] = [{"name": t["name"], "count": t.get("count")} for t in h.get("tables") or []]
    out["diagnostics"] = [{**d, "payload": light_payload(d.get("payload")), "light": True} for d in h.get("diagnostics") or []]
    if isinstance(h.get("services"), dict) and isinstance(h["services"].get("table"), dict):
        t = h["services"]["table"]
        out["services"] = {**h["services"], "table": {"name": t.get("name"), "columns": t.get("columns"), "count": t.get("count")}}
    return out


def user_apps(users: list) -> dict:
    """{app: distinct users with a device on it} (app_builds' baseline without the users themselves)."""
    out = {}
    for u in users:
        for a in {u.get("app")} | {d.get("app") for d in u.get("device_list") or []}:
            if a:
                out[a] = out.get(a, 0) + 1
    return out


def share_series(users: list, now: int, at) -> dict:
    """A share of all accounts over time (Secured: a backup; Attested: attested), as counts the page divides: at the
    end of each of the last 31 UTC days and 73 hours, [slot, accounts made by then, of them with it by then]; and the
    first time anyone had it."""
    import bisect
    made = sorted(u.get("created") or 0 for u in users)
    got = sorted(t for t in (at(u) for u in users) if t)
    day, hour = now // DAY_MS, now // 3_600_000
    point = lambda slot, end: [slot, bisect.bisect_left(made, end), bisect.bisect_left(got, end)]  # noqa: E731
    return {"first": got[0] if got else None,
            "days": [point(d, (d + 1) * DAY_MS) for d in range(day - 30, day + 1)],
            "hours": [point(h, (h + 1) * 3_600_000) for h in range(hour - 72, hour + 1)]}


# Each node's own answer times (Oy's answer_time.rs: from a request arriving at the node to its answer being ready,
# per kind), a histogram per node, hour and kind in the synced stat_hist (by the day in stat_hist_day): "bucket:count"
# pairs; 1 ms buckets below a second, 10 ms to 5 s, one beyond.
def hist_floor_ms(i: int) -> int:
    return i if i < 1000 else 1000 + (i - 1000) * 10 if i < 1400 else 5000


def hist_add(into: dict, text: str) -> None:
    """A histogram as the hub writes it ("BUCKET:N,...") added to `into`."""
    try:  # (a month of them is millions of buckets: read in one go, not part by part)
        numbers = list(map(int, (text or "").replace(":", ",").split(",")))
        if len(numbers) % 2 == 0 and min(numbers) >= 0 and max(numbers[::2]) < 1401:
            get = into.get
            for i, n in zip(numbers[::2], numbers[1::2]):
                into[i] = get(i, 0) + n
            return
    except ValueError:
        pass
    for part in (text or "").split(","):
        i, _, n = part.partition(":")
        if i.isdigit() and n.isdigit() and int(i) < 1401:
            into[int(i)] = into.get(int(i), 0) + int(n)


def hist_quantile(hist: dict, q: float):
    """The q quantile in ms: its bucket's least time (below a second within 1 ms), as the hub reckons it."""
    import math
    total = sum(hist.values())
    if not total:
        return None
    target, seen = max(1, math.ceil(q * total)), 0
    for i in sorted(hist):
        seen += hist[i]
        if seen >= target:
            return hist_floor_ms(i)
    return hist_floor_ms(max(hist))


def answer_ranges(db, hour: int) -> dict:
    """{range: {node: {kind: [answers, p50, p90, p99]}}}, and "" the mesh's (every node's histograms merged), for each
    of the page's ranges ("1", "7", "30" days; "0" all; "-1" the last hour: the histograms are kept per finished hour, so
    the last finished one); each {} without the tables (a mesh of a release from before). Each range holds the shorter
    ones, so every row is read once, into the shortest range it is in, and the ranges are added up from there."""
    spans = (("-1", 2), ("1", 24), ("7", 7 * 24), ("30", 30 * 24), ("0", None))  # ("-1": the hours after hour - 2)
    if "synchronized" not in {r[1] for r in db.execute("PRAGMA database_list")} or not db.execute(
            "SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'stat_hist'").fetchone()[0]:
        return {name: {} for name, _ in spans}
    per = {name: {} for name, _ in spans}  # {range: {(node, kind): histogram}} of the rows in no shorter range
    for h, node, kind, text in db.execute("SELECT hour, node, kind, hist FROM synchronized.stat_hist"):
        name = next(name for name, hours in spans if hours is None or h > hour - hours)
        hist_add(per[name].setdefault((node, kind), {}), text)
    for node, kind, text in db.execute("SELECT node, kind, hist FROM synchronized.stat_hist_day"):
        hist_add(per["0"].setdefault((node, kind), {}), text)
    out, sums = {}, {}
    for name, _ in spans:
        for (node, kind), hist in per[name].items():
            for key in ((node, kind), ("", kind)):
                into = sums.setdefault(key, {})
                for i, n in hist.items():
                    into[i] = into.get(i, 0) + n
        out[name] = {}
        for (who, kind), h in sums.items():
            out[name].setdefault(who, {})[kind] = [sum(h.values()), hist_quantile(h, .5), hist_quantile(h, .9), hist_quantile(h, .99)]
    return out


# The Problems card's Ping p90 row: the mesh's ping p90 over time, so a change (a release, a relay) shows. From the same
# histograms (every node's merged): per finished hour (the last PING_HOURS kept in stat_hist) and per UTC day (every
# day: stat_hist_day, and the hours still in stat_hist by their day). Counts and milliseconds only.
PING_KINDS = ("ping", "ping-eu", "ping-am", "ping-as", "ping-other")
PING_HOURS = 48


def ping_series(db, hour: int) -> dict:
    """{"hours": {kind: {hour: p90}}, "days": {kind: {day: p90}}} for PING_KINDS; {} without the tables."""
    if "synchronized" not in {r[1] for r in db.execute("PRAGMA database_list")} or not db.execute(
            "SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'stat_hist'").fetchone()[0]:
        return {}
    marks = ",".join("?" * len(PING_KINDS))
    hours, days = {}, {}
    for h, kind, text in db.execute(f"SELECT hour, kind, hist FROM synchronized.stat_hist WHERE kind IN ({marks})", PING_KINDS):
        if h > hour - PING_HOURS:
            hist_add(hours.setdefault(kind, {}).setdefault(h, {}), text)
        hist_add(days.setdefault(kind, {}).setdefault(h // 24, {}), text)
    if db.execute("SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'stat_hist_day'").fetchone()[0]:
        for d, kind, text in db.execute(f"SELECT day, kind, hist FROM synchronized.stat_hist_day WHERE kind IN ({marks})", PING_KINDS):
            hist_add(days.setdefault(kind, {}).setdefault(d, {}), text)
    p90 = lambda slots: {str(k): hist_quantile(h, .9) for k, h in sorted(slots.items()) if h}  # noqa: E731
    return {"hours": {k: p90(v) for k, v in hours.items()}, "days": {k: p90(v) for k, v in days.items()}}


def node_ranges(db, hour: int, now_ms: int | None = None) -> dict:
    """node_24h for each of the page's ranges: "1", "7", "30" days (by the hour) and "0" (everything: the hours kept
    and the days before them, stat_mesh_day); "-1" the last 60 minutes (node_hour), with `now_ms`."""
    out = {str(d): node_24h(db, hour, d * 24) for d in (1, 7, 30)}
    out["0"] = node_24h(db, hour, None)
    if now_ms is not None:
        out["-1"] = node_hour(db, now_ms)
    return out


def node_hour(db, now_ms: int) -> dict:
    """Per node of the mesh, its Yos taken ("yo-in") and handed out ("yo-out") in the last 60 minutes, the running
    one included, from each node's per-minute counts (stat_mesh_minute). {} without the table."""
    if "synchronized" not in {r[1] for r in db.execute("PRAGMA database_list")} or not db.execute(
            "SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'stat_mesh_minute'").fetchone()[0]:
        return {}
    minute, out = now_ms // 60_000, {}
    for node, kind, n in db.execute("SELECT node, kind, sum(n) FROM synchronized.stat_mesh_minute WHERE minute > ? "
                                    "AND kind IN ('yo-in', 'yo-out') GROUP BY 1, 2", (minute - 60,)):
        out.setdefault(node, {"yo_in": 0, "yo_out": 0})["yo_in" if kind == "yo-in" else "yo_out"] = n
    return out


def node_24h(db, hour: int, hours: int | None = 24) -> dict:
    """Per node of the mesh, its last `hours` (None: all it has) from the synced statistics (stat_mesh, each node's
    own counts): the Yos it took ("yo-in") and handed out ("yo-out"). {} without the table."""
    if "synchronized" not in {r[1] for r in db.execute("PRAGMA database_list")} or not db.execute(
            "SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'stat_mesh'").fetchone()[0]:
        return {}
    out = {}
    which = "metric IN ('yo-in', 'yo-out') AND key = ''"
    sql = f"SELECT node, metric, sum(value) FROM synchronized.stat_mesh WHERE hour > ? AND {which} GROUP BY 1, 2"
    args = (hour - hours if hours else -1,)
    if hours is None:
        sql = f"""SELECT node, metric, sum(v) FROM (SELECT node, metric, value AS v FROM synchronized.stat_mesh WHERE {which}
                  UNION ALL SELECT node, metric, value FROM synchronized.stat_mesh_day WHERE {which}) GROUP BY 1, 2"""
        args = ()
    for node, metric, n in db.execute(sql, args):
        out.setdefault(node, {"yo_in": 0, "yo_out": 0})["yo_in" if metric == "yo-in" else "yo_out"] = n
    return out


def requests_24h(db, hour: int) -> list:
    """[(user id, signed requests in the last 24 hours)]: where the mesh has them (Oy's db/mesh_stat.rs: each node's
    per user and hour, once the hour is over, in stat_mesh as metric "request"), the mesh's finished hours and this
    node's running one; else this node's own (stat_request, kept 25 hours)."""
    local = (db.execute("SELECT user_id, hour, n FROM stat_request WHERE hour > ?", (hour - 24,)).fetchall()
             if has_table(db, "stat_request") else [])
    schemas = {r[1] for r in db.execute("PRAGMA database_list")}
    mesh = []
    if "synchronized" in schemas and db.execute(
            "SELECT count(*) FROM synchronized.sqlite_schema WHERE type = 'table' AND name = 'stat_mesh'").fetchone()[0]:
        mesh = db.execute("SELECT key, sum(value) FROM synchronized.stat_mesh WHERE metric = 'request' AND hour > ? "
                          "AND hour < ? GROUP BY key", (hour - 24, hour)).fetchall()
    if not mesh:
        out = {}
        for user, _, n in local:
            out[user] = out.get(user, 0) + n
        return list(out.items())
    out = {bytes.fromhex(k): n for k, n in mesh}
    for user, h, n in local:
        if h == hour:
            out[user] = out.get(user, 0) + n
    return list(out.items())


def mesh_stray(name: str, now: int) -> dict | None:
    try:
        with open(os.path.join(LEVELS_DIR, f"mesh-stray-{name}.json")) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or now - (data.get("at_ms") or 0) > MESH_STRAY_FRESH_MS or not data.get("answered"):
        return None
    return data


def mesh_reports(db, stray: dict) -> None:
    """The mesh's reports as `support_report` (a report per pair, its latest, as Oy's own view)."""
    db.execute("CREATE TEMP TABLE mesh_support_report (id TEXT, reporter TEXT, reported_id TEXT, reason INTEGER, "
               "created_at INTEGER)")
    db.executemany("INSERT INTO mesh_support_report VALUES (?, ?, ?, ?, ?)", [tuple(r) for r in stray["reports"]])
    db.execute("DROP VIEW IF EXISTS temp.support_report")
    db.execute("""CREATE TEMP VIEW support_report AS SELECT unhex(reporter) AS reporter, unhex(reported_id) AS reported_id,
        reason, max(created_at) AS created_at FROM mesh_support_report GROUP BY reporter, reported_id""")


def apply_mesh_stray(out: dict, stray: dict, now: int, backlog: int) -> None:
    """The mesh's stray figures in place of this node's copies (mesh_stray)."""
    hour, today = now // 3_600_000, now // DAY_MS
    out["messages"], out["oldest_waiting"], out["blobs"] = stray["messages"], stray["oldest"], list(stray["blobs"])
    out["push_backlog_devices"] = sum(1 for n in stray["devices"].values() if n > backlog)
    hours = {int(h): v for h, v in stray["hours"].items()}

    def mean(span):
        kept = [v[3:8] for h, v in hours.items() if h > hour - span]
        return [round(sum(v[i] for v in kept) / len(kept), 1) for i in range(5)] if kept else None
    out["queue_ages"] = {"hour": hour, "now": list(stray["ages"]), "24h": mean(24), "7d": mean(168)}
    for t in out.get("tables") or []:
        if t.get("name") == "message":
            t["count"] = stray["messages"]
        elif t.get("name") == "message_blob":
            t["count"] = stray["blobs"][0]
        elif t.get("name") == "support_report":
            t["count"] = len(stray["reports"])
    # The queue's history: the mesh's hours over this node's (and the history kept from before, levels_archive).
    for h, v in hours.items():
        if hour - h < 48:
            out.setdefault("queue_hours", {})[str(h)] = [v[0], v[2]]
        if hour - 168 < h <= hour:
            out.setdefault("queue_week", {})[str(h)] = [v[0], v[2]]
        out.setdefault("queue_days", {})[str((h - 1) // 24)] = [v[0], v[2]]
    now_row = [stray["messages"], stray["blobs"][1]]
    for key, at in (("queue_hours", str(hour)), ("queue_week", str(hour)), ("queue_days", str(today))):
        out.setdefault(key, {})[at] = now_row
    out["stray_counted"] = {"at": stray["at_ms"], "answered": stray["answered"], "missing": stray.get("missing") or {}}


# The figures every minute (cheap, and what changes by the minute); the rest, the slow ones, every SLOW_EVERY or when
# the page asks after a change: by one node for the whole mesh (its rows, publish_slow), or here (collect_env).
FAST_PARTS = frozenset({
    "counted", "app", "version", "live", "events", "total", "devices", "messages", "secured", "active_today",
    "active_day", "active_users", "active_month", "signup_minutes", "signups_hours", "blobs", "oldest_waiting",
    "push_backlog_devices", "ops_problems", "service_health", "services", "support_hours", "support_last",
    "support_unread_days", "reserved", "groups", "open_report_counts", "diagnostics_open", "queue_ages", "size"})
STRAY_PARTS = frozenset({"messages", "oldest_waiting", "push_backlog_devices", "blobs", "queue_ages"})
FAST_KEYS = (FAST_PARTS - {"app", "version"}) | {"min_app", "bot_min", "errors"}


def hub(name: str, path: str, fast: bool = False) -> dict:
    """Each part on its own: one that fails (a table or column the hub's schema no longer has) comes out as None (or
    empty) with its error in "errors", the others still show. `fast`: FAST_KEYS only (events without its days)."""
    db = murmur_db(path) if is_murmur(path) else sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    errors = {}

    # The minute's figures of the waiting envelopes and photos: the mesh's come over them anyway (apply_mesh_stray), so
    # this node's 100,000 rows are not counted for nothing.
    mesh_counts = fast and is_murmur(path) and mesh_stray(name, int(time.time() * 1000)) is not None

    def part(key, fn, empty=None):
        if fast and (key not in FAST_PARTS or mesh_counts and key in STRAY_PARTS):
            return empty
        started = time.process_time()
        try:
            return fn()
        except (sqlite3.Error, OSError, ValueError, TypeError, AttributeError) as e:
            errors[key] = str(e)
            return empty
        finally:
            if PROFILE:
                PROFILE[key] = PROFILE.get(key, 0) + time.process_time() - started

    try:
        prepare_stats(db)
        counted = part("counted", lambda: mesh_views(db, name, int(time.time() * 1000), fast), [])
        stray = mesh_stray(name, int(time.time() * 1000)) if is_murmur(path) else None
        if stray:
            part("reports", lambda: mesh_reports(db, stray))
        one = lambda sql, *args: db.execute(sql, args).fetchone()[0]  # noqa: E731
        now = int(time.time() * 1000)
        bots = list(envs.get(name).get("bot_apps", {}))
        week_ago = now - WEEK_MS
        midnight = now - now % DAY_MS  # UTC days
        # Devices.app (Yo-App, spec 4.1) comes with a newer hub.
        has_app = part("app", lambda: one("SELECT count(*) FROM pragma_table_info('account_device') WHERE name = 'app'"), 0)
        users = part("users", lambda: [
            {"id": uid.hex(), "created": created, "name": text(name),
             "devices": devices, "last_seen": seen, "push": bool(push_token), "platform": platform,
             "secured": backup is not None, "backup_at": backup, "queued": queued, "app": text(app)}
            for uid, created, name, devices, seen, platform, push_token, backup, queued, app
            in db.execute(USERS if has_app else USERS.replace("max(d.app)", "NULL"), (USERS_LIMIT,))
        ], [])
        # Signed requests (spec 3.3) each user sent in the last 24 hours: strangers' floods. The hub counts requests
        # only, per hour (request_hours, kept 25 hours); a contact's delivery is sealed and never counted by sender.
        hour = now // 3_600_000
        requests = dict(part("requests_24h", lambda: requests_24h(db, hour), []))
        for u in users:
            u["requests_24h"] = requests.get(bytes.fromhex(u["id"]), 0)
        # Each account's doors (its vault's mailboxes, by kind); None without a vault.
        doors = part("vault_doors", lambda: vault_doors(db), {})
        for u in users:
            d = doors.get(bytes.fromhex(u["id"]))
            u["doors"], u["door_kinds"] = (d["doors"], d["kinds"]) if d else (None, None)
        # Each account's attestation verdict (spec 4.2), measured only: "attested", "failed" (with its reason), none.
        # attest_at is the latest verdict's time: the Attested row's line is derived from it as Secured's is from
        # backup_at, so an account attested again moves to the later time (the hub's `attested` level has no such drift).
        verdicts = {uid: (state, reason, at) for uid, state, reason, at in part("user_attestation", lambda: db.execute(
            "SELECT user_id, state, reason, at_ms FROM account_attestation").fetchall() if has_table(db, "account_attestation") else [], [])}
        for u in users:
            state, reason, at = verdicts.get(bytes.fromhex(u["id"]), (None, None, None))
            u["attest"], u["attest_reason"], u["attest_at"] = state, text(reason) if reason else None, at
        # Accounts Play Integrity saw (an Android verdict, attested or failed): a Play build's, never F-Droid's or GitHub's.
        play_seen = set(part("play_seen", lambda: [uid for (uid,) in db.execute(
            "SELECT user_id FROM account_attestation WHERE platform = 'android'")] if has_table(db, "account_attestation") else [], []))
        has_version = part("version", lambda: one(
            "SELECT count(*) FROM pragma_table_info('account_device') WHERE name = 'version'"), 0)
        # Each user's devices, for the user panel: when added, last seen (to the day), push service, app build; an
        # F-Droid or GitHub build without a token as "connection".
        device_list = part("device_list", lambda: [
            (uid, {"created": created, "last_seen": seen, "app": text(app),
                   "push": PUSH.get(platform, str(platform)) if has_token
                   else "connection" if floss_device(text(app), text(version), uid in play_seen) else None},
             (text(app), text(version), bool(has_token)))
            for uid, created, seen, platform, has_token, app, version in db.execute(
                "SELECT user_id, created_at, last_seen_at, push_platform, length(push_token) > 0, "
                + ("app" if has_app else "NULL") + ", " + ("version" if has_version else "NULL")
                + " FROM account_device ORDER BY last_seen_at DESC")], [])
        by_user, push_of = {}, {}
        for uid, d, p in device_list:
            by_user.setdefault(uid.hex(), []).append(d)
            push_of.setdefault(uid.hex(), (uid in play_seen, []))[1].append(p)
        for u in users:
            u["device_list"] = by_user.get(u["id"], [])
            if u["id"] in push_of:
                u["push"] = push_state(push_of[u["id"]][1], push_of[u["id"]][0])
            else:
                u["push"] = "token" if u["push"] else "off"
        bot_ids = set(part("bot_ids", lambda: [uid for (uid,) in db.execute("SELECT id FROM account WHERE bot = 1")]
                           if one("SELECT count(*) FROM pragma_table_info('account') WHERE name = 'bot'") else [], []))
        # Stale (is_stale): its latest activity of the devices' last seen and added, the backup and the storage
        # written. An account without devices is left out: nothing of it could sign in, nor be seen.
        stored = dict(part("storage_at", lambda: db.execute("SELECT user_id, updated_at FROM account_storage").fetchall()
                           if has_table(db, "account_storage") else [], []))
        for u in users:
            times = [t for d in u["device_list"] for t in (d.get("last_seen"), d.get("created"))]
            times += [u.get("last_seen"), u.get("backup_at"), stored.get(bytes.fromhex(u["id"]))]
            active = max((t for t in times if t), default=None)
            u["stale"] = bool(u["device_list"]) and not not_a_person(u, bot_ids, bots) and is_stale(u["created"], active, now)
        bot_filter = ("WHERE NOT EXISTS (SELECT 1 FROM account WHERE id = r.reported_id AND bot = 1)"
                      if one("SELECT count(*) FROM pragma_table_info('account') WHERE name = 'bot'") else "")
        reports = part("reports", lambda: [
            {"id": a.hex()[:16] + b.hex()[:16], "reporter": a.hex(), "reported": b.hex(), "reported_name": text(bn),
             "reason": REASONS.get(reason, str(reason)), "at": at}
            for a, b, bn, reason, at in (db.execute(REPORTS.format(bot_filter=bot_filter), (LIMIT,)) if has_table(db, "support_report") else [])
        ], [])
        out = {
            "users": users,
            "reports": reports,
            "open_report_counts": part("open_report_counts", lambda: dict(db.execute(
                "SELECT kind, sum(count) FROM diag WHERE done=0 GROUP BY kind"))
                if has_table(db, "diag") else {}),
            "diagnostics_open": part("diagnostics_open", lambda: one("SELECT count(*) FROM diag WHERE done=0") if has_table(db, "diag") else 0),
            "diagnostic_days": part("diagnostic_days", lambda: [{"day": day, "kind": kind, "count": count}
                for day, kind, count in db.execute("SELECT hour / 24, substr(metric, 13), sum(value) FROM stat"
                    " WHERE metric GLOB 'diagnostics:*' AND key = '' GROUP BY 1, 2 ORDER BY 1, 2")], []),
            "diagnostics": part("diagnostics", lambda: diagnostics(db) if has_table(db, "diag") else [], []),
            "daily_problem_installs": part("daily_problem_installs", lambda: daily_problem_installs(db, now)),
            "problem_installs": part("problem_installs", lambda: problem_installs(db, now)),
            # Crash-free installs (estimated) per range: installs with a crash against the phones seen.
            "current_build_installs": part("current_build_installs", lambda: current_build_installs(db, now)),
            "crash_free": part("crash_free", lambda: crash_free(db, now)),
            # Support chat: unread user messages at the end of each of the last 14 UTC days (today: now), oldest
            # first; and each thread's last line, by the install id's hex (lower case, as the hub's thread list has it).
            "support_unread_days": part("support_unread_days", lambda: [one(
                "SELECT count(*) FROM support WHERE from_team = 0 AND created_at < ? AND (done_at IS NULL OR done_at >= ?)",
                end, end) for end in (min(now, midnight - (i - 1) * DAY_MS) for i in range(13, -1, -1))]
                if has_table(db, "support") else [], []),
            # Problems open at each point: user messages not yet handled, causes with a crash or error group not done (from
            # their first report; a done one counted until its last, the hub keeps no time of the tick), "expected"
            # ones left out. "hours": at the end of each of the last 24 (the current one: now), "days": at the end of
            # each of the last 365 UTC days (today: now). Reports are added by the page (their ticks live there).
            "problems_open": part("problems_open", lambda: open_problems(db, now)),
            # The operator's checks that are problems now (ops_problems): failed, stale or missing, red in Problems.
            "ops_problems": part("ops_problems", lambda: ops_problems(
                db, now, [n["id"] for n in envs.members(name)] or None, envs.backups(name)), []),
            # Sign-ups per UTC day since the first account, bots left out (every device one of bot_apps, as the
            # hub's db::is_bot_app), [[day, n], ...]: Sign-ups' bars and total.
            "week": part("week", lambda: week_series(db, hour, has_app, bots)),
            "signup_days": part("signup_days", lambda: [list(r) for r in db.execute(
                f"SELECT created_at / ?, count(*) FROM account u WHERE NOT ({bot_user(bots)}) GROUP BY 1 ORDER BY 1", (DAY_MS,))], []),
            # Messages users wrote to the team per UTC day, the last 365 (today last): Feedback's bars and total.
            "support_days": part("support_days", lambda: [one(
                "SELECT count(*) FROM support WHERE from_team = 0 AND created_at >= ? AND created_at < ?",
                (midnight - i * DAY_MS), (midnight - (i - 1) * DAY_MS)) for i in range(364, -1, -1)]
                if has_table(db, "support") else None),
            # Messages users wrote to the team per hour, the last 24 (the current one last): the Feedback card's bars.
            "support_hours": part("support_hours", lambda: [one(
                "SELECT count(*) FROM support WHERE from_team = 0 AND created_at >= ? AND created_at < ?",
                h * 3600000, (h + 1) * 3600000) for h in range(now // 3600000 - 23, now // 3600000 + 1)]
                if has_table(db, "support") else None),
            "support_last": part("support_last", lambda: {h: {"text": text(t)[:160], "team": bool(team)}
                for h, t, team, _ in db.execute(
                    "SELECT lower(hex(install)), text, from_team, max(id) FROM support GROUP BY install LIMIT ?", (LIMIT,))}
                if has_table(db, "support") else {}, {}),
            "tables": part("tables", lambda: tables(db), []),
            # The bots' old book, only where they still keep it: run by the mesh (service_health) they write none, and its
            # figures stand still.
            **(lambda sh: {"services": None if sh else part("services", lambda: services(name, now)),
                           "service_health": sh})(part("service_health", lambda: service_health(
                db, now, [n["id"] for n in envs.members(name)]))),
            "total": part("total", lambda: one("SELECT count(*) FROM account")),
            "secured": part("secured", lambda: one("SELECT count(*) FROM account_backup")),
            "devices": part("devices", lambda: one("SELECT count(*) FROM account_device")),
            "messages": part("messages", lambda: one("SELECT count(*) FROM message")),
            # Stored reserved names: nobody may claim them (the name rules, kind contains/word/allow, apart).
            "reserved": part("reserved", lambda: one("SELECT count(*) FROM name_reserved" + (
                " WHERE kind = 'exact'" if db.execute("SELECT count(*) FROM pragma_table_info('name_reserved')"
                                                      " WHERE name = 'kind'").fetchone()[0] else ""))),
            # Statistics without anyone's friends: with Signal's protocol the hub keeps no chats or groups at all.
            "attestation": part("attestation", lambda: attestation(db, now)),
            "push_share": part("push_share", lambda: push_share(users, bot_ids, bots, now)),
            "stale": {"count": sum(1 for u in users if u.get("stale")), "weeks": STALE_AGE_MS // (7 * DAY_MS)},
            "node_24h": part("node_24h", lambda: node_24h(db, now // 3_600_000), {}),
            "node_ranges": part("node_ranges", lambda: node_ranges(db, now // 3_600_000, now), {}),
            "answer_ranges": part("answer_ranges", lambda: answer_ranges(db, now // 3_600_000), {}),
            "ping_series": part("ping_series", lambda: ping_series(db, now // 3_600_000), {}),
            "vault": part("vault", lambda: vault_summary(db, name, now, doors)),
            "active_users": part("active_users", lambda: one(
                "SELECT count(DISTINCT user_id) FROM account_device WHERE last_seen_at > ?", week_ago)),
            "active_today": part("active_today", lambda: one(
                "SELECT count(DISTINCT user_id) FROM account_device WHERE last_seen_at > ?", now - DAY_MS)),
            # Users seen since UTC midnight (the admin page keeps its highest value per day).
            "active_day": part("active_day", lambda: one(
                "SELECT count(DISTINCT user_id) FROM account_device WHERE last_seen_at >= ?", midnight)),
            # Users seen in the last 30 days (DAU/MAU with active_day), and retention D1/D7/D30.
            "active_month": part("active_month", lambda: one(
                "SELECT count(DISTINCT user_id) FROM account_device WHERE last_seen_at > ?", now - 30 * DAY_MS)),
            "retention": part("retention", lambda: retention(db, now, bots)),
            # Sign-ups per UTC day, the last 30 days, oldest first.
            "signups": part("signups", lambda: [one(
                "SELECT count(*) FROM account WHERE created_at >= ? AND created_at < ?",
                midnight - i * DAY_MS, midnight - (i - 1) * DAY_MS) for i in range(29, -1, -1)]),
            # Sign-ups per hour, the last 24 (the current hour last), for the overview's chart.
            # Sign-ups per minute, the last 60 (the running one last): the page's 1H.
            "signup_minutes": part("signup_minutes", lambda: (lambda counts: [counts.get(m, 0) for m in range(now // 60000 - 59, now // 60000 + 1)])(
                dict(db.execute("SELECT created_at / 60000, count(*) FROM account WHERE created_at >= ? GROUP BY 1",
                                ((now // 60000 - 59) * 60000,)).fetchall()))),
            "signups_hours": part("signups_hours", lambda: [one(
                "SELECT count(*) FROM account WHERE created_at >= ? AND created_at < ?",
                h * 3600000, (h + 1) * 3600000) for h in range(now // 3600000 - 23, now // 3600000 + 1)]),
            # Per sign-up UTC day, the last 14 (today last): [accounts made that day, those of them with a backup now].
            "secured_days": part("secured_days", lambda: [list(db.execute(
                "SELECT count(*), count(b.user_id) FROM account u LEFT JOIN account_backup b ON b.user_id = u.id"
                " WHERE u.created_at >= ? AND u.created_at < ?", (midnight - i * DAY_MS, midnight - (i - 1) * DAY_MS)).fetchone())
                for i in range(13, -1, -1)] if has_table(db, "account_backup") else None),
            # Accounts attested now (spec 4.2, measured only), and per sign-up day as secured_days; None before the table.
            "attested": part("attested", lambda: one("SELECT count(*) FROM account_attestation WHERE state = 'attested'")
                if has_table(db, "account_attestation") else None),
            "attested_days": part("attested_days", lambda: attested_days(db, midnight)),
            # Groups on the hub now.
            "groups": part("groups", lambda: one("SELECT count(*) FROM grp") if has_table(db, "grp") else None),
            # The hub's event counts (no identifiers): per kind, the last 24 hours, the last 14 UTC days
            # and today; None on a hub without the table.
            "events": part("events", lambda: events(db, now, fast) if has_table(db, "stat_minute") else None),
            # Yos per minute, the last hour, for the header's live strip (see live).
            "live": part("live", lambda: live(db, now) if has_table(db, "stat_minute") else None),
            # Devices in push pacing now: more envelopes waiting than the hub's YO_PUSH_BACKLOG (default 50), a count only.
            "push_backlog_devices": part("push_backlog_devices", lambda: one(
                "SELECT count(*) FROM (SELECT 1 FROM message GROUP BY device_id HAVING count(*) > ?)", push_backlog(name))),
            "oldest_waiting": part("oldest_waiting", lambda: one("SELECT min(received_at) FROM message")),
            "blobs": part("blobs", lambda: db.execute(
                "SELECT count(*), coalesce(sum(size), 0) FROM message_blob").fetchone() if has_table(db, "message_blob") else None),
            "deliveries": part("deliveries", lambda: deliveries(db, hour)),
            # Acks per delivery-time band, 24 hours and 7 days, and the waiting envelopes by age (counts only).
            "ack_times": part("ack_times", lambda: ack_times(db, now)),
            "queue_ages": part("queue_ages", lambda: queue_ages(db, now)),
            "min_app": min_app(name),
            # Multi-device's 80 % gate (#4): devices seen in 30 days on a build with it, per platform.
            "multi_device": part("multi_device", lambda: multi_device(
                db, now, env_value(name, "YO_MULTI_DEVICE_APP")) if has_app else None),
            # OHTTP's share (#8): devices seen in 30 days that came inside OHTTP in that time, per platform.
            "ohttp": part("ohttp", lambda: ohttp_share(db, now) if has_app else None),
            # The new ways (#29): devices seen in 30 days whose version knows each, per platform.
            "new_ways": part("new_ways", lambda: new_ways(db, now) if has_app else None),
            "group_ways": part("group_ways", lambda: group_ways(db, now)),
            "bot_min": bot_min(name),
            "apps": part("apps", lambda: db.execute(
                "SELECT coalesce(app, 'unknown'), count(*) FROM account_device GROUP BY 1 ORDER BY 2 DESC").fetchall()
                if has_app else [], []),
            # The same for the devices seen since UTC midnight: the Versions row's day (see version_day).
            "apps_today": part("apps_today", lambda: db.execute(
                "SELECT coalesce(app, 'unknown'), count(*) FROM account_device WHERE last_seen_at >= ? GROUP BY 1 ORDER BY 2 DESC",
                (midnight,)).fetchall() if has_app else [], []),
            # The version each build named (Yo-App, spec 4.1; devices.version comes with a newer hub; build metadata
            # after '+' is the install source, stripped here so Play, F-Droid and GitHub builds share one release name).
            "app_versions": part("app_versions", lambda: {
                a: v.split("+", 1)[0] for a, v in db.execute(
                    "SELECT app, max(version) FROM account_device WHERE app IS NOT NULL AND version IS NOT NULL GROUP BY app")
                .fetchall() if v.split("+", 1)[0]}
                if has_app and one("SELECT count(*) FROM pragma_table_info('account_device') WHERE name = 'version'")
                else {}, {}),
            "size": part("size", lambda: db_size(path)),
        }
        # The hub's hourly levels as the page's histories (see levels); a hub without the table has none.
        out.update(part("levels", lambda: levels(db, now, out["messages"], out["blobs"]), {}))
        # Figures over every account, as numbers (the users themselves go to the detail database, write_detail).
        out["user_apps"] = user_apps(users)
        out["accounts_by_platform"] = {p: sum(1 for u in users if (u.get("app") or "").startswith(p + "/"))
                                       for p in DEVICE_PLATFORMS}
        out["share_series"] = {
            "secured": part("share_secured", lambda: share_series(users, now, lambda u: u.get("backup_at"))),
            "attested": part("share_attested", lambda: share_series(
                users, now, lambda u: u.get("attest_at") if u.get("attest") == "attested" else None))}
        by_id = {u["id"]: u for u in users}
        out["report_users"] = {r["reported"]: {k: by_id[r["reported"]].get(k) for k in ("name", "created", "last_seen", "devices")}
                               for r in reports if r["reported"] in by_id}
        if isinstance(out.get("services"), dict):
            out["services"]["names"] = {m["user"]: by_id[m["user"]]["name"] for m in out["services"].get("reminders") or []
                                        if m.get("user") in by_id}
        if stray and not fast:  # (the fast figures get it over the slow ones, collect)
            part("stray", lambda: apply_mesh_stray(out, stray, now, push_backlog(name)))
        out["counted"] = counted
        out["errors"] = errors
        if fast:
            out = {k: v for k, v in out.items() if k in FAST_KEYS}
        return out
    finally:
        db.close()



# Update checks belong to this root collector, never the HTTP process. Only OUT is written.
def update_path(key, default):
    return os.environ.get("ADMIN_UPDATES_" + key, default)


def update_command(key, default):
    result = subprocess.run(shlex.split(update_path(key, default)), capture_output=True,
                            text=True, timeout=120, env={**os.environ, "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"})
    return result.returncode, result.stdout + "\n" + result.stderr


def apt_counts(output):
    match = re.search(r"^\s*(\d+);(\d+)\s*$", output, re.M)
    if not match:
        raise ValueError("apt-check returned no package/security counts")
    return {"packages": int(match[1]), "security": int(match[2])}


def kernel_key(value):
    return tuple((1, int(x)) if x.isdigit() else (0, x) for x in re.split(r"(\d+)", value))


def unattended_result(output):
    lines = output.splitlines()
    events = [line for line in lines if re.search(
        r"Starting unattended upgrades|All upgrades installed|No packages found|ERROR|WARNING|error message|Packages that will be upgraded", line, re.I)]
    return "\n".join(events[-12:]) or "No run result in log tail"


def update_status(data, now):
    apt = data.get("apt", {})
    overdue = (apt.get("security", 0) > 0 and now - apt.get("security_since", now) > 2 * 86400)
    overdue |= bool(data.get("reboot") and now - data.get("reboot_since", now) > 7 * 86400)
    if overdue:
        return "bad"
    if data.get("errors") or apt.get("error") or data.get("release", {}).get("error") or not apt or data.get("reboot") or apt.get("packages", 0) or data.get("release", {}).get("available"):
        return "warn"
    return "ok"


COMMANDS_EVERY = 900


def updates(previous=None, now=None):
    now = time.time() if now is None else now
    previous = previous or {}
    data = {"at": now, "errors": []}

    def attempt(name, fn):
        try:
            return fn()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            data["errors"].append(name + ": " + str(exc))
            return None

    def read_path(key, default):
        with open(update_path(key, default)) as f:
            return f.read()

    apt = dict(previous.get("apt", {}))
    if now - apt.get("checked", 0) >= 900:
        try:
            rc, output = update_command("APT_COMMAND", "/usr/lib/update-notifier/apt-check")
            if rc:
                raise ValueError(output.strip() or "apt-check failed")
            counts = apt_counts(output)
            counts["security_since"] = apt.get("security_since", now) if apt.get("security", 0) else now
            apt = {**counts, "checked": now}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            apt.update(checked=now, error=str(exc))
    data["apt"] = apt
    marker = update_path("REBOOT_FILE", "/var/run/reboot-required")
    try:
        stat = os.stat(marker)
        data.update(reboot=True, reboot_since=stat.st_mtime)
    except FileNotFoundError:
        data["reboot"] = False
    except OSError as exc:
        data["errors"].append(str(exc))
    pkgs = update_path("REBOOT_PACKAGES", "/var/run/reboot-required.pkgs")
    data["reboot_packages"] = attempt("reboot packages", lambda: read_path("REBOOT_PACKAGES", pkgs).split()) if data.get("reboot") else []
    # The commands (uname, systemctl) every COMMANDS_EVERY only: the collector runs every minute on every node.
    ran = now - previous.get("commands_at", 0) < COMMANDS_EVERY and "running_kernel" in previous
    if ran:
        data["commands_at"] = previous["commands_at"]
        for key in ("running_kernel", "last_upgrade_trigger", "next_reboot"):
            data[key] = previous.get(key)
    else:
        data["commands_at"] = now
        data["running_kernel"] = attempt("running kernel", lambda: update_command("UNAME_COMMAND", "/usr/bin/uname -r")[1].strip())
    kernels = glob.glob(update_path("KERNEL_GLOB", "/boot/vmlinuz-*"))
    data["installed_kernel"] = max((os.path.basename(p).removeprefix("vmlinuz-") for p in kernels), key=kernel_key, default=None)
    if not kernels:
        data["errors"].append("No installed kernel found")
    def log_tail():
        with open(update_path("UNATTENDED_LOG", "/var/log/unattended-upgrades/unattended-upgrades.log"), "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 32768))
            return unattended_result(f.read().decode(errors="replace"))
    data["unattended"] = attempt("unattended log", log_tail)
    def timer(key, default):
        rc, output = update_command(key, default)
        if rc:
            raise ValueError(output.strip())
        return output.strip()
    if not ran:
        data["last_upgrade_trigger"] = attempt("upgrade timer", lambda: timer("UPGRADE_TIMER_COMMAND", "/usr/bin/systemctl show apt-daily-upgrade.timer --property=LastTriggerUSec --value"))
        data["next_reboot"] = attempt("reboot timer", lambda: timer("REBOOT_TIMER_COMMAND", f"/usr/bin/systemctl show {shlex.quote(envs.setting('reboot_timer'))} --property=NextElapseUSecRealtime --value")) if envs.setting("reboot_timer") else None
    os_release = attempt("OS release", lambda: read_path("OS_RELEASE", "/etc/os-release")) or ""
    fields = dict(re.findall(r'^([A-Z_]+)=(.*)$', os_release, re.M))
    data["current_release"] = fields.get("PRETTY_NAME", "Unknown").strip('"')
    release = dict(previous.get("release", {}))
    if now - release.get("checked", 0) >= 86400:
        release = {"checked": now}
        try:
            config = read_path("RELEASE_CONFIG", "/etc/update-manager/release-upgrades")
            if not re.search(r"^\s*Prompt\s*=\s*lts\s*$", config, re.M):
                raise ValueError("Release check requires Prompt=lts")
            # Ubuntu's own daily check leaves its answer here (empty: no new release); the collector has no network.
            output = read_path("RELEASE_CACHE", "/var/lib/ubuntu-release-upgrader/release-upgrade-available")
            found = re.search(r"New release ['\"]([^'\"]+)", output)
            if found:
                release["available"] = found[1]
            release["result"] = output.strip() or "No new release found"

        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            release["error"] = str(exc)
    data["release"] = release
    data["status"] = update_status(data, now)
    return data


# ---- App versions: current is the highest build that at least two users report, per platform -------------------
# Every TestFlight and Play build is its UTC minute "yyyymmddHHMM"; anything else (xtool's "1") is a dev build. A
# build only one user has is "fresh": everyone on the previous build stays "current". Once a second user has it, it
# becomes the baseline and older builds are "update". If no build has two users, the highest build is the baseline
# (single-user builds are then simply current). The team's own users count like any other. Each platform is judged
# on its own builds. No network.
# The watches (the hub takes `watchos/…` and `wearos/…`, each with its own min_build) are judged so too, but only once
# their platform has a release (a store build that named its version): until then a watch build has no state, so
# never "update".
STORE_BUILD = re.compile(r"\d{12}")
# A person's device platforms, in the page's order: its label and the store its release builds come from.
DEVICE_PLATFORMS = {"ios": ("iOS", "TestFlight"), "android": ("Android", "Play"),
                    "watchos": ("Apple Watch", "TestFlight"), "wearos": ("Wear OS", "Play")}
BUILD = {p: STORE_BUILD for p in DEVICE_PLATFORMS}
RELEASED_ONLY = {"watchos", "wearos"}


def classify(app, newest=None, bot_min=None, bots=None) -> dict:
    """One reported app ("platform/build"): its platform word, state ("fresh", "current", "update" or None:
    unknown) and the details for the tooltip. newest: the baseline, the highest iOS build two users report; a build
    above it is "fresh" (only one user so far). bots: the environments' bot apps {platform: label}; bot_min: the
    deployed bot build ("platform/build"), which that bot's builds are judged by."""
    platform, _, b = (app or "").partition("/")
    if not platform or not b:
        return {"label": "unknown", "state": None, "title": app or "no app reported"}
    bots = bots or {}
    if bot_min and platform == bot_min.partition("/")[0]:
        top = bot_min.split("/")[-1]
        state = "current" if b >= top else "update"
        return {"label": "Bot", "state": state, "title": f"{bots.get(platform, platform)} build {b}; newest {top}"}
    if platform not in BUILD:
        name = bots.get(platform, platform)
        return {"label": name, "state": None, "title": f"{name} build {b}"}
    name, store = DEVICE_PLATFORMS[platform]
    if not BUILD[platform].fullmatch(b):
        return {"label": name, "state": None, "title": f"{name} dev build {b}" + (" (dev/push.sh)" if platform == "ios" else "")}
    state = None if not newest else "fresh" if b > newest else "current" if b == newest else "update"
    note = "; fresh: only 1 user so far" if state == "fresh" else f"; current {newest}" if newest and newest != b else ""
    if not newest and platform in RELEASED_ONLY:
        note = f"; no {name} release yet"
    return {"label": name, "state": state, "title": f"{store} build {b}" + note}


def app_versions(out) -> dict:
    """Each release build's version ("ios/202611241344": "1.0.0-RC36"): the environments' release_names, then what
    the devices named."""
    found = {}
    for e in envs.all():
        found.update(e.get("release_names") or {})
    for name in envs.names():
        found.update((out.get(name) or {}).get("app_versions") or {})
    return found


def app_builds(out) -> dict:
    """Every reported app of every environment ("ios/202611191257") with its label, state and details."""
    seen, users_of = set(), {}
    for name in envs.names():
        h = out.get(name) or {}
        seen.update(a for a, _ in h.get("apps") or [])
        # Each build's users: the list where this round has it, else the counts kept with the environment.
        counts = user_apps(h["users"]) if h.get("users") is not None else h.get("user_apps") or {}
        for a, n in counts.items():
            seen.add(a)
            p, _, b = (a or "").partition("/")
            # The baseline: store builds, of the platforms the environment counts (baseline; default all: a
            # dev environment may count only the platforms whose store builds point at it).
            if p in BUILD and BUILD[p].fullmatch(b) and p in (envs.get(name).get("baseline") or BUILD):
                users_of.setdefault(p, {})[b] = users_of.get(p, {}).get(b, 0) + n
    seen = {a for a in seen if a and a != "unknown"}
    # A watch platform is judged once it has a release: a store build of it that named its version.
    released = {a.partition("/")[0] for a in app_versions(out) if BUILD.get(a.partition("/")[0], STORE_BUILD).fullmatch(a.partition("/")[2])}
    newest = {}
    for p, builds in users_of.items():
        if p in RELEASED_ONLY and p not in released:
            continue
        two = [b for b, n in builds.items() if n >= 2]
        newest[p] = max(two or builds)
    bot = next((out[n].get("bot_min") for n in envs.names() if isinstance(out.get(n), dict) and out[n].get("bot_min")), None)
    bots = {k: v for e in envs.all() for k, v in (e.get("bot_apps") or {}).items()}
    builds = {a: classify(a, newest.get(a.partition("/")[0]), bot, bots) for a in seen}
    versions = app_versions(out)
    # An older build of the baseline's version (a store's second upload of the same release, or F-Droid's own build
    # of it) is that release too: current, nothing to update to.
    for a, x in builds.items():
        p, _, b = a.partition("/")
        top = newest.get(p)
        if x["state"] == "update" and top and versions.get(a) and versions.get(a) == versions.get(f"{p}/{top}"):
            builds[a] = {**x, "state": "current", "title": f"{x['title'].split('; current ')[0]}; same version as {top}"}
    for a, version in versions.items():
        if a in builds:
            builds[a] = {**builds[a], "version": version, "title": f"{version} · {builds[a]['title']}"}
    return builds


def below_min(app, minimum) -> bool:
    """A build below the hub's YO_MIN_APP ("ios/…,android/…", per platform): refused by the hub (as its request.rs:
    any numeric build, a dev build's "1" too), it must update."""
    p, _, b = (app or "").partition("/")
    for m in (minimum or "").split(","):
        mp, _, mb = m.strip().partition("/")
        if mp and p == mp and b.isdigit() and mb.isdigit() and int(b) < int(mb):
            return True
    return False


def version_day(apps, builds, minimum, bots=()) -> dict:
    """Of the user devices seen today (bot apps left out): how many run the current build (a fresh one counts as
    current), have an update out, must update (below the hub's minimum) or are unknown (dev builds)."""
    out = {"current": 0, "update": 0, "must": 0, "unknown": 0}
    for app, n in apps or []:
        if (app or "").partition("/")[0] in bots:
            continue
        state = "must" if below_min(app, minimum) else (builds.get(app) or {}).get("state") or "unknown"
        state = "current" if state == "fresh" else state
        out[state if state in out else "unknown"] += n
    return out


def finish(out, collected=None):
    """What needs every environment: every build's state, and each collected one's versions of today."""
    out["app_builds"] = app_builds(out)
    out["app_versions"] = app_versions(out)
    for name in envs.names():
        if collected is not None and name not in collected:
            continue
        h = out.get(name)
        if isinstance(h, dict) and "apps_today" in h:
            h["versions_day"] = version_day(h["apps_today"], out["app_builds"], h.get("min_app"),
                                            envs.get(name).get("bot_apps") or {})
    return out


def snapshot_tag(snapshot):
    same = {k: v for k, v in snapshot.items() if k not in ("at", "tag")}
    if isinstance(same.get("updates"), dict):
        same["updates"] = {k: v for k, v in same["updates"].items() if k != "at"}
    return hashlib.sha256(json.dumps(same, separators=(",", ":"), sort_keys=True).encode()).hexdigest()[:32]


# --- Computed once for the mesh: the slow figures ----------------------------------------------------------------
# Every node's page shows the same figures, and a small node has no core to spare: the slow ones (all but FAST_KEYS)
# are computed by one node (the page that writes the mesh's rows, rows.writer) every SLOW_EVERY, and put into the
# mesh (`snapshot` rows, one per key, only those that changed, publish_slow); every other node takes them from its copy
# of the mesh and computes only the fast ones, each minute. Without them (a mesh of a release before, the writer away
# for SLOW_STALE) a node computes all itself, at most every SLOW_EVERY (its own copy beside users.json, slow-NAME.json),
# or at once when the page asks for figures after a change (its request) or for its users' table (want-detail-NAME).
SLOW_EVERY_MS = int(os.environ.get("ADMIN_SLOW_EVERY", "600")) * 1000
SLOW_STALE_MS = 3 * SLOW_EVERY_MS
DETAIL_EVERY_MS = 10 * 60_000
WANT_MS = 120_000


def run_dir() -> str:
    return DETAIL_DIR or os.path.dirname(os.path.abspath(OUT))


def mesh_db(path: str):
    """The environment's synced database (its app.db) read only, where it has the admin's rows; else None."""
    if not is_murmur(path) or not os.path.isfile(os.path.join(path, "app.db")):
        return None
    from urllib.parse import quote
    db = sqlite3.connect("file:" + quote(os.path.join(path, "app.db")) + "?mode=ro", uri=True, timeout=5)
    try:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ops_row'").fetchone():
            return db
    except sqlite3.Error:
        pass
    db.close()
    return None


def mesh_slow_at(db) -> int:
    """When the slow figures in the mesh were computed (0: none there)."""
    got = db.execute("SELECT body FROM ops_row WHERE kind = 'snapshot' AND key = 'meta'").fetchone()
    meta = rows.unpack(json.loads(got[0])) if got else None
    return int(meta.get("at") or 0) if isinstance(meta, dict) and isinstance(meta.get("refs"), dict) else 0


def mesh_slow(db) -> tuple[dict | None, int]:
    """The slow figures in the mesh and when they were computed; None unless all of them are there."""
    found = {key: json.loads(body) for key, body in db.execute("SELECT key, body FROM ops_row WHERE kind = 'snapshot'")}
    meta = rows.unpack(found.get("meta"))
    if not isinstance(meta, dict) or not isinstance(meta.get("refs"), dict):
        return None, 0
    try:
        return {key: rows.join(found, key, ref) for key, ref in meta["refs"].items()}, int(meta.get("at") or 0)
    except (KeyError, TypeError, ValueError, OSError):
        return None, 0


def am_writer(db, me: str | None, now: int) -> bool:
    if not me:
        return False
    beats = {key[:-len("/admin")]: at for key, at in db.execute(
        "SELECT key, at FROM ops_row WHERE kind = 'node' AND key LIKE '%/admin'")}
    return rows.writer(beats, me, now)


def publish_slow(name: str, db, slow: dict, now: int) -> None:
    """The slow figures into the mesh: each in pieces named by what they hold (rows.split), those not there yet, then
    the list that names them all with their time ("meta"), then the pieces of earlier ones out (rows.piece_changes). In
    several small writes, yet a reader finds the figures of before or these, whole: never a mix, also when a write in
    between fails."""
    there = dict(db.execute("SELECT key, at FROM ops_row WHERE kind = 'snapshot' AND key != 'meta'"))
    got = db.execute("SELECT body FROM ops_row WHERE kind = 'snapshot' AND key = 'meta'").fetchone()
    meta = rows.unpack(json.loads(got[0])) if got else None
    named = (meta.get("refs") if isinstance(meta, dict) else None) or {}
    refs, pieces = {}, []
    for key, value in slow.items():
        refs[key], of_it = rows.split("snapshot", key, value)
        pieces += of_it
    put, trim = rows.piece_changes("snapshot", pieces, there, {k for key, ref in named.items() for k in rows.piece_keys(key, ref)})
    rows.Hub(envs.get(name).get("admin_socket") or "").change(
        put=put + [{"kind": "snapshot", "key": "meta", "body": {"v": {"at": now, "refs": refs}}}], trim=trim)


def local_slow(name: str) -> tuple[dict | None, int]:
    try:
        with open(os.path.join(run_dir(), f"slow-{name}.json")) as f:
            kept = json.load(f)
        return kept["slow"], int(kept["at"])
    except (OSError, ValueError, KeyError, TypeError):
        return None, 0


def keep_slow(name: str, slow: dict, at: int) -> None:
    path = os.path.join(run_dir(), f"slow-{name}.json")
    with open(path + ".new", "w") as f:
        f.write(json.dumps({"at": at, "slow": slow}, separators=(",", ":")))  # (json.dump is Python's slow encoder)
    os.chmod(path + ".new", 0o640)
    os.replace(path + ".new", path)


def mtime_ms(path: str) -> int:
    try:
        return int(os.path.getmtime(path) * 1000)
    except OSError:
        return 0


def merge_events(slow: dict | None, fast: dict | None) -> dict | None:
    """The fast events (hours, minutes, today) over the slow ones; today's day and year too."""
    if not isinstance(fast, dict):
        return slow
    out = {k: dict(v) for k, v in (slow or {}).items() if isinstance(v, dict)}
    for kind, f in fast.items():
        e = out.setdefault(kind, {"days": [0] * 14, "total": 0, "year": [0] * 365})
        e.update(f)
        for key in ("days", "year"):
            if isinstance(e.get(key), list) and e[key]:
                e[key] = [*e[key][:-1], f.get("today", e[key][-1])]
    return out


def merge(slow: dict, fast: dict) -> dict:
    out = {**slow, **{k: v for k, v in fast.items() if k not in ("errors", "events")}}
    out["events"] = merge_events(slow.get("events"), fast.get("events"))
    out["errors"] = {**(slow.get("errors") or {}), **(fast.get("errors") or {})}
    return out


def collect_env(name: str, now: int) -> dict:
    """One environment's figures: the slow ones from the mesh (or computed here, see above) and the fast ones now."""
    env = envs.get(name)
    path = env["data"]
    request = os.environ.get("ADMIN_REQUEST_FILE", "/run/yo-admin-request/want")
    db = mesh_db(path)
    try:
        writer = am_writer(db, env.get("node"), now) if db else False
        alone = not db or not env.get("node")  # no mesh to share with (or no name in it): every SLOW_EVERY here
        own, own_at = local_slow(name)
        slow, at = own, own_at
        # The mesh's, where they are newer than this node's copy: read (and unpacked) once, then kept here.
        if db and mesh_slow_at(db) > own_at:
            shared, shared_at = mesh_slow(db)
            if shared is not None and shared_at > own_at:
                slow, at = shared, shared_at
                keep_slow(name, shared, shared_at)
        detail = os.path.join(run_dir(), f"detail-{name}.db")
        asked = mtime_ms(request) > own_at and now - mtime_ms(request) < WANT_MS
        wants_detail = now - mtime_ms(os.path.join(os.path.dirname(request), "want-detail-" + name)) < WANT_MS \
            and now - mtime_ms(detail) >= DETAIL_EVERY_MS
        due = slow is None or now - at >= (SLOW_EVERY_MS if writer or alone else SLOW_STALE_MS)
        # A hub's single database (not an Oy node's: the tests and the demo): all of it every time, as before.
        if is_murmur(path) and not (due or asked or wants_detail):
            return merge(slow, hub(name, path, fast=True))
        h = hub(name, path)
        try:
            write_detail(name, h)
        except (sqlite3.Error, OSError) as e:
            h.setdefault("errors", {})["detail"] = str(e)[:200]
        h = slim(h)
        # The events whole (their days, year and totals; the minute's overlay them, merge_events).
        slow = {k: v for k, v in h.items() if k not in FAST_KEYS or k == "events"}
        keep_slow(name, slow, now)
        if writer:
            try:
                publish_slow(name, db, slow, now)
            except (rows.Unavailable, OSError, ValueError) as e:
                h.setdefault("errors", {})["mesh"] = f"slow figures not into the mesh: {e}"[:200]
        return h
    finally:
        if db:
            db.close()


def collect(update_checks):
    try:
        with open(OUT) as f:
            previous = json.load(f)
        previous = previous if isinstance(previous, dict) else {}
    except (OSError, ValueError):
        previous = {}
    out = {"at": int(time.time() * 1000), "updates": update_checks(previous.get("updates", {}))}
    request = os.environ.get("ADMIN_REQUEST_FILE", "/run/yo-admin-request/want")

    def wanted(name):
        """The default environment always; another while the page shows it (its want-NAME marker, 2 minutes)."""
        if name == envs.default():
            return True
        try:
            return time.time() - os.path.getmtime(os.path.join(os.path.dirname(request), "want-" + name)) <= 120
        except OSError:
            return False
    # When each environment was last collected (the page asks for a fresh one when it switches to it).
    out["collected"] = {}
    collected = []
    for name in envs.names():
        if not wanted(name):
            out[name] = previous.get(name, {})
            out["collected"][name] = (previous.get("collected") or {}).get(name, 0)
            continue
        collected.append(name)
        out["collected"][name] = out["at"]
        try:
            out[name] = collect_env(name, out["at"])
            stray = mesh_stray(name, out["at"]) if is_murmur(envs.get(name)["data"]) else None
            if stray:
                apply_mesh_stray(out[name], stray, out["at"], push_backlog(name))
        except (sqlite3.Error, OSError, KeyError, TypeError, ValueError) as e:
            out[name] = {"error": str(e)}
        try:
            sync_levels(name, out["at"])
        except (sqlite3.Error, OSError, ValueError) as e:
            print(f"levels: {name}: {e}", file=sys.stderr, flush=True)
    finish(out, collected)
    out["tag"] = snapshot_tag(out)
    tmp = OUT + ".new"
    with open(tmp, "w") as f:
        f.write(json.dumps(out, separators=(",", ":")))
    os.chmod(tmp, 0o640)  # names of users: the admin page's group only
    os.replace(tmp, OUT)
    return out


# A node whose page nobody looks at, and that does not write the mesh's figures, collects every IDLE_EVERY only: a page
# that comes (admin.py looked_at) has it collect at once. (The writer's each minute: the incidents are found with them.)
IDLE_EVERY_MS = 5 * 60_000


def idle(now: int) -> bool:
    here = os.path.dirname(os.environ.get("ADMIN_REQUEST_FILE", "/run/yo-admin-request/want"))
    made = mtime_ms(OUT)
    if not 0 <= now - made < IDLE_EVERY_MS - 10_000 or now - mtime_ms(os.path.join(here, "viewed")) < WANT_MS:
        return False
    if any(mtime_ms(os.path.join(here, f)) > made for f in ("want", "came")):
        return False
    for env in envs.all():
        db = mesh_db(env["data"])
        if db is None:
            return False
        try:
            if am_writer(db, env.get("node"), now):
                return False
        finally:
            db.close()
    return True


def main():
    if idle(int(time.time() * 1000)):
        return
    collect(updates)
    if PROFILE:
        for key, t in sorted(PROFILE.items(), key=lambda kv: -kv[1])[:25]:
            print(f"{t * 1000:8.1f} ms  {key}", file=sys.stderr)


if __name__ == "__main__":
    main()
