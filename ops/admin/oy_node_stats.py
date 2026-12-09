#!/usr/bin/env python3
"""An Oy node's own numbers for the admin page's Mesh card, on every node. Python's standard library only.
Unit: oy-node-stats.service (oy-deploy admin installs it on every node of the config).

Each minute, as the hub's user:
- its counts from its own local.db (read only), the last 24 hours per UTC hour: the round trips the apps report
  (rtt-<continent>-<bucket>, spec 4.1), requests served, server errors (5xx) and app error reports;
- its role, lag and when it last heard its leader (`oy status --json`), and its services' states (OY_NODE_UNITS:
  oy, and a learner's tunnel connector);
- its own health: the disk of its data and of / (a warning over 80 %), and its clock (a warning when not NTP-
  synchronized or more than 1 s off; timedatectl, or chronyc); a change of its warnings goes to its journal too;
- two probes: a request to the hub's public name through Cloudflare from here (OY_PROBE_URL, what a user near this
  node waits: Cloudflare hands it to a connector near its data centre; "warm" on a kept connection, "cold" with TCP
  and TLS; one request a minute, counted in "http" like any) and a TCP connect to each other member's mesh address
  (OY_NODE_PEERS; one round trip over the mesh's network: Murmur drops a connection without a TLS handshake silently).
It writes OUT_DIR/node.json (counts and milliseconds only, no account, address or device) and keeps the probes'
last 24 hours in STATE_DIRECTORY. With a socket from systemd (oy-node-stats.socket: this node's mesh address, port
8081, open to the admin's node only) it serves them read only: GET /node.json and /stray.json, and /live, the hub's
live stream (each Yo's kind and this node's name) from its live socket (OY_LIVE_SOCKET, the hub's YO_LIVE_SOCKET)
relayed as it comes. Each asks the read key as a bearer token (Authorization: Bearer KEY; the systemd credential
"stats-read", derived from the service seed by oy-deploy admin --stats-key): without the key here, every request is
refused. (The counts the admin adds up over the mesh are the hub's own: Oy writes them into the mesh's synced tables.)

  oy_node_stats.py OUT_DIR          until stopped
  oy_node_stats.py --once OUT_DIR   one round, printed too, for a check by hand
"""

import hmac
import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit

OY = os.environ.get("OY_BIN", "/opt/yo/oy")
CONFIG = os.environ.get("OY_HUB_CONFIG", "/etc/oy/hub.toml")
DATA = os.environ.get("OY_DATA", "/var/lib/oy/murmur")
PROBE_URL = os.environ.get("OY_PROBE_URL", "")  # the service's public health URL (oy-deploy: [ingress] hostname); "" none
STATE = os.environ.get("STATE_DIRECTORY", ".")
LIVE_SOCKET = os.environ.get("OY_LIVE_SOCKET", "")  # the hub's live stream (its YO_LIVE_SOCKET); "" none
LIVE_IDLE = 40  # the hub's keep-alive comes every 15 s: a stream silent longer is gone
# oy-deploy's "out of rotation" (rotate NODE off, add --no-rotation): the node's tunnel connector is stopped on purpose.
ROTATION_OFF = os.environ.get("OY_ROTATION_OFF", "/etc/oy-deploy/rotation-off")
REGIONS = ("eu", "am", "as", "other")
RTT_KINDS = tuple(f"rtt-{r}-{b}" for r in REGIONS for b in range(5))
COUNT_KINDS = ("http", "http-4xx", "http-5xx", "error", "yo-in", "yo-out", "media-in") + RTT_KINDS
HOURS = 24
STEP = 10  # minutes per probe slot
SLOTS = 24 * 60 // STEP
_body = b"{}"
_stray_body = b"{}"
_body_lock = threading.Lock()
_keys: list[bytes] = []  # the read keys (read_keys, at the start); none: every request refused


def read_keys() -> list[bytes]:
    """The read keys (hex, from the service seed): the systemd credential "stats-read", the key in use, and during a
    change of the key "stats-read-next", the new one (oy-deploy's [admin] stats_key_before; empty otherwise);
    none without."""
    keys = []
    for name in ("stats-read", "stats-read-next"):
        try:
            with open(os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", ""), name), "rb") as f:
                keys += [line.strip() for line in f.read().splitlines() if line.strip()]
        except OSError:
            pass
    return keys


def admitted(header, keys: list[bytes]) -> bool:
    """`Authorization: Bearer KEY` with one of this node's read keys, each compared in constant time; never without
    a key."""
    scheme, _, token = (header or "").partition(" ")
    if scheme.lower() != "bearer":
        return False
    token = token.strip().encode()
    return any([hmac.compare_digest(token, key) for key in keys if key])


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP over a Unix socket: the hub's live socket."""

    def __init__(self, path, timeout=LIVE_IDLE):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


def live_source(path: str = ""):
    """The hub's live stream from its live socket (an HTTP response read line by line)."""
    path = path or LIVE_SOCKET
    if not path:
        raise OSError("no live socket")
    conn = UnixHTTPConnection(path)
    conn.request("GET", "/v1/admin/live", headers={"Accept": "text/event-stream"})
    response = conn.getresponse()
    if response.status != 200:
        conn.close()
        raise OSError(f"live socket: {response.status}")
    return response


def peers(text: str) -> dict:
    """OY_NODE_PEERS "hub-14=100.64.0.14:7400 hub-15=..." -> {"hub-14": ("100.64.0.14", 7400)}."""
    out = {}
    for item in text.split():
        name, _, addr = item.partition("=")
        host, _, port = addr.rpartition(":")
        if name and host and port.isdigit():
            out[name] = (host, int(port))
    return out


def counts(now_ms: int, data: str = DATA) -> dict:
    """{kind: [24 hourly counts, the running hour last]} from local.db's hourly `stat` (the hub flushes each minute)."""
    hour = now_ms // 3_600_000
    db = sqlite3.connect("file:" + quote(os.path.join(data, "local.db")) + "?mode=ro", uri=True, timeout=5)
    try:
        rows = db.execute(f"SELECT metric, hour, sum(value) FROM stat WHERE key = '' AND hour > ? AND metric IN"
                          f" ({','.join('?' * len(COUNT_KINDS))}) GROUP BY 1, 2", (hour - HOURS, *COUNT_KINDS)).fetchall()
    finally:
        db.close()
    out = {}
    for kind, h, n in rows:
        out.setdefault(kind, [0] * HOURS)[h - hour + HOURS - 1] = n
    return out


def status() -> dict:
    run = subprocess.run([OY, "status", "--json", "--config", CONFIG], capture_output=True, text=True, timeout=15)
    if run.returncode:
        raise OSError(run.stderr.strip()[:200] or f"oy status: exit {run.returncode}")
    s = json.loads(run.stdout)
    return {k: s.get(k) for k in ("id", "zone", "role", "lag", "leader_heard_ms", "serving", "verify_warnings", "verify")}


def holding(data: str = DATA) -> dict:
    """What this node holds of the mesh's data: its copies of the stray rows per table (each row lives on two nodes or
    more), its photos' bytes, and the size of its synced, stray and local databases (with their write-ahead logs):
    the admin's Mesh card, where data lives."""
    size = lambda name: sum(os.path.getsize(p) for p in (os.path.join(data, name), os.path.join(data, name + "-wal"))  # noqa: E731
                            if os.path.exists(p))
    out = {"synced_bytes": size("app.db"), "stray_bytes": size("stray.db"), "local_bytes": size("local.db"), "rows": {}}
    db = sqlite3.connect(f"file:{quote(os.path.join(data, 'stray.db'))}?mode=ro", uri=True, timeout=5)
    try:
        for table in ("message", "message_blob", "support_report", "blob_done"):
            try:
                out["rows"][table] = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            except sqlite3.Error:
                pass
        try:
            out["blob_bytes"] = db.execute("SELECT coalesce(sum(size), 0) FROM message_blob").fetchone()[0]
        except sqlite3.Error:
            pass
    finally:
        db.close()
    return out


_edge = {"conn": None}


def units(names: str) -> dict:
    """OY_NODE_UNITS "oy.service cloudflared-oy.service" -> {unit: {state, sub, since, restarts, result}} (systemctl show,
    no privileges needed): the admin's Status lists the mesh's services from these. The units after the first (the
    hub's) are its tunnel connector: stopped while the node is out of rotation (ROTATION_OFF) it is "off", not down."""
    out = {}
    for i, name in enumerate(names.split()):
        try:
            text = subprocess.run(["systemctl", "show", name, "--timestamp=unix", "-p",
                                   "ActiveState,SubState,ActiveEnterTimestamp,NRestarts,LoadState,Result"],
                                  capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError) as e:
            out[name] = {"state": None, "error": str(e)[:120]}
            continue
        d = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        since = d.get("ActiveEnterTimestamp", "")
        out[name] = {"state": d.get("ActiveState") if d.get("LoadState") != "not-found" else "not-found",
                     "sub": d.get("SubState"), "since": int(since[1:]) if since.startswith("@") else None,
                     "restarts": int(d["NRestarts"]) if d.get("NRestarts", "").isdigit() else None,
                     # why it is not running: "start-limit-hit" once the unit's start limit stopped a restart loop
                     "result": d.get("Result") or None}
        if i > 0 and out[name]["state"] != "active" and os.path.exists(ROTATION_OFF):
            out[name]["off"] = "off: not in rotation"
    return out


def probe_edge(url: str = PROBE_URL) -> dict:
    """The public name through Cloudflare from here, in ms: "warm" a request on the connection kept from the minute
    before (what an app with an open connection waits), "cold" one on a new connection (TCP, TLS and the request),
    made only when there is none (Cloudflare closed it): one request a minute, two after a reconnect. And the
    Cloudflare data centre that answered (cf-ray's suffix)."""
    u = urlsplit(url)
    out = {}
    for _ in range(3):  # (a kept connection found gone,) a new one, the warm request on it
        cold = _edge["conn"] is None
        conn = _edge["conn"]
        try:
            if cold:
                # The name looked up before the clock starts, IPv4 first (a host without a working IPv6 route would
                # otherwise wait out a timeout per address first; curl's happy eyeballs, in short).
                port = u.port or 443
                addrs = sorted(socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM), key=lambda a: a[0] != socket.AF_INET)
                conn = _edge["conn"] = http.client.HTTPSConnection(u.hostname, port, timeout=10)
                conn._create_connection = lambda _addr, timeout, source=None: socket.create_connection(addrs[0][4][:2], timeout, source)
            t = time.monotonic()
            conn.request("GET", u.path or "/", headers={"User-Agent": "oy-node-stats", "Cache-Control": "no-cache"})
            r = conn.getresponse()
            r.read()
            ms = round((time.monotonic() - t) * 1000, 1)
        except (OSError, http.client.HTTPException) as e:
            conn.close()
            _edge["conn"] = None
            if cold:
                return {**out, "error": str(e)[:120] or type(e).__name__}
            continue  # the kept connection was gone: once more on a new one
        if r.status != 200 or r.getheader("connection", "").lower() == "close":
            conn.close()
            _edge["conn"] = None
        if r.status != 200:
            return {**out, "error": f"HTTP {r.status}"}
        out["colo"] = (r.getheader("cf-ray") or "").rpartition("-")[2] or None
        out["cold" if cold else "warm"] = ms
        if not cold or _edge["conn"] is None:
            return out
    return out


def probe_tcp(host: str, port: int, tries: int = 3) -> float | None:
    """The fastest of a few TCP connects (one round trip each) in ms, None when none got through."""
    best = None
    for _ in range(tries):
        t = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=3):
                ms = (time.monotonic() - t) * 1000
            best = ms if best is None else min(best, ms)
        except OSError:
            pass
    return None if best is None else round(best, 1)


DISK_WARN_PCT = 80
CLOCK_WARN_MS = 1000


def disk(paths=(DATA, "/")) -> list:
    """The filesystems of the hub's data and of /, once each: [{path, used_pct, free}] (df's use%: used over used and
    what an unprivileged writer may still use)."""
    out, seen = [], set()
    for path in paths:
        try:
            st, dev = os.statvfs(path), os.stat(path).st_dev
        except OSError as e:
            out.append({"path": path, "error": str(e)[:120]})
            continue
        if dev in seen:
            continue
        seen.add(dev)
        used, free = (st.f_blocks - st.f_bfree) * st.f_frsize, st.f_bavail * st.f_frsize
        out.append({"path": path, "used_pct": round(100 * used / (used + free), 1) if used + free else 0.0, "free": free})
    return out


def offset_ms(text: str) -> float | None:
    """`timedatectl timesync-status`'s "Offset: -1.234ms" ("+5min 3.1s": us, ms, s, min, h) in ms; None without one."""
    for line in text.splitlines():
        key, _, value = line.strip().partition(":")
        if key != "Offset":
            continue
        value = value.strip()
        sign, total = (-1 if value.startswith("-") else 1), 0.0
        for part in value.lstrip("+-").split():
            for unit, scale in (("us", 0.001), ("ms", 1.0), ("min", 60_000.0), ("s", 1000.0), ("h", 3_600_000.0)):
                if part.endswith(unit):
                    try:
                        total += float(part[:-len(unit)]) * scale
                    except ValueError:
                        return None
                    break
            else:
                return None
        return round(sign * total, 3)
    return None


def _run(args: list) -> str | None:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def clock() -> dict:
    """Whether the system clock is NTP-synchronized (timedatectl) and its offset from the NTP server in ms:
    systemd-timesyncd's last one (`timedatectl timesync-status`), else chrony's (`chronyc -c tracking`: system
    time, seconds). None where neither says."""
    sync = _run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    out = {"synced": {"yes": True, "no": False}.get((sync or "").strip()), "offset_ms": None, "source": None}
    text = _run(["timedatectl", "timesync-status"])
    if text is not None and offset_ms(text) is not None:
        out.update(offset_ms=offset_ms(text), source="timesyncd")
        return out
    text = _run(["chronyc", "-c", "tracking"])
    fields = (text or "").strip().split(",")
    try:
        out.update(offset_ms=round(float(fields[4]) * 1000, 3), source="chrony")
    except (IndexError, ValueError):
        pass
    return out


def warnings(d: list, c: dict) -> list:
    """What this node finds wrong with itself: a disk over 80 %, a clock not NTP-synchronized or more than 1 s off
    (Murmur's leases and the hub's checks of signed times need it; soak F-I lost Yos to a 5-minute skew)."""
    out = [f"disk {x['path']} {x['used_pct']:g} % full" for x in d if (x.get("used_pct") or 0) > DISK_WARN_PCT]
    if c.get("synced") is False:
        out.append("clock not NTP-synchronized")
    if c.get("offset_ms") is not None and abs(c["offset_ms"]) > CLOCK_WARN_MS:
        out.append(f"clock {c['offset_ms'] / 1000:+.1f} s off")
    return out


_warned = {"last": []}


_cpu = {"last": None}


def system() -> dict:
    """This server's CPU (busy share since the round before, load), memory, root disk and network (bytes per second
    since the round before, `lo` left out): the admin's header shows each node's."""
    import shutil
    out = {}
    try:
        f = [int(x) for x in open("/proc/stat").readline().split()[1:]]
        total, idle = sum(f[:8]), f[3] + f[4]
        rx = tx = 0
        for line in open("/proc/net/dev").read().splitlines()[2:]:
            name, data = line.split(":", 1)
            if name.strip() != "lo":
                v = data.split()
                rx, tx = rx + int(v[0]), tx + int(v[8])
        now = time.monotonic()
        last, _cpu["last"] = _cpu["last"], (total, idle, rx, tx, now)
        if last and total > last[0] and now > last[4]:
            out["cpu"] = round(100 * ((total - last[0]) - (idle - last[1])) / (total - last[0]), 1)
            out["rx_per_s"], out["tx_per_s"] = (rx - last[2]) / (now - last[4]), (tx - last[3]) / (now - last[4])
        out["load"] = [float(x) for x in open("/proc/loadavg").read().split()[:3]]
        out["cores"] = os.cpu_count()
        mem = {k: int(v.split()[0]) * 1024 for k, v in (line.split(":", 1) for line in open("/proc/meminfo"))}
        out["memory"] = {"total": mem["MemTotal"], "available": mem["MemAvailable"]}
        d = shutil.disk_usage("/")
        out["disk"] = {"total": d.total, "used": d.used}
    except (OSError, ValueError, KeyError) as e:
        out["error"] = str(e)[:120]
    return out


def health() -> dict:
    """{disk, clock, warnings}; a change of the warnings is logged too (the node's journal has it without the admin)."""
    d, c = disk(), clock()
    w = warnings(d, c)
    if w != _warned["last"]:
        print("oy-node-stats: " + ("; ".join(w) if w else "disk and clock ok again"), file=sys.stderr, flush=True)
        _warned["last"] = w
    return {"disk": d, "clock": c, "warnings": w}


# --- The mesh's stray rows (waiting envelopes, photos, reports), each counted once --------------------------------
# A stray row lives on two nodes or more (Murmur's parity): a sum of the nodes' rows counts each twice, one node's
# alone misses the others'. Each node counts the rows it wrote itself (`from_node`: the writer keeps a copy); a row
# whose writer has left the mesh is counted by the node it is for (an envelope's `to_node`, a photo's `hash_node`)
# while that one is a member; a row neither of whose nodes is a member any more ("orphan") goes out by a short hash of
# its id, and the admin counts it once. Reports are few: their rows go out as they are, the admin keeps each once.
# Counts, hashes and times only, besides the reports (which the admin page shows anyway).
# The two scans of stray.db (holding's row counts, stray's rows) go every SCAN_EVERY minutes, the rest each minute:
# on a node of one vCPU whose stray.db is larger than its page cache, a scan a minute costs more than the rest.
SCAN_EVERY = int(os.environ.get("OY_STATS_SCAN_EVERY", "10"))
_scans = {"minute": None, "holding": None}
QUEUE_BANDS = (3_600_000, 6 * 3_600_000, 24 * 3_600_000, 7 * 24 * 3_600_000)  # the hub's queue-age-* bands
STRAY_HOURS_KEPT = 30 * 24


def short(text) -> str:
    """A row's or device's id as 12 hex characters of its SHA-256: the same at every node, nothing to read back."""
    import hashlib
    return hashlib.sha256(str(text).encode()).hexdigest()[:12]


def band(age_ms: int) -> int:
    return next((i for i, edge in enumerate(QUEUE_BANDS) if age_ms < edge), len(QUEUE_BANDS))


def stray(now_ms: int, me: str, members: list, data: str = DATA) -> dict:
    """This node's share of the mesh's stray rows (see above)."""
    db = sqlite3.connect(f"file:{quote(os.path.join(data, 'stray.db'))}?mode=ro", uri=True, timeout=5)
    try:
        ms = json.dumps(sorted(set(members) | {me}))
        own = lambda second: (f"(from_node = :me OR (from_node NOT IN (SELECT value FROM json_each(:ms)) "  # noqa: E731
                              f"AND {second} = :me))")
        orphan = lambda second: (f"(from_node NOT IN (SELECT value FROM json_each(:ms)) AND "  # noqa: E731
                                 f"coalesce({second}, '') NOT IN (SELECT value FROM json_each(:ms)))")
        args = {"me": me, "ms": ms}
        ages, devices, n, oldest = [0] * (len(QUEUE_BANDS) + 1), {}, 0, None
        for device, received in db.execute(f"SELECT device, received_at FROM message WHERE {own('to_node')}", args):
            n += 1
            ages[band(now_ms - (received or now_ms))] += 1
            oldest = received if oldest is None or (received is not None and received < oldest) else oldest
            devices[short(device)] = devices.get(short(device), 0) + 1
        blobs = db.execute(f"SELECT count(*), coalesce(sum(size), 0) FROM message_blob WHERE {own('hash_node')}",
                           args).fetchone()
        return {
            "at_ms": now_ms, "id": me, "members": sorted(set(members) | {me}),
            "messages": {"n": n, "oldest": oldest, "ages": ages, "devices": devices},
            "blobs": {"n": blobs[0], "bytes": blobs[1]},
            "orphans": {
                "messages": [[short(i), short(d), r] for i, d, r in db.execute(
                    f"SELECT id, device, received_at FROM message WHERE {orphan('to_node')}", args)],
                "blobs": [[short(i), size] for i, size in db.execute(
                    f"SELECT id, size FROM message_blob WHERE {orphan('hash_node')}", args)]},
            "reports": [list(r) for r in db.execute(
                "SELECT id, reporter, reported_id, reason, created_at FROM support_report")],
        }
    finally:
        db.close()


class StrayHours:
    """This node's own rows at the end of each hour (the hour's latest round), STRAY_HOURS_KEPT hours, kept in
    STATE_DIRECTORY across restarts: the history the admin adds up. Its own [envelopes, photos, photo bytes, then
    the envelopes per QUEUE_BANDS], then the same of the orphans it holds (every holder counts them)."""

    def __init__(self, path: str):
        self.path = path
        try:
            with open(path) as f:
                self.hours = {int(k): v for k, v in json.load(f).items()}
        except (OSError, ValueError, AttributeError):
            self.hours = {}

    def add(self, hour: int, s: dict) -> dict:
        o = s["orphans"]
        ages = [0] * (len(QUEUE_BANDS) + 1)
        for _, _, received in o["messages"]:
            ages[band(s["at_ms"] - (received or s["at_ms"]))] += 1
        self.hours[hour] = [s["messages"]["n"], s["blobs"]["n"], s["blobs"]["bytes"], *s["messages"]["ages"],
                            len(o["messages"]), len(o["blobs"]), sum(size or 0 for _, size in o["blobs"]), *ages]
        self.hours = {h: v for h, v in self.hours.items() if h > hour - STRAY_HOURS_KEPT}
        try:
            tmp = self.path + ".new"
            with open(tmp, "w") as f:
                json.dump(self.hours, f, separators=(",", ":"))
            os.replace(tmp, self.path)
        except OSError:
            pass
        return {str(h): v for h, v in sorted(self.hours.items())}


class History:
    """The probes per minute for 24 hours: {minute: {"edge": ms|None, "cold": ms|None, "mesh": {peer: ms|None}}},
    kept in a small file so a restart does not empty the lines."""

    def __init__(self, path: str):
        self.path = path
        try:
            with open(path) as f:
                self.minutes = {int(k): v for k, v in json.load(f).items()}
        except (OSError, ValueError, AttributeError):
            self.minutes = {}

    def add(self, minute: int, sample: dict) -> None:
        self.minutes[minute] = sample
        for m in [m for m in self.minutes if m <= minute - SLOTS * STEP]:
            del self.minutes[m]
        try:
            tmp = self.path + ".new"
            with open(tmp, "w") as f:
                json.dump(self.minutes, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def slots(self, end_min: int) -> dict:
        """Ten-minute slots ending with end_min's, oldest first: per series [average ms or None, failed probes]."""
        start = end_min - end_min % STEP - (SLOTS - 1) * STEP
        names = sorted({p for s in self.minutes.values() for p in (s.get("mesh") or {})})
        series = {"edge": [], "cold": [], **{f"mesh:{p}": [] for p in names}}
        for i in range(SLOTS):
            samples = [self.minutes[m] for m in range(start + i * STEP, start + (i + 1) * STEP) if m in self.minutes]
            for key, out in series.items():
                values = [s.get(key) if not key.startswith("mesh:") else (s.get("mesh") or {}).get(key[5:], "absent")
                          for s in samples]
                values = [v for v in values if v != "absent"]
                ok = [v for v in values if v is not None]
                out.append([round(sum(ok) / len(ok), 1) if ok else None, len(values) - len(ok)])
        return {"step": STEP, "start_min": start, "edge": series["edge"], "cold": series["cold"],
                "mesh": {p: series[f"mesh:{p}"] for p in names}}


def write(out_dir: str, name: str, body: bytes) -> None:
    tmp = os.path.join(out_dir, name + ".new")
    with open(tmp, "wb") as f:
        f.write(body)
    os.chmod(tmp, 0o644)  # the admin page's user reads it
    os.replace(tmp, os.path.join(out_dir, name))


# --- Pending updates: how long each security update has waited here ----------------------------------------------
# unattended-upgrades installs security updates within a day or so, which is fine: the admin's Status turns yellow
# only for one pending 24 hours or more. Every UPDATES_EVERY seconds (in a thread of its own: about 80 MB and 2 s of
# CPU, as the hub's user, read only) `apt list --upgradable`; each pending security update's first sighting is kept in
# STATE_DIRECTORY/updates-seen.json (a name and a time each, gone once it is installed). Reported: the counts, the
# age of the oldest pending security update, and how long a reboot has been needed (/run/reboot-required's time).
UPDATES_EVERY = int(os.environ.get("OY_UPDATES_EVERY", "1800"))
APT_LIST = os.environ.get("OY_APT_LIST", "apt list --upgradable").split()
REBOOT_FILE = os.environ.get("OY_REBOOT_FILE", "/run/reboot-required")


def upgradable(text: str) -> dict:
    """{package: a security update?} from `apt list --upgradable` ("name/noble-updates,noble-security 1.2 amd64
    [upgradable from: 1.1]"; its other lines left out)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^([a-z0-9][a-z0-9+.:-]*)/(\S+)\s+\S+\s+\S+\s+\[upgradable", line)
        if m:
            out[m[1]] = any(o.endswith("-security") for o in m[2].split(","))
    return out


def first_seen(found: dict, seen: dict, now: float) -> dict:
    """The pending security updates' first sightings: those kept from before, a new one now, an installed one gone."""
    return {name: seen.get(name, now) for name, security in found.items() if security}


class Updates:
    def __init__(self, path: str):
        self.path, self.lock, self.running, self.checked = path, threading.Lock(), False, None
        self.packages, self.error = None, None
        try:
            with open(path) as f:
                self.seen = {k: float(v) for k, v in json.load(f).items()}
        except (OSError, ValueError, AttributeError):
            self.seen = {}

    def check(self, now: float) -> None:
        try:
            run = subprocess.run(APT_LIST, capture_output=True, text=True, timeout=300,
                                 env={**os.environ, "LC_ALL": "C"})
            if run.returncode:
                raise ValueError((run.stderr.strip().splitlines() or ["apt list failed"])[-1])
            found = upgradable(run.stdout)
            with self.lock:
                self.seen, self.packages, self.error = first_seen(found, self.seen, now), len(found), None
                seen = dict(self.seen)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(seen, f)
            os.replace(tmp, self.path)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            with self.lock:
                self.error = str(e)[:200]
        finally:
            with self.lock:
                self.running = False

    def report(self, now: float, background: bool = True) -> dict:
        """The counts and ages now; starts a check when one is due."""
        with self.lock:
            due = not self.running and (self.checked is None or now - self.checked >= UPDATES_EVERY)
            if due:
                self.running, self.checked = True, now
        if due:
            if background:
                threading.Thread(target=self.check, args=(now,), daemon=True).start()
            else:
                self.check(now)
        with self.lock:
            oldest = min(self.seen.values(), default=None)
            out = {"checked": None if self.checked is None else round(self.checked), "packages": self.packages, "security": len(self.seen),
                   "oldest_s": None if oldest is None else max(0, round(now - oldest))}
            if self.error:
                out["error"] = self.error
        try:
            out["reboot_s"] = max(0, round(now - os.stat(REBOOT_FILE).st_mtime))
        except FileNotFoundError:
            out["reboot_s"] = None
        except OSError as e:
            out["reboot_error"] = str(e)[:120]
        return out


_updates: dict = {"u": None}


def round_once(out_dir: str, history: History, members: dict, hours: "StrayHours | None" = None) -> dict:
    now = int(time.time() * 1000)
    minute = now // 60000
    out = {"at_ms": now, "hour": now // 3_600_000, "errors": {}}
    try:
        out.update(status())
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        out["errors"]["status"] = str(e)[:200]
    try:
        out["counts"] = counts(now)
    except sqlite3.Error as e:
        out["errors"]["counts"] = str(e)[:200]
    out["units"] = units(os.environ.get("OY_NODE_UNITS", ""))
    out["health"] = health()
    out["system"] = system()
    if _updates["u"] is None:
        _updates["u"] = Updates(os.path.join(STATE, "updates-seen.json"))
    out["updates"] = _updates["u"].report(now / 1000)
    scan = _scans["minute"] is None or minute - _scans["minute"] >= SCAN_EVERY or not out.get("id")
    if scan:
        _scans["minute"] = minute
        try:
            _scans["holding"] = holding()
        except (sqlite3.Error, OSError) as e:
            _scans["holding"] = None
            out["errors"]["holding"] = str(e)[:200]
    if _scans["holding"] is not None:
        out["holding"] = _scans["holding"]
    edge = probe_edge() if PROBE_URL else {"error": "no OY_PROBE_URL"}
    mesh = {name: probe_tcp(host, port) for name, (host, port) in members.items() if name != out.get("id")}
    history.add(minute, {"edge": edge.get("warm"), "cold": edge.get("cold"), "mesh": mesh})
    out["probe"] = {"url": PROBE_URL, "last": {**edge, "mesh": mesh}, **history.slots(minute)}
    body = json.dumps(out, separators=(",", ":")).encode()
    write(out_dir, "node.json", body)  # counts and milliseconds only
    stray_body = None
    if out.get("id") and scan:
        try:
            rows = stray(now, out["id"], list(members))
            if hours is not None:
                rows["hours"] = hours.add(now // 3_600_000, rows)
            stray_body = json.dumps(rows, separators=(",", ":")).encode()
            write(out_dir, "stray.json", stray_body)
        except (sqlite3.Error, OSError) as e:
            out["errors"]["stray"] = str(e)[:200]
    global _body, _stray_body
    with _body_lock:
        _body = body
        if stray_body is not None:
            _stray_body = stray_body
    return out


class Serve(BaseHTTPRequestHandler):
    """GET /node.json, /stray.json and /live, nothing else, each with the read key. The socket admits the admin's node
    only (systemd's IPAddressAllow)."""
    server_version = "oy-node-stats"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if not admitted(self.headers.get("Authorization"), _keys):
            self.send_error(401)
            return
        if self.path == "/live":
            self.live()
            return
        if self.path not in ("/node.json", "/stray.json"):
            self.send_error(404)
            return
        with _body_lock:
            body = _body if self.path == "/node.json" else _stray_body
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def live(self):
        """The hub's live stream, line by line as it comes, until either side goes (503 without the hub's socket)."""
        self.close_connection = True
        try:
            source = live_source()
        except OSError:
            self.send_error(503)
            return
        with source:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                for line in iter(source.readline, b""):
                    self.wfile.write(line)
                    self.wfile.flush()
            except OSError:  # the admin went, or the hub (restarted): the admin opens it again
                pass


def serve_systemd_socket() -> None:
    """Serve on the socket systemd passed (LISTEN_FDS), if any."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        return
    sock = socket.socket(fileno=3)
    server = ThreadingHTTPServer(sock.getsockname()[:2], Serve, bind_and_activate=False)
    server.socket.close()
    server.socket = sock
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()


def main(argv: list) -> int:
    loop = not (argv and argv[0] == "--once")
    args = argv if loop else argv[1:]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    out_dir = args[0]
    members = peers(os.environ.get("OY_NODE_PEERS", ""))
    history = History(os.path.join(STATE, "probes.json"))
    hours = StrayHours(os.path.join(STATE, "stray-hours.json"))
    if not loop:
        print(json.dumps(round_once(out_dir, history, members, hours), indent=1))
        return 0
    global _keys
    _keys = read_keys()
    if not _keys:
        print("oy-node-stats: no read key (credential stats-read): every request is refused", file=sys.stderr, flush=True)
    serve_systemd_socket()
    while True:
        started = time.time()
        try:
            round_once(out_dir, history, members, hours)
        except Exception as e:  # noqa: BLE001 -- one bad round must not end the service
            print(f"oy-node-stats: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        time.sleep(max(1.0, 60 - (time.time() - started) % 60))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
