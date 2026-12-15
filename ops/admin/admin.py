#!/usr/bin/env python3
"""Hub administration with Cloudflare Access verification, scrypt login and signed sessions.
Python standard library only. The environments it shows (Oy services, each with its hub, data and nodes) come from its
configuration (envs.py, ADMIN_CONFIG); the login, session key and Cloudflare Access from the settings read below.
"""

import base64
import gzip
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.request
import urllib.error
from collections import deque
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves this file's folder out
import envs  # noqa: E402
import incidents  # noqa: E402
import rows  # noqa: E402

LISTEN = (os.environ.get("ADMIN_LISTEN", "localhost"), int(os.environ.get("ADMIN_PORT", "8081")))
USER = os.environ["ADMIN_USER"]
PASSWORD_HASH = os.environ["ADMIN_PASSWORD_HASH"]
SESSION_KEY = bytes.fromhex(os.environ["ADMIN_SESSION_KEY"])
TEAM = os.environ["ACCESS_TEAM"]
AUD = os.environ["ACCESS_AUD"]
# Public origin used for POST origin checks.
ORIGIN = os.environ.get("ADMIN_ORIGIN", "https://localhost")
SESSION_SECONDS = 30 * 86400  # a month, renewed on every page load: the admin stays signed in while it is used
COOKIE = "__Host-yo_admin"


def hub_admin(hub: str) -> tuple[str, dict]:
    """An environment's hub: its /v1/admin/ base URL and what admits the admin there. Through the hub's admin socket
    (admin_socket: the hub's YO_ADMIN_SOCKET, issue #20) once the page may open it, needing nothing: the node is the
    admin. Until then (a hub not yet restarted with oy-deploy's drop-in) the hub's admin token, while it has one (its
    token_var in this process's environment)."""
    env = envs.get(hub)
    if not env:
        raise ValueError(f"no environment {hub!r}")
    base = env["hub_url"].rstrip("/") + "/v1/admin/"
    if reachable(env.get("admin_socket") or ""):
        return base, {}
    token = envs.token(hub)
    if not token:
        raise ValueError(f"neither the admin socket {env.get('admin_socket')!r} nor an admin token for {hub!r} "
                         f"(its token_var {env.get('token_var')!r}): the hub's next start with oy-deploy's drop-in "
                         "hands the socket to the page")
    return base, {"Yo-Admin-Token": token}


def reachable(path: str) -> bool:
    """The page may open this socket (the hub handed it to the page's group); a hub that did not yet: the token."""
    return bool(path) and os.path.exists(path) and os.access(path, os.R_OK | os.W_OK)


def hub_socket(base: str) -> str:
    """The admin socket of the environment whose hub is at `base` (its URL), when the page may open it; "" else."""
    base = base.rstrip("/")
    path = next((e.get("admin_socket") or "" for e in envs.all() if e["hub_url"].rstrip("/") == base), "")
    return path if reachable(path) else ""


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP over a Unix socket: a hub's admin socket."""

    def __init__(self, path, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.path)
        self.sock = sock


def b64u(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


# --- The mesh's rows (rows.py): what every node's page shows alike ---------------------------------------------------
# Each environment's hub keeps them in its synced database; this page reads them through the hub's admin socket and
# writes its heartbeat there each minute (`heartbeat_loop`). A hub of a release before (no such routes): this node's own
# files and the members' oy-node-stats over the network, as before.

def mesh_hub(name: str) -> rows.Hub:
    return rows.Hub((envs.get(name) or {}).get("admin_socket") or "")


_mesh_cache: dict = {}
_mesh_good: dict = {}  # each environment's rows as last read with success
_mesh_lock = threading.Lock()


def mesh_rows(name: str, kinds: tuple, ttl: float = 10.0):
    """The environment's rows of `kinds` ({"node", "now", "rows"}), at most `ttl` seconds old; None where its hub has
    none (a release before them). A read that fails (the hub restarting, busy): what it said last; before it said
    anything rows.Unavailable, so nobody takes "not read" for "nothing there" (nodes not reporting, no history)."""
    key = (name, kinds)
    with _mesh_lock:
        got = _mesh_cache.get(key)
        if got and time.monotonic() - got[0] < ttl:
            return got[1]
    try:
        value = mesh_hub(name).rows(kinds)
    except rows.Unsupported:
        value = None
    except (rows.Unavailable, OSError, ValueError):
        # The socket did not answer this once (the hub restarting): what it said last, not this node's own files.
        with _mesh_lock:
            value = _mesh_good.get(key)
        if value is None:
            raise
    with _mesh_lock:
        if len(_mesh_cache) > 64:
            _mesh_cache.clear()
        _mesh_cache[key] = (time.monotonic(), value)
        if value is not None:
            _mesh_good[key] = value
    return value


def mesh_forget(name: str) -> None:
    """The cached rows of an environment dropped (after this page wrote some)."""
    with _mesh_lock:
        for key in [k for k in _mesh_cache if k[0] == name]:
            del _mesh_cache[key]


def this_node(name: str) -> str | None:
    """This server's node in the environment: its configuration's `node`, else what its hub says."""
    env = envs.get(name) or {}
    if env.get("node"):
        return env["node"]
    try:
        got = mesh_rows(name, ("node",), 300)
    except (rows.Unavailable, OSError, ValueError):
        got = None
    if got:
        return got.get("node")
    return next((n.get("id") for n in env.get("nodes", []) if n.get("stats") == "local"), None)


def i_write(name: str) -> bool:
    """Whether this node's page writes the environment's own rows now (rows.writer); True without the mesh's rows
    (its own files, as before), not while they cannot be read."""
    try:
        got = mesh_rows(name, ("node",))
    except (rows.Unavailable, OSError, ValueError):
        return False
    if got is None:
        return True
    return rows.writer(rows.heartbeats(got["rows"]), got["node"], got["now"])


HEARTBEAT_EVERY = 60
NODE_ROWS_KEPT_MS = 7 * 86_400_000  # a node's rows not written for this long (it left the mesh) go


def heartbeat_once(name: str, now_ms: int) -> bool:
    """This page's heartbeat into the environment's rows; the writer also takes out the rows of nodes long gone."""
    hub = mesh_hub(name)
    try:
        got = hub.rows(("node",))
        me = got["node"]
        hub.change(put=[{"kind": "node", "key": f"{me}/admin", "body": {"v": {"at_ms": now_ms}}}])
        mesh_forget(name)
        if rows.writer({**rows.heartbeats(got["rows"]), me: now_ms}, me, now_ms):
            gone = {k.rpartition("/")[0] for _, k, at, _, _ in got["rows"] if now_ms - at > NODE_ROWS_KEPT_MS}
            gone -= {k.rpartition("/")[0] for _, k, at, _, _ in got["rows"] if now_ms - at <= NODE_ROWS_KEPT_MS}
            if gone:
                hub.change(trim=[{"kind": "node", "prefix": f"{n}/", "before": now_ms - NODE_ROWS_KEPT_MS} for n in sorted(gone)])
        return True
    except (rows.Unavailable, OSError, ValueError, KeyError):
        return False


def heartbeat_loop() -> None:
    while True:
        started = time.time()
        for name in envs.names():
            heartbeat_once(name, int(time.time() * 1000))
        # Files of before still here (the hub was of a release before, or did not answer at the start): again.
        if any(os.path.exists(f) for f in (incidents.state_path(), DONE_FILE, VERSIONS_FILE)):
            section("migrated files", migrate_files)
        time.sleep(max(5.0, HEARTBEAT_EVERY - (time.time() - started)))


# --- Cloudflare Access: the token Cloudflare puts on every request it lets through ---------------------------------

_keys: dict = {}
_keys_at = 0.0
_keys_lock = threading.Lock()
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")  # DigestInfo, RFC 8017 9.2


def access_keys(refresh: bool = False) -> dict:
    global _keys, _keys_at
    with _keys_lock:
        if refresh and time.time() - _keys_at < 60:
            refresh = False  # an unknown key id fetches the keys again, at most once a minute
        if not _keys or refresh or time.time() - _keys_at > 3600:
            with urllib.request.urlopen(f"https://{TEAM}/cdn-cgi/access/certs", timeout=5) as r:
                keys = json.load(r)["keys"]
            _keys = {k["kid"]: (int.from_bytes(b64u(k["n"]), "big"), int.from_bytes(b64u(k["e"]), "big"))
                     for k in keys if k.get("kty") == "RSA"}
            _keys_at = time.time()
        return _keys


def rs256_valid(signed: bytes, signature: bytes, n: int, e: int) -> bool:
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(size, "big")
    t = SHA256_PREFIX + hashlib.sha256(signed).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


def access_user(token: str | None) -> str | None:
    """The e-mail address of a valid Access token for this application, else None."""
    if not token or token.count(".") != 2:
        return None
    try:
        head, body, sig = token.split(".")
        header = json.loads(b64u(head))
        if header.get("alg") != "RS256":
            return None
        keys = access_keys()
        if header.get("kid") not in keys:
            keys = access_keys(refresh=True)
        key = keys.get(header.get("kid"))
        if not key or not rs256_valid(f"{head}.{body}".encode(), b64u(sig), *key):
            return None
        claims = json.loads(b64u(body))
        now = time.time()
        aud = claims.get("aud")
        if AUD not in (aud if isinstance(aud, list) else [aud]):
            return None
        if claims.get("iss") != f"https://{TEAM}" or claims.get("exp", 0) < now or claims.get("nbf", 0) > now + 60:
            return None
        return claims.get("email") or claims.get("sub")
    except Exception:
        return None


# --- Login and session -----------------------------------------------------------------------------------------------

def password_ok(password: str) -> bool:
    _, n, r, p, salt, want = PASSWORD_HASH.split("$")
    got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                         maxmem=128 << 20, dklen=len(base64.b64decode(want)))
    return hmac.compare_digest(got, base64.b64decode(want))


def session_mac(who: str, expires: int) -> str:
    return base64.urlsafe_b64encode(hmac.new(SESSION_KEY, f"{who}|{expires}".encode(), "sha256").digest()).decode()


def session_cookie(who: str) -> str:
    expires = int(time.time()) + SESSION_SECONDS
    value = f"{expires}.{session_mac(who, expires)}"
    return f"{COOKIE}={value}; Path=/; Max-Age={SESSION_SECONDS}; Secure; HttpOnly; SameSite=Strict"


def session_valid(cookie_header: str | None, who: str) -> bool:
    for part in (cookie_header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE and "." in value:
            expires, mac = value.split(".", 1)
            if expires.isdigit() and int(expires) > time.time():
                return hmac.compare_digest(mac, session_mac(who, int(expires)))
    return False


_failures: deque = deque()
_failures_lock = threading.Lock()


def locked_out() -> bool:
    """Five wrong logins within 15 minutes lock the login for the rest of those 15 minutes."""
    with _failures_lock:
        while _failures and _failures[0] < time.time() - 900:
            _failures.popleft()
        return len(_failures) >= 5


def failed() -> None:
    with _failures_lock:
        _failures.append(time.time())


# --- The numbers -----------------------------------------------------------------------------------------------------

_last = {"cpu": None, "net": None, "at": None}
_last_lock = threading.Lock()


USERS_FILE = os.environ.get("ADMIN_USERS_FILE", "./users.json")
REQUEST_FILE = os.environ.get("ADMIN_REQUEST_FILE", "/run/yo-admin-request/want")


class CollectorRequest:
    """Serve the current snapshot; after a change wait for the collector to publish again."""
    def __init__(self, request_file, users_file):
        self.request_file = request_file
        self.users_file = users_file

    def want(self, hub):
        """Collect this (not the default) environment too, for the next 2 minutes."""
        marker = os.path.join(os.path.dirname(self.request_file), "want-" + hub)
        with open(marker, "ab"):
            os.utime(marker, None)

    DETAIL_EVERY = 600
    _asked: dict = {}

    def want_detail(self, hub):
        """The users' table (the detail database) is looked at: the collector builds it on this node (users.py
        collect_env) while it is missing or older than DETAIL_EVERY, asked at once (its request file) at most every 30 s."""
        here = os.path.dirname(self.request_file)
        marker = os.path.join(here, "want-detail-" + hub)
        with open(marker, "ab"):
            os.utime(marker, None)
        detail = os.path.join(os.path.dirname(os.path.abspath(self.users_file)), f"detail-{hub}.db")
        try:
            old = time.time() - os.path.getmtime(detail) >= self.DETAIL_EVERY
        except OSError:
            old = True
        if old and time.monotonic() - self._asked.get(hub, -60) >= 30:
            self._asked[hub] = time.monotonic()
            with open(self.request_file, "ab") as f:
                os.utime(f.fileno(), None)

    def snapshot(self, timeout=3, after=None, hub=None):
        requested = None
        if after is not None:
            try:
                with open(self.request_file, "ab") as f:
                    os.utime(f.fileno(), None)
                    requested = os.fstat(f.fileno()).st_mtime_ns
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while True:
            try:
                result, published = users_body(self.users_file, hub)
                fresh = after is None or (requested is not None and published > requested and result[2] >= after)
            except (OSError, ValueError):
                result, fresh = EMPTY_USERS, False
            if fresh or requested is None or time.monotonic() >= deadline:
                return result, not fresh
            time.sleep(min(.05, max(0, deadline - time.monotonic())))


collector = CollectorRequest(REQUEST_FILE, USERS_FILE)
_users_lock = threading.Lock()
_users_key = _users_result = None
EMPTY_USERS = (b'{"stale":true}', '"missing"', 0, gzip.compress(b'{"stale":true}', mtime=0))


def users_body(path, hub=None):
    """Read and enrich the snapshot once for every atomic publication; per environment (`hub`; None: all of them, as
    before) its part with what every environment shares, compressed once, its ETag of its own content."""
    global _users_key, _users_result
    with _users_lock, open(path, "rb") as f:
        stamp = os.fstat(f.fileno())
        key = (stamp.st_ino, stamp.st_mtime_ns)
        if key != _users_key:
            snapshot = json.load(f)
            if not isinstance(snapshot, dict):
                raise ValueError("Invalid collector snapshot")
            snapshot = version_days(snapshot)
            _users_key = None if snapshot.pop("unread", False) else key
            _users_result = {"snapshot": snapshot, "bodies": {}}
        bodies, snapshot = _users_result["bodies"], _users_result["snapshot"]
        if hub not in bodies:
            names = set(envs.names())
            part = snapshot if hub is None else {k: v for k, v in snapshot.items() if k not in names or k == hub}
            at = snapshot.get("at", 0)
            body = json.dumps(part, separators=(",", ":")).encode()
            # The ETag: the content without its clocks (the collector's run time), so an unchanged part is a 304.
            same = {k: v for k, v in part.items() if k not in ("at", "tag")}
            if isinstance(same.get("updates"), dict):
                same["updates"] = {k: v for k, v in same["updates"].items() if k != "at"}
            tag = hashlib.sha256(json.dumps(same, separators=(",", ":"), sort_keys=True).encode()).hexdigest()[:32]
            bodies[hub] = (body, '"' + tag + '"', at, gzip.compress(body, 6, mtime=0))
        return bodies[hub], stamp.st_mtime_ns


# The users table and the Database widget's rows, from the collector's detail database per environment (users.py
# write_detail): read only when those views are open, a page at a time.
PEOPLE_PAGE = 100
PEOPLE_SORTS = {"name": "name_key", "platform": "platform", "app": "app", "secured": "secured", "attested":
                "CASE attest WHEN 'attested' THEN 2 WHEN 'failed' THEN 1 ELSE 0 END", "doors": "coalesce(doors, -1)",
                "push": "CASE push WHEN 'token' THEN 2 WHEN 1 THEN 2 WHEN 'connection' THEN 1 ELSE 0 END", "queued": "queued", "requests_24h": "requests_24h", "created": "created",
                "last_seen": "coalesce(last_seen, 0)"}


def detail_db(hub: str):
    path = os.path.join(os.path.dirname(os.path.abspath(USERS_FILE)), f"detail-{hub}.db")
    from urllib.parse import quote
    return sqlite3.connect(f"file:{quote(path)}?mode=ro", uri=True, timeout=5), os.stat(path).st_mtime_ns


def people(hub: str, offset: int = 0, sort: str = "created", desc: bool = True, q: str = "", only: str = "") -> dict:
    """A page of the environment's users (PEOPLE_PAGE), sorted and searched here: by name (or id) containing `q`;
    `only` "stale": the stale ones alone (users.py is_stale; none in a detail database from before).
    Not collected yet (after a reboot /run is empty, and another environment is collected only once the page shows
    it): "pending", no users; the page says "Loading…" and asks again with the collector's next publish."""
    if not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(USERS_FILE)), f"detail-{hub}.db")):
        return {"pending": True, "total": 0, "offset": 0, "page": PEOPLE_PAGE, "users": [], "at": 0}
    db, at = detail_db(hub)
    try:
        cols = [r[1] for r in db.execute("PRAGMA table_info(users)")]
        terms, args = [], []
        if q:
            terms.append("(name_key LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\')")
            args += ["%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"] * 2
        if only == "stale":
            terms.append("stale = 1" if "stale" in cols else "0")
        where = "WHERE " + " AND ".join(terms) if terms else ""
        total = db.execute(f"SELECT count(*) FROM users {where}", args).fetchone()[0]
        order = f"{PEOPLE_SORTS.get(sort, 'created')} {'DESC' if desc else 'ASC'}, created DESC"
        rows = db.execute(f"SELECT * FROM users {where} ORDER BY {order} LIMIT ? OFFSET ?",
                          args + [PEOPLE_PAGE, max(0, offset)]).fetchall()
        out = []
        for row in rows:
            u = dict(zip(cols, row))
            u.pop("name_key", None)
            for k in ("door_kinds", "device_list"):
                u[k] = json.loads(u[k]) if u.get(k) else None
            u["secured"] = bool(u.get("secured"))
            u["stale"] = bool(u.get("stale"))
            # Push: "token", "connection" or "off" (a detail database from before: 1 or 0).
            if not isinstance(u.get("push"), str):
                u["push"] = "token" if u.get("push") else "off"
            out.append(u)
        return {"total": total, "offset": max(0, offset), "page": PEOPLE_PAGE, "users": out, "at": at // 1_000_000}
    finally:
        db.close()


def table_rows(hub: str, name: str) -> dict:
    """One table of the Database widget: its columns and its first rows (TABLE_ROWS), and its row count."""
    db, at = detail_db(hub)
    try:
        row = db.execute("SELECT columns, rows, count FROM db_rows WHERE name = ?", (name,)).fetchone()
        if not row:
            raise KeyError(name)
        return {"name": name, "columns": json.loads(row[0]), "rows": json.loads(row[1]), "count": row[2],
                "at": at // 1_000_000}
    finally:
        db.close()


def diag_payloads(hub: str, ids: list) -> dict:
    """Problem groups' whole reports by id (the Problems view, when a group opens)."""
    db, _ = detail_db(hub)
    try:
        marks = ",".join("?" * len(ids))
        return dict(db.execute(f"SELECT id, payload FROM diag_payload WHERE id IN ({marks})", ids).fetchall()) if ids else {}
    finally:
        db.close()


def gzip_ok(accept: str) -> bool:
    for part in accept.split(","):
        name, _, q = part.strip().partition(";")
        if name.strip().lower() == "gzip":
            return q.strip().replace(" ", "") not in ("q=0", "q=0.0", "q=0.00", "q=0.000")
    return False


# Which feedback is done.
DONE_FILE = os.environ.get("STATE_DIRECTORY", "./state") + "/feedback-done.json"
_done_lock = threading.Lock()


def done_file() -> list[str]:
    try:
        return json.loads(read_bytes(DONE_FILE))
    except (OSError, ValueError):
        return []


def done_read() -> list[str]:
    """Every environment's done marks ("name:id"): from its mesh's rows (`done`), else this node's file."""
    kept, out = None, []
    for name in envs.names():
        got = mesh_rows(name, ("done",), 5)
        if got is None:
            kept = done_file() if kept is None else kept
            out += [k for k in kept if k.split(":", 1)[0] == name]
        else:
            out += [f"{name}:{key}" for _, key, _, _, _ in got["rows"]]
    return out


def done_set(key: str, done: bool) -> None:
    name, _, fid = key.partition(":")
    try:
        if done:
            mesh_hub(name).change(put=[{"kind": "done", "key": fid, "body": {"v": 1}}])
        else:
            mesh_hub(name).change(delete=[{"kind": "done", "key": fid}])
        mesh_forget(name)
        return
    except rows.Unsupported:
        pass  # a hub of a release before: this node's file (any other failure: the caller's 503)
    with _done_lock:
        keys = set(done_file())
        (keys.add if done else keys.discard)(key)
        tmp = DONE_FILE + ".new"
        with open(tmp, "w") as f:
            json.dump(sorted(keys), f)
        os.replace(tmp, DONE_FILE)


# The active users, queue and open problems over time come from the hub's hourly stats (users.py), not from here.


def rename_environments() -> None:
    """Once, at start: an environment configured with `formerly` (its name before, e.g. "live") takes over what this
    admin kept under that name: its version history (VERSIONS_FILE) and its done marks (DONE_FILE, "name:id")."""
    renames = {e["formerly"]: e["name"] for e in envs.all() if e.get("formerly") and e["formerly"] != e["name"]}
    if not renames:
        return
    with _done_lock:
        keys = done_file()
        moved = sorted({(renames[k.split(":", 1)[0]] + ":" + k.split(":", 1)[1]) if k.split(":", 1)[0] in renames else k
                        for k in keys})
        if moved != sorted(keys):
            with open(DONE_FILE + ".new", "w") as f:
                json.dump(moved, f)
            os.replace(DONE_FILE + ".new", DONE_FILE)
    with _versions_lock:
        try:
            history = json.loads(read_bytes(VERSIONS_FILE))
        except (OSError, ValueError):
            return
        changed = False
        for old, new in renames.items():
            for suffix in ("", "_hours", "_build_days", "_build_hours"):
                if old + suffix in history and new + suffix not in history:
                    history[new + suffix] = history.pop(old + suffix)
                    changed = True
        if changed:
            with open(VERSIONS_FILE + ".new", "w") as f:
                json.dump(history, f)
            os.replace(VERSIONS_FILE + ".new", VERSIONS_FILE)


# App versions per UTC day for the Versions row: the collector's "versions_day" (of the devices seen today: current,
# update out, must update, unknown), the day's latest kept here for good (history starts with this file). Counts only.
VERSIONS_FILE = os.environ.get("STATE_DIRECTORY", "./state") + "/version-days.json"
VERSION_KEYS = ("current", "update", "must", "unknown")
_versions_lock = threading.Lock()


SERIES = {"days": "", "hours": "_hours", "build_days": "_build_days", "build_hours": "_build_hours"}
_history_written: dict = {}  # name: (ms, hour) of this page's last write of the environment's history into the mesh
HISTORY_WRITE_MS = 10 * 60_000


def history_load(name: str, kept: dict) -> tuple[dict, bool]:
    """The environment's version history ({"days", "hours", "build_days", "build_hours"}) and whether it is the
    mesh's (its `version` row "history"; else this node's file, `kept`)."""
    got = mesh_rows(name, ("version",), 30)
    if got is not None:
        body = rows.load(rows.bodies(got["rows"], "version"), "history")
        body = body if isinstance(body, dict) else {}
        return {k: body.get(k) if isinstance(body.get(k), dict) else {} for k in SERIES}, True
    return {k: kept.get(name + suffix) if isinstance(kept.get(name + suffix), dict) else {}
            for k, suffix in SERIES.items()}, False


def history_put(name: str, history: dict) -> None:
    hub = mesh_hub(name)
    put, trim = rows.store("version", "history", history, hub.rows(("version",))["rows"])
    hub.change(put=put, trim=trim)


def history_save(name: str, history: dict, now_ms: int) -> None:
    """Into the mesh, by the page that writes there, at most every HISTORY_WRITE_MS but at a new hour."""
    hour = now_ms // 3_600_000
    last = _history_written.get(name)
    if last and now_ms - last[0] < HISTORY_WRITE_MS and last[1] == hour:
        return
    if not i_write(name):
        return
    try:
        history_put(name, history)
        _history_written[name] = (now_ms, hour)
        mesh_forget(name)
    except (rows.Unavailable, OSError, ValueError) as e:
        print(f"version history: {name}: {e}", flush=True)


def version_days(snapshot: dict, now_ms=None) -> dict:
    """The snapshot with "version_days": {day: [current, update, must, unknown]} per hub, today's from "versions_day",
    and "build_days"/"build_hours": {day or hour: {app: devices}} from "apps_today". Kept in each environment's mesh
    (one page writes it, every page reads it), or in this node's file where the mesh has no rows."""
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    today = str(now_ms // 86400000)
    with _versions_lock:
        try:
            kept = json.loads(read_bytes(VERSIONS_FILE))
            if not isinstance(kept, dict):
                kept = {}
        except (OSError, ValueError):
            kept = {}
        file_changed = unread = False
        out = dict(snapshot)
        for hub in envs.names():
            try:
                h, in_mesh = history_load(hub, kept)
            except (rows.Unavailable, OSError, ValueError):  # not read now: shown without, nothing taken for empty
                if isinstance(out.get(hub), dict):
                    out[hub] = {**out[hub], "version_days": {}, "version_hours": {}, "build_days": {}, "build_hours": {}}
                unread = True
                continue
            days, hours, bdays, bhours = h["days"], h["hours"], h["build_days"], h["build_hours"]
            changed = False
            # An environment the collector left out this time (not shown on the page): its history stays as it was.
            if (snapshot.get("collected") or {}).get(hub, snapshot.get("at")) == snapshot.get("at"):
                day = (snapshot.get(hub) or {}).get("versions_day") if isinstance(snapshot.get(hub), dict) else None
                if isinstance(day, dict) and str(snapshot.get("at", 0) // 86400000) == today:
                    row = [int(day.get(k) or 0) for k in VERSION_KEYS]
                    if days.get(today) != row:
                        days[today] = row
                        changed = True
                # The same snapshot per hour, for the last 48 hours (the "1" range): the green share seen growing.
                if isinstance(day, dict):
                    hour = str(now_ms // 3600000)
                    row = [int(day.get(k) or 0) for k in VERSION_KEYS]
                    if hours.get(hour) != row:
                        hours[hour] = row
                        changed = True
                for x in [x for x in hours if not x.isdigit() or int(x) < now_ms // 3600000 - 48]:
                    del hours[x]
                    changed = True
                # Devices per build ("ios/202611191257": n, of those seen today; the CLI left out), per UTC day for
                # good and per hour for the last 48: the Versions detail's releases over time. Counts only.
                apps = (snapshot.get(hub) or {}).get("apps_today") if isinstance(snapshot.get(hub), dict) else None
                counts = {}
                for pair in apps if isinstance(apps, list) else []:
                    if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str) and isinstance(pair[1], int) \
                            and pair[1] > 0 and not pair[0].startswith("cli/"):
                        counts[pair[0]] = counts.get(pair[0], 0) + pair[1]
                if counts:
                    if str(snapshot.get("at", 0) // 86400000) == today and bdays.get(today) != counts:
                        bdays[today] = counts
                        changed = True
                    hour = str(now_ms // 3600000)
                    if bhours.get(hour) != counts:
                        bhours[hour] = counts
                        changed = True
                for x in [x for x in bhours if not x.isdigit() or int(x) < now_ms // 3600000 - 48]:
                    del bhours[x]
                    changed = True
            if changed and in_mesh:
                history_save(hub, {"days": days, "hours": hours, "build_days": bdays, "build_hours": bhours}, now_ms)
            elif changed:
                kept[hub], kept[hub + "_hours"], kept[hub + "_build_days"], kept[hub + "_build_hours"] = days, hours, bdays, bhours
                file_changed = True
            if isinstance(out.get(hub), dict):
                out[hub] = {**out[hub], "version_days": days, "version_hours": hours, "build_days": bdays,
                            "build_hours": bhours}
        if file_changed:
            try:
                tmp = VERSIONS_FILE + ".new"
                with open(tmp, "w") as f:
                    json.dump(kept, f)
                os.replace(tmp, VERSIONS_FILE)
            except OSError:
                pass
    if unread:
        out["unread"] = True  # (users_body: asked again with the next request)
    return out


_hub_clients = threading.local()


def hub_call(request):
    """One connection per hub on this thread. Discard a broken socket before using the hub again."""
    url = urlsplit(request.full_url)
    base = request.full_url.rpartition("/v1/admin/")[0]
    if not hasattr(_hub_clients, "connections"):
        _hub_clients.connections = {}
    clients = _hub_clients.connections
    for attempt in range(2):
        if base not in clients:
            path = hub_socket(base)
            if path:
                clients[base] = UnixHTTPConnection(path, timeout=5)
            else:
                cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
                clients[base] = cls(url.hostname, url.port, timeout=5)
        conn = clients[base]
        body = io.BytesIO(request.data) if request.data is not None else None
        headers = dict(request.header_items())
        if body is not None:
            headers["Content-Length"] = str(len(request.data))
        try:
            conn.request(request.get_method(), request.selector, body, headers)
            response = conn.getresponse()
            payload = response.read()
        except (OSError, http.client.HTTPException) as error:
            clients.pop(base).close()
            # A lost answer to a POST may already have added a reply.
            if attempt or (request.get_method() == "POST" and body is not None and body.tell()):
                raise OSError(str(error)) from error
            continue
        if response.status >= 400:
            raise urllib.error.HTTPError(request.full_url, response.status, response.reason, response.headers, None)
        return payload


def support_request(hub, suffix="", body=None, method=None):
    base, auth = hub_admin(hub)
    request = urllib.request.Request(base + suffix,
        data=None if body is None else body.encode("utf-8"), method=method,
        headers={**auth, "Content-Type": "text/plain; charset=utf-8"})
    payload = hub_call(request)
    return json.loads(payload) if payload else {}


def under(base: str, name: str) -> str:
    """`name` inside the folder `base`, never above it (names are checked by their callers already)."""
    root = os.path.abspath(base)
    path = os.path.abspath(os.path.join(root, name))
    if not path.startswith(root + os.sep):
        raise OSError(f"{name!r} is outside {base}")
    return path


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def read(path: str) -> str:
    with open(path) as f:
        return f.read()


def cpu_times() -> tuple[int, int]:
    fields = [int(x) for x in read("/proc/stat").split("\n", 1)[0].split()[1:]]
    idle = fields[3] + fields[4]
    return sum(fields[:8]), idle


def net_bytes() -> tuple[int, int]:
    rx = tx = 0
    for line in read("/proc/net/dev").splitlines()[2:]:
        name, data = line.split(":", 1)
        if name.strip() == "lo":
            continue
        v = data.split()
        rx, tx = rx + int(v[0]), tx + int(v[8])
    return rx, tx


UNIT_TTL = 5.0  # the page asks every 3 s: a unit's state from systemd at most this often
_units: dict = {}
_units_lock = threading.Lock()


def unit(name: str) -> dict:
    with _units_lock:
        got = _units.get(name)
        if got and time.monotonic() - got[0] < UNIT_TTL:
            return dict(got[1])
    value = unit_now(name)
    with _units_lock:
        _units[name] = (time.monotonic(), value)
    return dict(value)


def unit_now(name: str) -> dict:
    props = "LoadState,ActiveState,SubState,ActiveEnterTimestamp,NRestarts,MemoryCurrent,CPUUsageNSec,TasksCurrent"
    out = subprocess.run(["systemctl", "show", name, "--timestamp=unix", "-p", props],
                         capture_output=True, text=True, timeout=5).stdout
    d = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    num = lambda k: int(d[k]) if d.get(k, "").isdigit() else None  # noqa: E731
    return {"load": d.get("LoadState"), "state": d.get("ActiveState"), "sub": d.get("SubState"), "since": int(d["ActiveEnterTimestamp"][1:]) if d.get("ActiveEnterTimestamp", "").startswith("@") else None,
            "restarts": num("NRestarts"), "memory": num("MemoryCurrent"), "cpu_ns": num("CPUUsageNSec"),
            "tasks": num("TasksCurrent")}


# oy-deploy's "out of rotation" on this node (rotate NODE off, add --no-rotation): its connector stopped on purpose.
ROTATION_OFF = os.environ.get("OY_ROTATION_OFF", "/etc/oy-deploy/rotation-off")


def tunnel(name: str) -> dict:
    """The tunnel connector on this node (`unit`); stopped while this node is out of rotation it is "off", not down
    (the page also shows it "on" the members whose connector runs: node stats)."""
    u = unit(name)
    if u.get("state") != "active" and os.path.exists(ROTATION_OFF):
        u["off"] = "off: not in rotation"
    return u


def reserved_request(hub, method="GET", data=None, name=None, kind=None):
    base, auth = hub_admin(hub)
    from urllib.parse import quote
    url = base + "reserved"
    if name is not None:
        url += "/" + quote(name, safe="")
    if kind is not None:
        url += "?kind=" + quote(kind, safe="")
    request = urllib.request.Request(url, method=method,
        data=None if data is None else json.dumps(data).encode(),
        headers={**auth, "Content-Type": "application/json"})
    payload = hub_call(request)
    return json.loads(payload) if method != "DELETE" else {}


# The name rules beside the reserved names (server/src/names.rs): a rules file imported, a name tested, the accounts
# whose names a rule matches (a report: nothing is changed).
NAMES_ACTIONS = {"import": ("POST", "import"), "test": ("POST", "test"), "report": ("GET", "report")}


def names_request(hub, action, body=None):
    base, auth = hub_admin(hub)
    method, path = NAMES_ACTIONS[action]
    request = urllib.request.Request(base + "names/" + path, method=method,
        data=None if body is None else body.encode(),
        headers={**auth, "Content-Type": "text/plain" if action == "import" else "application/json"})
    return json.loads(hub_call(request))


def diagnostics_request(hub, data):
    base, auth = hub_admin(hub)
    request = urllib.request.Request(base + "diagnostics",
        method="PUT", data=json.dumps(data).encode(),
        headers={**auth, "Content-Type": "application/json"})
    return json.loads(hub_call(request))


# The header's live strip (GET /live?hub=): the hub's stream of Yos (Server-Sent Events, one tiny event per Yo, counts
# only), handed on to the page line by line as it comes, never buffered nor compressed (no-transform keeps Cloudflare
# from gzipping it). Its keep-alive every 15 s keeps the connection (and Cloudflare's) open; a hub silent for longer
# than LIVE_IDLE is taken as gone. A comment never reaches the page's script, so each keep-alive goes on as a "ping"
# event: the page's watchdog sees the stream alive while no one sends a Yo, and opens it again when the pings stop.
LIVE_IDLE = 40
LIVE_HEADERS = {"Content-Type": "text/event-stream", "Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"}
LIVE_PING = b"event: ping\ndata: 1\n"
# The page's EventSource tries again this soon after a cut (ms), not after its default of a few seconds.
LIVE_HELLO = b"retry: 2000\n" + LIVE_PING + b"\n"


def live_stream(hub: str):
    base, auth = hub_admin(hub)
    path = hub_socket(base.rpartition("/v1/admin/")[0])
    if path:
        conn = UnixHTTPConnection(path, timeout=LIVE_IDLE)
        conn.request("GET", "/v1/admin/live", headers={**auth, "Accept": "text/event-stream"})
        response = conn.getresponse()
        if response.status >= 400:
            conn.close()
            raise urllib.error.HTTPError("/v1/admin/live", response.status, response.reason, response.headers, None)
        return response
    request = urllib.request.Request(base + "live", headers={**auth, "Accept": "text/event-stream"})
    return urllib.request.urlopen(request, timeout=LIVE_IDLE)


def live_relay(source, write, lock=None) -> None:
    """Every event from the hub to the page at once, whole (under `lock`, beside the other nodes'), until either side
    goes; its keep-alive as a ping."""
    event = []
    for line in iter(source.readline, b""):
        event.append(LIVE_PING if line.startswith(b":") else line)
        if line == b"\n":
            if lock:
                with lock:
                    write(b"".join(event))
            else:
                write(b"".join(event))
            event = []


# The other members' Yos, each through its oy-node-stats (GET /live, the read key as a bearer token): the page's one
# stream has every node's, each event naming its node ("n"). One that cannot be reached shows none, and is tried again.
LIVE_AGAIN = 10


def stats_key(hub: str) -> list[str]:
    """The environment's read keys for its nodes' oy-node-stats: the systemd credential stats-read-NAME, the key in
    use, then during a change of the key stats-read-NAME-next, the other one (oy-deploy's [admin] stats_key_before;
    empty otherwise); [] without."""
    keys = []
    for name in (f"stats-read-{hub}", f"stats-read-{hub}-next"):
        try:
            with open(os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", ""), name)) as f:
                keys += [line.strip() for line in f.read().splitlines() if line.strip()]
        except OSError:
            pass
    return keys


def stats_open(addr: str, path: str, keys: list[str], timeout: float):
    """GET `path` from a member's oy-node-stats with the key in use; a member that has only the other key (401: not yet
    restarted with both) is asked again with that one."""
    keys = [keys] if isinstance(keys, str) else (keys or [""])
    for i, key in enumerate(keys):
        try:
            return urllib.request.urlopen(
                urllib.request.Request(f"http://{addr}{path}", headers={"Authorization": f"Bearer {key}"}), timeout=timeout)
        except urllib.error.HTTPError as e:
            if e.code != 401 or i + 1 >= len(keys):
                raise


def live_member(addr: str, key: list[str], write, lock, gone: threading.Event) -> None:
    """One member's Yos to the page, whole events under `lock`; its keep-alives dropped (the page's ping is this hub's)
    and each a moment to see the page gone. Opened again LIVE_AGAIN s after it fails, until `gone`."""
    while not gone.is_set():
        try:
            with stats_open(addr, "/live", key, LIVE_IDLE) as source:
                event = []
                for line in iter(source.readline, b""):
                    if gone.is_set():
                        return
                    if line.startswith(b":") or line.startswith(b"retry:"):
                        continue
                    event.append(line)
                    if line == b"\n":
                        if any(x.startswith(b"data:") for x in event):
                            with lock:
                                write(b"".join(event))
                        event = []
        except (OSError, ValueError):
            pass
        gone.wait(LIVE_AGAIN)


LIVE_KINDS = {"yo-in": "yo", "media-in": "media", "yo-in-bot": "bot", "bot-yo": "bot", "bot-media": "bot"}
LIVE_MESH_EVERY = 5


def live_from_minutes(seen: dict, minutes: list, me: str) -> list[bytes]:
    """The other nodes' Yos since the last look, as live events: each node's count per minute and kind (the mesh's
    stat_mesh_minute, written by each node once a minute) against what `seen` had, one event per Yo more. A first look
    only notes them (nothing of the past hour comes again); an empty one counts as a look."""
    out, first = [], not seen.get("looked")
    counts = seen.setdefault("counts", {})
    seen["looked"] = True
    for node, minute, kind, n in minutes:
        k = LIVE_KINDS.get(kind)
        if not k or node == me:
            continue
        before = counts.get((node, minute, kind))
        counts[(node, minute, kind)] = n
        if not first:
            more = n - (before or 0)
            out += [b"data: " + json.dumps({"k": k, "n": node}, separators=(",", ":")).encode() + b"\n\n"] * max(0, min(more, 50))
    for x in [x for x in counts if x[1] < max((m[1] for m in minutes), default=0) - 15]:
        del counts[x]
    return out


def live_mesh(hub: str, me: str, write, lock, gone: threading.Event) -> None:
    """The other nodes' Yos from the mesh's minutes (the page's live strip, a minute late at most): no connection to
    any other node."""
    seen: dict = {}
    while not gone.is_set():
        try:
            since = int(time.time() // 60) - 10
            for event in live_from_minutes(seen, mesh_hub(hub).minutes(since), me):
                with lock:
                    write(event)
        except (rows.Unavailable, OSError, ValueError):
            pass
        gone.wait(LIVE_MESH_EVERY)


def live_members(hub: str, write, lock, gone: threading.Event) -> int:
    """The other members' Yos: from the mesh's minutes where its hub has them (one thread), else a thread per other
    member with node stats; how many (none without the read key)."""
    me = this_node(hub)
    try:
        mesh = mesh_rows(hub, ("node",), 60) is not None
    except (rows.Unavailable, OSError, ValueError):
        mesh = True  # (live_mesh asks again)
    if me and mesh:
        threading.Thread(target=live_mesh, args=(hub, me, write, lock, gone), daemon=True).start()
        return 1
    key = stats_key(hub)
    addrs = [n["stats"] for n in envs.get(hub).get("nodes", []) if n.get("stats") not in (None, "", "local")] if key else []
    for addr in addrs:
        threading.Thread(target=live_member, args=(addr, key, write, lock, gone), daemon=True).start()
    return len(addrs)


VIEWED_FILE = os.path.join(os.path.dirname(REQUEST_FILE), "viewed")
_viewed = {"at": -60.0}
CAME_FILE = os.path.join(os.path.dirname(REQUEST_FILE), "came")


def looked_at() -> None:
    """The page is looked at: the status writers (oy_status.py) go every few seconds meanwhile, else every half minute."""
    if time.monotonic() - _viewed["at"] < 10:
        return
    _viewed["at"] = time.monotonic()
    try:
        # Nobody looked for a while: the collector, idle meanwhile (users.py idle), collects at once (its path unit).
        came = not os.path.exists(VIEWED_FILE) or time.time() - os.path.getmtime(VIEWED_FILE) > 120
        with open(VIEWED_FILE, "ab"):
            os.utime(VIEWED_FILE, None)
        if came:
            with open(CAME_FILE, "ab") as f:
                os.utime(f.fileno(), None)
    except OSError:
        pass


def section(name: str, fn):
    """One part of stats.json: a failing part is logged and comes out as None, the rest still answers."""
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 -- one broken part must never break the whole page
        print(f"stats: {name}: {type(e).__name__}: {e}", flush=True)
        return None


def cpu_net() -> tuple[dict, dict]:
    now = time.monotonic()
    total, idle = cpu_times()
    rx, tx = net_bytes()
    with _last_lock:
        cpu = rx_s = tx_s = None
        if _last["cpu"] and total > _last["cpu"][0]:
            dt, di = total - _last["cpu"][0], idle - _last["cpu"][1]
            cpu = round(100 * (dt - di) / dt, 1)
        if _last["net"] and now > _last["at"]:
            rx_s = (rx - _last["net"][0]) / (now - _last["at"])
            tx_s = (tx - _last["net"][1]) / (now - _last["at"])
        _last.update(cpu=(total, idle), net=(rx, tx), at=now)
    load = read("/proc/loadavg").split()[:3]
    return ({"percent": cpu, "cores": os.cpu_count(), "load": [float(x) for x in load]},
            {"rx_per_s": rx_s, "tx_per_s": tx_s, "rx": rx, "tx": tx})


def memory() -> dict:
    mem = {k: int(v.split()[0]) * 1024 for k, v in
           (line.split(":", 1) for line in read("/proc/meminfo").splitlines())}
    return {"total": mem["MemTotal"], "available": mem["MemAvailable"],
            "swap_total": mem.get("SwapTotal", 0), "swap_free": mem.get("SwapFree", 0)}


def disk() -> dict:
    d = shutil.disk_usage("/")
    return {"total": d.total, "used": d.used, "free": d.free}


def reboot() -> dict:
    packages = read("/run/reboot-required.pkgs").split() if os.path.exists("/run/reboot-required.pkgs") else []
    return {"needed": os.path.exists("/run/reboot-required"), "packages": sorted(set(packages))}


def hub_unit(hub: str) -> dict:
    """The environment's hub on this server: its unit, and its version as oy_status.py wrote it."""
    env = envs.get(hub)
    try:
        version = read(os.path.join(env["status_dir"], "version")).strip()
    except (OSError, KeyError):
        version = None
    return {**unit(env["unit"]), "version": version} if env.get("unit") else {"state": None, "version": version}


# The environment's mesh as this node sees it (oy_status.py: `oy status --json` every few seconds).
def mesh(hub: str) -> dict | None:
    try:
        with open(os.path.join(envs.get(hub).get("status_dir") or "", "status.json")) as f:
            return json.load(f)
    except (FileNotFoundError, NotADirectoryError):
        return None


# Every node's own numbers (oy_node_stats.py, once a minute), per environment (its `nodes`): this server's from its
# file (stats "local": the environment's node_stats), the other members' from their oy-node-stats socket over the
# mesh's network (stats "HOST:PORT"; each socket admits this server only). Fetched at most every 30 s, all at once; a
# node that does not answer is listed with its error. Counts and milliseconds only.
def fetch_node(name: str, addr: str, local: str = "", key: list[str] | None = None, zone: str | None = None) -> dict:
    """A node's numbers; one that does not answer is listed with its error and its configured zone (its city on the
    card, as when it answers)."""
    try:
        if addr == "local":
            data = json.loads(read_bytes(local))
        else:
            with stats_open(addr, "/node.json", key, 3) as r:
                data = json.load(r)
        if not isinstance(data, dict):
            raise ValueError("not an object")
        return {"name": data.get("id") or name, **data}
    except (OSError, ValueError) as e:
        return {"name": name, "id": name, **({"zone": zone} if zone else {}),
                "unreachable": str(getattr(e, "reason", e))[:120]}


def mesh_node(node_id: str, parts: dict, zone: str | None) -> dict | None:
    """A node's figures from its rows in the mesh (oy_node_stats.py Publish: "now", "probe", "events"); None without
    its "now"."""
    if "now" not in parts:
        return None
    data = rows.unpack(parts["now"][1])
    if not isinstance(data, dict):
        return None
    slots = rows.unpack(parts["probe"][1]) if "probe" in parts else None
    data["probe"] = {**(data.get("probe") or {}), **(slots if isinstance(slots, dict) else {})}
    if "events" in parts:
        events = rows.unpack(parts["events"][1])
        if isinstance(events, list):
            data["events"] = events
    out = {"name": data.get("id") or node_id, **data}
    if zone and not out.get("zone"):
        out["zone"] = zone
    return out


def mesh_nodes(hub: str) -> list[dict] | None:
    """Every member's figures from the mesh's rows; a member with none there from its oy-node-stats over the network
    while it has a socket configured (a node not yet of this release), else as not reporting. None where the mesh has
    no rows (a hub of a release before)."""
    got = mesh_rows(hub, ("node",))
    if got is None:
        return None
    parts = rows.node_parts(got["rows"])
    env = envs.get(hub)
    members = [(n["id"], n.get("stats"), n.get("zone")) for n in envs.members(hub)] \
        or [(n, None, None) for n in sorted(parts) if "now" in parts[n] and got["now"] - parts[n]["now"][0] < NODE_ROWS_KEPT_MS]
    key = stats_key(hub)
    out = []
    for node_id, addr, zone in members:
        n = mesh_node(node_id, parts.get(node_id, {}), zone)
        if n is None and addr and (addr != "local" or env.get("node_stats")):
            n = fetch_node(node_id, addr, env.get("node_stats", ""), key, zone)
        out.append(n or {"name": node_id, "id": node_id, **({"zone": zone} if zone else {}),
                         "unreachable": "no figures in the mesh"})
    if all(n.get("unreachable") for n in out):
        return []
    return out


def left_nodes(hub: str) -> list[dict]:
    """The nodes that left the mesh, as their rows still have them (NODE_ROWS_KEPT_MS): their last figures, with `left`,
    when they last wrote them. For the incidents alone: their journals tell of the days they were here."""
    got = mesh_rows(hub, ("node",))
    if got is None:
        return []
    here = {n["id"] for n in envs.members(hub)}
    found = [(p["now"][0], mesh_node(n, p, None)) for n, p in sorted(rows.node_parts(got["rows"]).items())
             if here and n not in here and "now" in p]
    return [{**n, "left": at} for at, n in found if n]


@lru_cache(maxsize=8)
def _nodes(hub: str, slot: int) -> list[dict]:
    synced = mesh_nodes(hub)
    if synced is not None:
        return synced
    env = envs.get(hub)
    peers = [(n["id"], n["stats"], n.get("zone")) for n in envs.members(hub) if n.get("stats")]
    out = [None] * len(peers)
    key = stats_key(hub)

    def one(i, name, addr, zone):
        out[i] = fetch_node(name, addr, env.get("node_stats", ""), key, zone)
    threads = [threading.Thread(target=one, args=(i, *p)) for i, p in enumerate(peers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    nodes = [n for n in out if n]
    if all(n.get("unreachable") for n in nodes):
        return []  # no oy-node-stats anywhere yet (or none answers): the card as before
    return nodes


def nodes(hub: str) -> list[dict]:
    return _nodes(hub, int(time.time() // 10))  # (from this node's own copy of the mesh, over its hub's socket)


# The mesh's stray rows (waiting envelopes, photos, reports), each counted once: every member's oy-node-stats says
# what it counts of them (oy_node_stats.py stray: the rows it wrote, those of members gone it is for, and the rest by
# a hash of their ids, "orphans"), the admin adds them up once a minute into STATE_DIRECTORY/mesh-stray-NAME.json,
# and the collector (users.py mesh_stray) shows them in place of this node's own copies. History: each member's own
# rows at each hour's end, added up (orphans, held by two nodes, halved).
MESH_STRAY_DIR = os.environ.get("STATE_DIRECTORY", "./state")


def merge_stray(parts: list[dict], now_ms: int) -> dict:
    """One environment's members' stray.json (each {"id", "messages", "blobs", "orphans", "reports", "hours"}, or
    {"id", "error"}) as the mesh's figures."""
    # Each with its orphans as sums (rows.stray_sums; a member's own list from its file or socket is added up here).
    ok = [rows.stray_sums(p) for p in parts if not p.get("error")]
    orphans = [p["orphans"]["messages"] for p in ok]
    half = lambda values: round(sum(values) / 2)  # noqa: E731 -- an orphan is held by two nodes: each counts it
    ages = [sum(x) for x in zip(*[p["messages"]["ages"] for p in ok])] if ok else []
    ages = [n + half(o["ages"][i] for o in orphans) for i, n in enumerate(ages)]
    devices = {}
    for p in ok:
        for d, n in p["messages"]["devices"].items():
            devices[d] = devices.get(d, 0) + n
    devices = {d: round(n) for d, n in devices.items()}
    oldest = [p["messages"]["oldest"] for p in ok if p["messages"]["oldest"] is not None]
    oldest += [o["oldest"] for o in orphans if o["oldest"] is not None]
    reports = {}
    for p in ok:
        for r in p["reports"]:
            reports[r[0]] = r
    # Each hour: [envelopes, photos, photo bytes, envelopes per age band (5)], a member's own and half the orphans
    # it holds (an orphan is held by two nodes: each counts it).
    hours = {}
    for p in ok:
        for h, v in rows.hour_sums(p.get("hours") or {}).items():
            got = hours.setdefault(h, [0.0] * 8)
            for i in range(8):
                got[i] += v[i]
    return {
        "at_ms": now_ms, "answered": sorted(p["id"] for p in ok),
        "missing": {p["id"]: p["error"] for p in parts if p.get("error")},
        "messages": sum(p["messages"]["n"] for p in ok) + half(o["n"] for o in orphans),
        "oldest": min(oldest) if oldest else None, "ages": ages, "devices": devices,
        "blobs": [sum(p["blobs"][k] for p in ok) + half(p["orphans"]["blobs"][k] for p in ok) for k in ("n", "bytes")],
        "reports": sorted(reports.values()),
        "hours": {h: [round(x) for x in v] for h, v in sorted(hours.items())},
    }


def fetch_stray(name: str, addr: str, local: str, key: list[str] | None = None) -> dict:
    try:
        if addr == "local":
            data = json.loads(read_bytes(os.path.join(os.path.dirname(local), "stray.json")))
        else:
            with stats_open(addr, "/stray.json", key, 10) as r:
                data = json.load(r)
        if not isinstance(data, dict) or "messages" not in data:
            raise ValueError("no stray rows yet")
        return data
    except (OSError, ValueError) as e:
        return {"id": name, "error": str(getattr(e, "reason", e))[:120]}


def mesh_stray_parts(name: str, now_ms: int) -> list[dict] | None:
    """Each member's stray rows from the mesh's rows (its "stray" and "stray-hours"), one without them by its
    oy-node-stats where it has a socket, else as missing; None where the mesh has no rows."""
    got = mesh_rows(name, ("node",), 20)
    if got is None:
        return None
    parts = rows.node_parts(got["rows"])
    env = envs.get(name)
    members = [(n["id"], n.get("stats")) for n in envs.members(name)] or [(n, None) for n in sorted(parts)]
    key = stats_key(name)
    out = []
    for node_id, addr in members:
        p = parts.get(node_id, {})
        data = rows.unpack(p["stray"][1]) if "stray" in p else None
        # A member's scan older than 30 minutes (it stopped): missing, not counted as it was.
        if isinstance(data, dict) and "messages" in data and now_ms - p["stray"][0] < 30 * 60_000:
            hours = rows.unpack(p["stray-hours"][1]) if "stray-hours" in p else None
            out.append({**data, "hours": hours if isinstance(hours, dict) else {}})
        elif addr and (addr != "local" or env.get("node_stats")):
            out.append(fetch_stray(node_id, addr, env.get("node_stats", ""), key))
        else:
            out.append({"id": node_id, "error": "no stray rows in the mesh"})
    return out


def stray_round(now_ms: int) -> None:
    """Each environment with node stats: its members' stray rows, added up (merge_stray), into its file."""
    for name in envs.names():
        env = envs.get(name)
        try:
            synced = mesh_stray_parts(name, now_ms)
        except (rows.Unavailable, OSError, ValueError):
            continue  # not read now: the file as it was
        peers = [(n.get("id", "?"), n["stats"]) for n in env.get("nodes", []) if n.get("stats")]
        if synced is None and not peers:
            continue
        parts = [None] * len(peers)
        key = stats_key(name)

        def one(i, node, addr):
            parts[i] = fetch_stray(node, addr, env.get("node_stats", ""), key)
        if synced is not None:
            parts = synced
        else:
            threads = [threading.Thread(target=one, args=(i, *p)) for i, p in enumerate(peers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(15)
            parts = [p if p else {"id": peers[i][0], "error": "no answer"} for i, p in enumerate(parts)]
        if not parts or all(p.get("error") for p in parts):
            continue  # no node stats with stray rows anywhere yet: the collector keeps this node's own
        merged = merge_stray(parts, now_ms)
        path = os.path.join(MESH_STRAY_DIR, f"mesh-stray-{name}.json")
        try:
            with open(path + ".new", "w") as f:
                f.write(json.dumps(merged, separators=(",", ":")))
            os.chmod(path + ".new", 0o644)
            os.replace(path + ".new", path)
        except OSError as e:
            print(f"stray: {name}: {e}", flush=True)


def stray_loop() -> None:
    while True:
        started = time.time()
        try:
            stray_round(int(started * 1000))
        except Exception as e:  # noqa: BLE001 -- one bad round must not end the loop
            print(f"stray: {type(e).__name__}: {e}", flush=True)
        time.sleep(max(5.0, 60 - (time.time() - started)))


# The outages (incidents.py): looked for once a minute in every environment, kept in its mesh (MeshStore; one page
# writes them, rows.writer), or in STATE_DIRECTORY/incidents.db where the mesh has no rows (a hub of a release before).
INCIDENTS = incidents.Store()
MESH_INCIDENTS = incidents.MeshStore(mesh_hub)


def incidents_of(name: str):
    return MESH_INCIDENTS if mesh_rows(name, ("node",)) is not None else INCIDENTS


def incident_writer(name: str):
    """The store this page writes the environment's incidents into now; None while another page writes them."""
    try:
        store = incidents_of(name)
    except (rows.Unavailable, OSError, ValueError):
        return None  # the mesh not read now: nothing written, not into this node's file either
    return store if store is INCIDENTS or i_write(name) else None


# What this node kept before its page ran on every node (its files in STATE_DIRECTORY), into the mesh once, each row
# only where the mesh has none (rows.py mode "new": run again, nothing doubles); a file whose every environment went
# is renamed *.migrated (the rollback renames it back).
def migrate_files() -> None:
    names = []
    for n in envs.names():
        try:
            names += [n] if mesh_rows(n, ("node",), 0) is not None else []
        except (rows.Unavailable, OSError, ValueError):
            pass  # later (heartbeat_loop)
    if not names:
        return
    moved = {"incidents": set(), "done": set(), "versions": set()}
    path = incidents.state_path()
    if os.path.exists(path):
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            for name in names:
                put, delete = [], []
                # Another node's page that began before this one found the last days' already (each node's journal): those
                # go, the kept one with its mark comes in their place, so none is there twice.
                there = {key: body.get("v") or {} for key, body in
                         rows.bodies(mesh_hub(name).rows(("incident",))["rows"], "incident").items()}
                kept = db.execute("SELECT id, source, key, kind, start, end, last, nodes, cause, planned, seen "
                                  "FROM incident WHERE env = ?", (name,)).fetchall()
                for row in kept:  # (those taken in before, by a run that ended half way: no longer to be compared)
                    there.pop(str(row[0]), None)
                for row in kept:
                    v = dict(zip(incidents.COLUMNS, row[1:10]))
                    v["nodes"], v["planned"] = json.loads(v["nodes"]), bool(v["planned"])
                    for key in [k for k, x in there.items() if incidents.same(v, x)]:
                        del there[key]
                        delete += [{"kind": "incident", "key": key}, {"kind": "seen", "key": key}]
                    put.append({"kind": "incident", "key": str(row[0]), "body": {"v": v}, "mode": "new"})
                    if row[10]:
                        put.append({"kind": "seen", "key": str(row[0]), "body": {"v": 1}, "mode": "new"})
                mesh_hub(name).change(put=put, delete=delete)
                moved["incidents"].add(name)
                print(f"migrated: {len([x for x in put if x['kind'] == 'incident'])} incidents of {name} into the mesh", flush=True)
        except (sqlite3.Error, rows.Unavailable, OSError, ValueError) as e:
            print(f"migrate incidents: {e}", flush=True)
        finally:
            db.close()
    kept = done_file()
    for name in names:
        try:
            mesh_hub(name).change(put=[{"kind": "done", "key": k.split(":", 1)[1], "body": {"v": 1}, "mode": "new"}
                                       for k in kept if k.split(":", 1)[0] == name])
            moved["done"].add(name)
        except (rows.Unavailable, OSError, ValueError) as e:
            print(f"migrate done marks: {name}: {e}", flush=True)
    try:
        history = json.loads(read_bytes(VERSIONS_FILE))
    except (OSError, ValueError):
        history = None
    for name in names:
        if not isinstance(history, dict):
            break
        kept = {k: history.get(name + suffix) or {} for k, suffix in SERIES.items()}
        try:
            # Merged with what the mesh has (a page of this release may have begun it): its buckets win, the file
            # fills those it lacks.
            got = mesh_hub(name).rows(("version",))
            now_h = rows.load(rows.bodies(got["rows"], "version"), "history")
            now_h = now_h if isinstance(now_h, dict) else {}
            merged = {k: {**(kept.get(k) or {}), **(now_h.get(k) if isinstance(now_h.get(k), dict) else {})} for k in SERIES}
            if merged != {k: now_h.get(k) for k in SERIES}:
                history_put(name, merged)
            moved["versions"].add(name)
        except (rows.Unavailable, OSError, ValueError) as e:
            print(f"migrate version history: {name}: {e}", flush=True)
    every = set(envs.names())
    for what, file in (("incidents", path), ("done", DONE_FILE), ("versions", VERSIONS_FILE)):
        if moved[what] == every and os.path.exists(file):
            os.replace(file, file + ".migrated")
            print(f"migrated: {file} -> {file}.migrated", flush=True)
    for name in names:
        mesh_forget(name)


def reached(name: str, figures: list[dict], now_ms: int) -> list[dict]:
    """The nodes' figures, each with `reachable`: whether the mesh reaches it, so one without young figures is busy, not
    down. By any of: this node's hub answered (this node itself), its `oy status` (status.json, at most 3 minutes old: a
    busy node's own may be late too), another node's probe of the last 3 minutes that got through to its mesh port."""
    there = {this_node(name)} if mesh_rows(name, ("node",)) is not None else set()
    status = mesh(name) or {}
    if now_ms - (status.get("at_ms") or 0) <= 180_000:
        there |= {status.get("id"), *(p.get("id") for p in (status.get("peers") or {}).values() if p.get("online"))}
    for n in figures:
        if not n.get("unreachable") and now_ms - (n.get("at_ms") or 0) <= 180_000:
            there |= {i for i, ms in (((n.get("probe") or {}).get("last") or {}).get("mesh") or {}).items() if ms is not None}
    return [{**n, "reachable": n.get("id") in there} for n in figures]


def incident_view() -> list:
    """What incident_loop looks at: [(environment, its nodes' stats, its part of users.json, collected just now?)]."""
    try:
        data = json.loads(read_bytes(USERS_FILE))
    except (OSError, ValueError):
        data = {}
    collected, now = data.get("collected") or {}, time.time() * 1000
    out = []
    for name in envs.names():
        try:
            figures = nodes(name)
            # (The list of members may have changed between the two: one in both is a member until the next look.)
            left = [n for n in left_nodes(name) if n["id"] not in {f.get("id") for f in figures}]
            figures = reached(name, figures, int(now)) + left
        except (rows.Unavailable, OSError, ValueError):
            continue  # not read now: no look this time, rather than nodes that "do not report"
        out.append((name, figures, data[name] if isinstance(data.get(name), dict) and not data[name].get("error") else None,
                    now - (collected.get(name) or 0) < 180_000))
    return out


def mesh_with_probes(status: dict | None, nodes: list[dict], now_ms: int) -> dict | None:
    """The mesh status (oy_status.py: who is reachable from here, no round trips) with the round trips each node
    measured itself (oy-node-stats' TCP connect to each member's mesh port, once a minute): this node's own on its
    peers' lines, and each peer's as its view of the others, so the card draws every line, learner to learner too.
    A probe older than 3 minutes is left out; a member a fresh probe did not reach is down on that line."""
    if not status or not nodes:
        return status
    label = {status.get("id"): status.get("node")}
    for name, p in (status.get("peers") or {}).items():
        label[p.get("id")] = name
    fresh = {n.get("id"): n for n in nodes if not n.get("unreachable") and now_ms - (n.get("at_ms") or 0) < 180_000}

    def view(n):  # (of the members: a node may still try one that left)
        at = n.get("at_ms")
        return {label[i]: {"online": ms is not None, "rtt_ms": ms, "last_ok_ms": at if ms is not None else None,
                                  "error": None if ms is not None else "no TCP connect to its mesh port"}
                for i, ms in ((n.get("probe") or {}).get("last") or {}).get("mesh", {}).items() if i in label}
    own = view(fresh[status.get("id")]) if status.get("id") in fresh else {}
    peers = {}
    for name, p in (status.get("peers") or {}).items():
        p = dict(p)
        if name in own and own[name]["rtt_ms"] is not None:
            p["rtt_ms"] = own[name]["rtt_ms"]
        if p.get("id") in fresh:
            p["view"] = view(fresh[p["id"]])
        peers[name] = p
    return {**status, "peers": peers}


# The server's figures once a minute, the last hour: the Server rows' bars. All three series are kept in a small file
# (HISTORY_FILE) so a restart does not empty them.
# Each [ms, cpu %, memory %, disk %, rx B/s, tx B/s].
HISTORY = []
# And the last 24 hours, a point per quarter of an hour (the average of its minutes): the Server rows' hover card.
# Each [ms of the quarter's start, cpu %, memory %, disk %, rx B/s, tx B/s, minutes in it].
HISTORY_DAY = []
QUARTER_MS = 900_000
# And the last 30 UTC days, a point a day (the average of its minutes): [day, cpu %, memory %, disk %, rx B/s, tx B/s, minutes].
HISTORY_DAYS = []
HISTORY_FILE = os.environ.get("STATE_DIRECTORY", "./state") + "/server-history.json"
_history_lock = threading.Lock()
_history_loaded = False


def load_history() -> None:
    """Once: what the file kept (a point older than its series' span is dropped)."""
    global _history_loaded
    _history_loaded = True
    try:
        saved = json.loads(read_bytes(HISTORY_FILE))
        now = time.time() * 1000
        HISTORY[:] = [p for p in saved.get("minutes", []) if now - p[0] < 3_600_000][-60:]
        HISTORY_DAY[:] = [p for p in saved.get("quarters", []) if now - p[0] < 86_400_000][-96:]
        HISTORY_DAYS[:] = [p for p in saved.get("days", []) if now / 86_400_000 - p[0] < 30][-30:]
    except (OSError, ValueError, AttributeError, TypeError, IndexError):
        pass


def save_history() -> None:
    try:
        tmp = HISTORY_FILE + ".new"
        with open(tmp, "w") as f:
            f.write(json.dumps({"minutes": HISTORY, "quarters": HISTORY_DAY, "days": HISTORY_DAYS}))
        os.replace(tmp, HISTORY_FILE)
    except OSError:
        pass


def remember_daily(point: list) -> None:
    day = point[0] // 86_400_000
    if HISTORY_DAYS and HISTORY_DAYS[-1][0] == day:
        q = HISTORY_DAYS[-1]
        n = q[6] + 1
        for i in range(1, 6):
            v = point[i]
            if v is not None:
                q[i] = v if q[i] is None else round(q[i] + (v - q[i]) / n, 1)
        q[6] = n
    else:
        HISTORY_DAYS.append([day, *point[1:6], 1])
        del HISTORY_DAYS[:-30]


def remember_day(point: list) -> None:
    start = point[0] // QUARTER_MS * QUARTER_MS
    if HISTORY_DAY and HISTORY_DAY[-1][0] == start:
        q = HISTORY_DAY[-1]
        n = q[6] + 1
        for i in range(1, 6):
            v = point[i]
            if v is not None:
                q[i] = v if q[i] is None else round(q[i] + (v - q[i]) / n, 1)
        q[6] = n
    else:
        HISTORY_DAY.append([start, *point[1:6], 1])
        del HISTORY_DAY[:-96]


def remember(out: dict, now: float) -> list:
    def pct(part, whole):
        return round(100 * part / whole, 1) if part is not None and whole else None
    m, d, c, n = out.get("memory") or {}, out.get("disk") or {}, out.get("cpu") or {}, out.get("network") or {}
    with _history_lock:
        if not _history_loaded:
            load_history()
        if not HISTORY or now * 1000 - HISTORY[-1][0] >= 60_000:
            HISTORY.append([int(now * 1000), c.get("percent"), pct(m.get("total", 0) - m.get("available", 0) if m else None, m.get("total")),
                            pct(d.get("used"), d.get("total")), n.get("rx_per_s"), n.get("tx_per_s")])
            del HISTORY[:-60]
            remember_day(HISTORY[-1])
            remember_daily(HISTORY[-1])
            save_history()
        return list(HISTORY)


def stats(hub: str, with_nodes: bool = True) -> dict:
    """The page asks every 3 s; the slow parts (each node's stats, once a minute anyway, and the server's last day and
    month) only every 30 s (`with_nodes`): every 3 s a few KB, not tens."""
    out = stats_now(hub)
    out["history"] = remember(out, time.time())
    if not with_nodes:
        out.pop("nodes", None)
        return out
    with _history_lock:
        out["history_day"] = [q[:6] for q in HISTORY_DAY]
        out["history_days"] = [q[:6] for q in HISTORY_DAYS]
    # The tables' types as Murmur runs them on this node (oy_status.py's tables.json): the Database widget's icons.
    try:
        out["table_types"] = json.loads(read_bytes(os.path.join(envs.get(hub).get("status_dir") or "", "tables.json")))
    except (OSError, ValueError):
        out["table_types"] = None
    return out


def failed_unit_count() -> int:
    result = subprocess.run(["systemctl", "show", "--property=NFailedUnits", "--value"],
                            capture_output=True, text=True, timeout=5, check=True)
    return int(result.stdout.strip())


# The services' runner on this node (Oy's svc-host, `oy service-units`: one unit runs every service). Where it is
# there, the environment's own per-bot units (yo-service@NAME, before the runner) are a fallback left stopped: not
# shown, never a service down; the runner is, and each service's instance here (service_health, the page's side).
SERVICES_RUNNER = os.environ.get("OY_SERVICES_RUNNER", "oy-svc-runner.service")
LEGACY_SERVICE = re.compile(r"^yo-service@.+\.service$")


def service_units(configured: list, runner: dict | None) -> list:
    """The Status card's services: the runner (where it is loaded) and the configured units but the per-bot ones it
    replaced; without a runner the configured units, as before."""
    if runner and runner.get("load") == "loaded":
        kept = [u for u in configured if not LEGACY_SERVICE.match(u.get("unit") or "")]
        return [{"label": "Services runner", "runner": True, **runner}] + [
            {"label": u.get("label") or u.get("unit"), **(section("service", lambda u=u: unit(u["unit"])) or {})} for u in kept]
    return [{"label": u.get("label") or u.get("unit"), **(section("service", lambda u=u: unit(u["unit"])) or {})}
            for u in configured if u.get("unit")]


def stats_now(hub: str) -> dict:
    """This server's figures, and the selected environment's hub, mesh and nodes; every environment's hub unit (the
    Status card lists them) and the selected one's services (its bots' units)."""
    cpu, net = section("cpu/network", cpu_net) or (None, None)
    uname = os.uname()
    every = section("nodes", lambda: reached(hub, nodes(hub), int(time.time() * 1000)))
    services = envs.get(hub).get("services", {}).get("units", [])
    return {
        "now_ms": int(time.time() * 1000),  # the ages the page shows are by this clock (app.js keepMesh)
        "host": uname.nodename,
        "kernel": uname.release,
        "uptime": section("uptime", lambda: float(read("/proc/uptime").split()[0])),
        "cpu": cpu,
        "memory": section("memory", memory),
        "disk": section("disk", disk),
        "network": net,
        "reboot": section("reboot", reboot),
        "env": hub,
        "hub": section("hub", lambda: hub_unit(hub)),
        "hubs": {name: section("hub " + name, lambda name=name: hub_unit(name)) for name in envs.names() if name != hub},
        "tunnel": section("tunnel", lambda: tunnel(envs.setting("tunnel_unit", "cloudflared.service"))),
        "services": service_units(services, section("runner", lambda: unit(SERVICES_RUNNER))),
        # This node's id in the environment (its stats "local"): the services' instances here (service_health).
        "node_id": section("node_id", lambda: this_node(hub)),
        "failed_units": section("failed_units", failed_unit_count),
        "mesh": section("mesh", lambda: mesh_with_probes(mesh(hub), every, int(time.time() * 1000))),
        "nodes": every and [{k: v for k, v in n.items() if k != "events"} for n in every],  # (its events: incidents.py)
    }


# --- HTTP ------------------------------------------------------------------------------------------------------------

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # no-referrer would make the form's Origin "null"
    "Cache-Control": "no-store",
    "Strict-Transport-Security": "max-age=31536000",
}
HERE = os.path.dirname(os.path.abspath(__file__))
FILES = {"/app.css": "text/css; charset=utf-8", "/app.js": "text/javascript; charset=utf-8",
         "/icon.svg": "image/svg+xml"}


_compressed: dict = {}


def compressed(body: bytes, tag: str) -> bytes:
    """gzip of `body`, kept by its ETag (the page's files and the last few JSON bodies)."""
    if tag not in _compressed:
        if len(_compressed) > 32:
            _compressed.clear()
        _compressed[tag] = gzip.compress(body, 6, mtime=0)
    return _compressed[tag]


def page(name: str) -> bytes:
    with open(under(HERE, name), "rb") as f:
        body = f.read()
    if name == "dashboard.html":
        # The environments the switcher offers (name, label, bot apps; no paths or token names), on the body.
        from html import escape
        body = body.replace(b'<body class="dash">', b'<body class="dash" data-envs="'
                            + escape(json.dumps(envs.public()), quote=True).encode() + b'">', 1)
    if name in ("dashboard.html", "login.html"):
        # Its script and style by their content (?v=): a page never runs with a cached app.js of another release
        # (8 Dec: Safari kept the one before, which died on the new page's cards and showed nothing).
        for asset in (b"/app.js", b"/app.css"):
            with open(under(HERE, asset[1:].decode()), "rb") as f:
                version = hashlib.sha256(f.read()).hexdigest()[:12].encode()
            body = body.replace(b'"' + asset + b'"', b'"' + asset + b"?v=" + version + b'"')
    return body


class Admin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "yo-admin"
    sys_version = ""

    def log_message(self, fmt, *args):  # one line per request, without the client's address (it is the tunnel)
        print(f"{self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}", flush=True)

    def send(self, status: int, body: bytes = b"", ctype: str = "text/html; charset=utf-8", extra=None):
        # A rejected POST may still have an unread request body on this connection.
        if self.command == "POST" and (status >= 400 or self.path == "/logout"):
            self.close_connection = True
        self.send_response(status)
        if self.close_connection:
            self.send_header("Connection", "close")
        for k, v in {**HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        if status not in (204, 304):
            self.send_header("Content-Length", str(len(body)))
        try:
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # The page went before its answer (reloaded, closed, a poll replaced): nothing to tell, no traceback.
            self.close_connection = True

    def who(self) -> str | None:
        return access_user(self.headers.get("Cf-Access-Jwt-Assertion"))

    def same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or origin == ORIGIN

    def do_GET(self):
        who = self.who()
        if not who:
            return self.send(403, b"Forbidden", "text/plain")
        path = self.path.split("?")[0]
        if path in FILES:
            return self.send_body(page(path[1:]), FILES[path])
        logged_in = session_valid(self.headers.get("Cookie"), who)
        if path in ("/", "/support", "/users", "/diagnostics", "/reserved", "/db") or re.fullmatch(r"/detail/[a-z0-9-]+", path):
            # Signed in: the session starts again from now (sliding), so an admin in use never logs itself out.
            return self.send(200, page("dashboard.html" if logged_in else "login.html"), extra={"Set-Cookie": session_cookie(who)} if logged_in else None)
        if path == "/stats.json":
            if not logged_in:
                return self.send(401, b"{}", "application/json")
            looked_at()
            hub = parse_qs(self.path.partition("?")[2]).get("hub", [envs.default()])[0]
            if hub not in envs.names():
                return self.send(400, b"Bad request", "text/plain")
            return self.send_json(stats(hub, with_nodes=parse_qs(self.path.partition("?")[2]).get("nodes", ["1"])[0] != "0"))
        if path == "/support.json":
            if not logged_in:
                return self.send(401, b"{}", "application/json")
            query = parse_qs(self.path.partition("?")[2])
            # A thread is a random install id (16 bytes, 32 hex; hub schema 9), never an account.
            hub, install = query.get("hub", [""])[0], query.get("install", [""])[0]
            if hub not in envs.names() or (install and not re.fullmatch(r"[0-9a-fA-F]{32}", install)):
                return self.send(400, b"Bad request", "text/plain")
            try:
                result = support_request(hub, "messages" + ("/" + install if install else ""))
            except (OSError, ValueError):
                return self.send(502, b"Hub unavailable", "text/plain")
            return self.send(200, json.dumps(result).encode(), "application/json")
        if path == "/live":
            if not logged_in:
                return self.send(401, b"", "text/plain")
            hub = parse_qs(self.path.partition("?")[2]).get("hub", [""])[0]
            if hub not in envs.names():
                return self.send(400, b"Bad request", "text/plain")
            if self.command == "HEAD":
                return self.send(200, b"", LIVE_HEADERS["Content-Type"])
            try:
                source = live_stream(hub)
            except (OSError, ValueError):
                return self.send(502, b"Hub unavailable", "text/plain")
            with source:
                self.close_connection = True
                self.send_response(200)
                for k, v in {**HEADERS, **LIVE_HEADERS}.items():
                    self.send_header(k, v)
                self.end_headers()

                def write(line: bytes):
                    self.wfile.write(line)
                    self.wfile.flush()
                lock, gone = threading.Lock(), threading.Event()
                try:
                    write(LIVE_HELLO)
                    live_members(hub, write, lock, gone)
                    live_relay(source, write, lock)
                except OSError:  # the page went (closed, reloaded) or the hub did: the page reconnects on its own
                    pass
                finally:
                    gone.set()
            return None
        if path == "/done.json":
            if not logged_in:
                return self.send(401, b"[]", "application/json")
            try:
                return self.send(200, json.dumps(done_read()).encode(), "application/json")
            except (rows.Unavailable, OSError, ValueError):
                return self.send(503, b"[]", "application/json")
        if path == "/incidents.json":  # an environment's outages, the newest first (incidents.py)
            if not logged_in:
                return self.send(401, b"[]", "application/json")
            hub = parse_qs(self.path.partition("?")[2]).get("hub", [envs.default()])[0]
            if hub not in envs.names():
                return self.send(400, b"Bad request", "text/plain")
            try:
                return self.send_json(incidents_of(hub).list(hub))
            except (rows.Unavailable, OSError, ValueError):
                return self.send(503, b"[]", "application/json")
        if path == "/users.json":
            if not logged_in:
                return self.send(401, b"{}", "application/json")
            query = parse_qs(self.path.partition("?")[2])
            try:
                after = int(query["after"][0]) if "after" in query else None
            except ValueError:
                return self.send(400, b"Bad snapshot time", "text/plain")
            hub = query.get("hub", [envs.default()])[0]
            if hub not in envs.names():
                return self.send(400, b"Bad request", "text/plain")
            if hub != envs.default():
                try:
                    collector.want(hub)
                except OSError:
                    return self.send(503, b"Collector unavailable", "text/plain")
            (body, tag, at, compressed), stale = collector.snapshot(after=after, hub=hub)
            # Revalidated every 10 s by the page: 304 while nothing changed (its If-None-Match, weak or strong).
            extra = {"Cache-Control": "no-cache, private", "ETag": tag, "Vary": "Accept-Encoding", "Yo-At": str(at), "Yo-Stale": str(int(stale))}
            if tag in [t.strip().removeprefix("W/") for t in self.headers.get("If-None-Match", "").split(",")]:
                return self.send(304, b"", "application/json", extra)
            if gzip_ok(self.headers.get("Accept-Encoding", "")):
                return self.send(200, compressed, "application/json", {**extra, "Content-Encoding": "gzip"})
            return self.send(200, body, "application/json", extra)
        if path in ("/people.json", "/table.json", "/diag.json"):
            if not logged_in:
                return self.send(401, b"{}", "application/json")
            query = parse_qs(self.path.partition("?")[2])
            hub = query.get("hub", [envs.default()])[0]
            if hub not in envs.names():
                return self.send(400, b"Bad request", "text/plain")
            try:
                collector.want_detail(hub)
            except OSError:
                pass
            try:
                if path == "/people.json":
                    data = people(hub, int(query.get("offset", ["0"])[0]), query.get("sort", ["created"])[0],
                                  query.get("dir", ["desc"])[0] != "asc", query.get("q", [""])[0][:64],
                                  query.get("only", [""])[0][:16])
                elif path == "/diag.json":
                    data = diag_payloads(hub, [i[:64] for i in query.get("ids", [""])[0].split(",") if i][:200])
                else:
                    data = table_rows(hub, query.get("name", [""])[0][:64])
            except ValueError:
                return self.send(400, b"Bad request", "text/plain")
            except KeyError:
                return self.send(404, b"No such table", "text/plain")
            except (OSError, sqlite3.Error):
                return self.send(503, b"Not collected yet", "text/plain")
            return self.send_json(data)
        self.send(404, b"Not found", "text/plain")

    def send_json(self, data, cache="no-cache, private"):
        """JSON, gzipped where the browser takes it, with an ETag of its content (a 304 when the browser has it)."""
        return self.send_body(json.dumps(data, separators=(",", ":")).encode(), "application/json", cache)

    def send_body(self, body: bytes, ctype: str, cache="no-cache, private"):
        """A body with an ETag of its content (a 304 when the browser has it), gzipped where the browser takes it
        (once per content: the page's own files come again and again)."""
        tag = '"' + hashlib.sha256(body).hexdigest()[:32] + '"'
        extra = {"Cache-Control": cache, "ETag": tag, "Vary": "Accept-Encoding"}
        if tag in [t.strip().removeprefix("W/") for t in self.headers.get("If-None-Match", "").split(",")]:
            return self.send(304, b"", ctype, extra)
        if gzip_ok(self.headers.get("Accept-Encoding", "")) and len(body) > 1024:
            return self.send(200, compressed(body, tag), ctype, {**extra, "Content-Encoding": "gzip"})
        return self.send(200, body, ctype, extra)

    do_HEAD = do_GET

    def do_POST(self):
        who = self.who()
        if not who or not self.same_origin():
            print(f"refused: access {'ok' if who else 'missing' if not self.headers.get('Cf-Access-Jwt-Assertion') else 'invalid'}"
                  f", origin {self.headers.get('Origin')!r}", flush=True)
            return self.send(403, b"Forbidden", "text/plain")
        path = self.path.split("?")[0]
        if path == "/logout":
            cookie = f"{COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
            return self.send(303, extra={"Location": "/", "Set-Cookie": cookie})
        if path == "/reserved":
            if not session_valid(self.headers.get("Cookie"), who):
                return self.send(401, b"", "text/plain")
            length = int(self.headers.get("Content-Length") or 0)
            if length > 65536:
                return self.send(413, b"Too large", "text/plain")
            try:
                data = json.loads(self.rfile.read(length))
                hub, action = data["hub"], data["action"]
                if hub not in envs.names() or action not in ("add", "remove", *NAMES_ACTIONS):
                    raise ValueError()
                kind = data.get("kind")
                if kind is not None and kind not in ("exact", "contains", "word", "allow"):
                    raise ValueError()
                if action == "import":
                    if not isinstance(data["text"], str):
                        raise ValueError()
                    result = names_request(hub, "import", data["text"])
                elif action == "test":
                    if not isinstance(data["name"], str):
                        raise ValueError()
                    result = names_request(hub, "test", json.dumps({"name": data["name"]}))
                elif action == "report":
                    result = names_request(hub, "report")
                else:
                    result = reserved_request(hub, {"add": "POST", "remove": "DELETE"}[action],
                        data.get("names") if action == "add" else None,
                        data["name"] if action == "remove" else None,
                        kind if action == "remove" else None)
            except (ValueError, KeyError, TypeError):
                return self.send(400, b"Bad request", "text/plain")
            except OSError:
                return self.send(502, b"Hub unavailable or refused change", "text/plain")
            return self.send(200, json.dumps(result).encode(), "application/json")
        if path in ("/support", "/support/done"):
            if not session_valid(self.headers.get("Cookie"), who):
                return self.send(401, b"", "text/plain")
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 < length <= 12000:
                    return self.send(413, b"Too large", "text/plain")
                data = json.loads(self.rfile.read(length))
                hub = data["hub"]
                if hub not in envs.names():
                    raise ValueError()
                if path == "/support/done":
                    if type(data["id"]) is not int or type(data["done"]) is not bool:
                        raise ValueError()
                    suffix, body = "messages/done/" + str(data["id"]), "1" if data["done"] else "0"
                else:
                    install, action = data["install"], data["action"]
                    if not isinstance(install, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", install):
                        raise ValueError()
                    suffix = "messages/" + install
                    if action == "reply":
                        body = data["text"]
                        if not isinstance(body, str) or not body.strip() or len(body.encode()) > 2000:
                            raise ValueError()
                    elif action == "handled":
                        if type(data["through"]) is not int or data["through"] < 0:
                            raise ValueError()
                        suffix += "/handled"
                        body = str(data["through"])
                    else:
                        raise ValueError()
                    # The thread's app (one install's threads with two apps are two); none: the hub's default, yo.
                    app = data.get("app")
                    if app is not None:
                        if not isinstance(app, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,15}", app):
                            raise ValueError()
                        suffix += "?app=" + app
                result = support_request(hub, suffix, body)
            except (ValueError, KeyError, TypeError):
                return self.send(400, b"Bad request", "text/plain")
            except OSError:
                return self.send(502, b"Hub unavailable or refused change", "text/plain")
            return self.send(200, json.dumps(result).encode(), "application/json")
        if path == "/diagnostics/done":
            if not session_valid(self.headers.get("Cookie"), who):
                return self.send(401, b"", "text/plain")
            length = int(self.headers.get("Content-Length") or 0)
            if length > 256:
                return self.send(413, b"", "text/plain")
            try:
                data = json.loads(self.rfile.read(length))
                group = data["id"]  # a hub's own group by its integer, the mesh's by its signature (users.py mesh_views)
                if data["hub"] not in envs.names() or type(data["done"]) is not bool or not (
                        (type(group) is int and group > 0)
                        or (type(group) is str and re.fullmatch(r"[A-Za-z0-9+/=_-]{1,64}", group))):
                    raise ValueError()
                # The hub records the open counts right after the change itself (its hourly stats).
                diagnostics_request(data["hub"], {"id": group, "done": data["done"]} if type(group) is int
                                    else {"signature": group, "done": data["done"]})
            except (ValueError, KeyError, TypeError):
                return self.send(400, b"", "text/plain")
            except OSError:
                return self.send(502, b"", "text/plain")
            return self.send(204)
        if path == "/incidents/seen":  # an outage marked seen or not: {"hub", "id", "seen"}
            if not session_valid(self.headers.get("Cookie"), who):
                return self.send(401, b"", "text/plain")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self.send(400, b"", "text/plain")
            if not 0 < length <= 256:
                return self.send(413 if length > 256 else 400, b"", "text/plain")
            try:
                data = json.loads(self.rfile.read(length))
                if (data["hub"] not in envs.names() or type(data["id"]) is not int
                        or not 0 < data["id"] < (1 << 63) or type(data["seen"]) is not bool):
                    raise ValueError()
                if not incidents_of(data["hub"]).mark(data["hub"], data["id"], data["seen"]):
                    return self.send(404, b"", "text/plain")
            except (ValueError, KeyError, TypeError):
                return self.send(400, b"", "text/plain")
            except (rows.Unavailable, OSError):
                return self.send(503, b"", "text/plain")
            return self.send(204)
        if path == "/feedback/done":  # a feedback (id=12) or report (id=r<reporter+reported, hex>) marked done or not: hub=live&id=12&done=1
            if not session_valid(self.headers.get("Cookie"), who):
                return self.send(401, b"", "text/plain")
            length = int(self.headers.get("Content-Length") or 0)
            if length > 256:
                return self.send(413, b"Too large", "text/plain")
            form = parse_qs(self.rfile.read(length).decode(errors="replace"))
            hub, fid = form.get("hub", [""])[0], form.get("id", [""])[0]
            if hub not in envs.names() or not (fid.isdigit() or (fid[:1] == "r" and 0 < len(fid) <= 33 and all(c in "0123456789abcdef" for c in fid[1:]))):
                return self.send(400, b"Bad request", "text/plain")
            try:
                done_set(f"{hub}:{fid}", form.get("done", ["0"])[0] == "1")
            except (rows.Unavailable, OSError):
                return self.send(503, b"", "text/plain")
            return self.send(204)
        if path != "/login":
            return self.send(404, b"Not found", "text/plain")
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            return self.send(413, b"Too large", "text/plain")
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if locked_out():
            return self.send(303, extra={"Location": "/?locked"})
        user, password = form.get("user", [""])[0], form.get("password", [""])[0]
        if hmac.compare_digest(user.encode(), USER.encode()) & password_ok(password):
            return self.send(303, extra={"Location": "/", "Set-Cookie": session_cookie(who)})
        failed()
        time.sleep(1)
        self.send(303, extra={"Location": "/?wrong"})


def main() -> None:
    ThreadingHTTPServer.daemon_threads = True
    print(f"yo-admin: listening on {LISTEN[0]}:{LISTEN[1]}", flush=True)
    section("cpu/network", cpu_net)  # a first sample, so the first page already gets CPU and network rates
    section("renamed environments", rename_environments)
    section("migrated files", migrate_files)
    threading.Thread(target=heartbeat_loop, daemon=True, name="heartbeat").start()
    threading.Thread(target=stray_loop, daemon=True, name="stray").start()
    threading.Thread(target=incidents.incident_loop, args=(incident_writer, incident_view), kwargs={"backups": envs.backups},
                     daemon=True, name="incidents").start()
    ThreadingHTTPServer(LISTEN, Admin).serve_forever()


if __name__ == "__main__":
    main()
